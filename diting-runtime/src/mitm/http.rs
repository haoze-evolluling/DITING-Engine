use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::engine::Engine;
use crate::mitm::cancel::Cancel;
use crate::mitm::local;
use crate::mitm::session::{Session, SessionConfig, UpstreamDialer};
use crate::outbound::Route;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ResponseBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Https,
    Http,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Https => "HTTPS",
            Protocol::Http => "HTTP/1.1",
        }
    }

    pub fn scheme(self) -> &'static str {
        match self {
            Protocol::Https => "https",
            Protocol::Http => "http",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Https => 443,
            Protocol::Http => 80,
        }
    }

    pub fn is_https(self) -> bool {
        matches!(self, Protocol::Https)
    }
}

pub struct Relay {
    engine: Arc<Engine>,
    host: String,
    package: String,
    protocol: Protocol,
}

impl Relay {
    pub fn new(
        engine: Arc<Engine>,
        host: impl Into<String>,
        protocol: Protocol,
        package: impl Into<String>,
    ) -> Relay {
        Relay {
            engine,
            host: host.into(),
            package: package.into(),
            protocol,
        }
    }

    pub async fn serve<C, U>(self, client: C, upstream: U) -> Result<(), BoxError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_with_protocol(client, upstream, false, false)
            .await
    }

    pub async fn serve_with_protocol<C, U>(
        self,
        client: C,
        upstream: U,
        client_h2: bool,
        upstream_h2: bool,
    ) -> Result<(), BoxError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let port = self.protocol.default_port();
        self.serve_with_pool(
            client,
            upstream,
            client_h2,
            upstream_h2,
            port,
            Route::Direct,
            None,
        )
        .await
    }

    /// Compatibility entry point that forwards to the session/connection pool.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_with_pool<C, U>(
        self,
        client: C,
        upstream: U,
        client_h2: bool,
        upstream_h2: bool,
        port: u16,
        route: Route,
        dialer: Option<UpstreamDialer>,
    ) -> Result<(), BoxError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = Session::new(SessionConfig {
            engine: self.engine,
            host: self.host,
            package: self.package,
            protocol: self.protocol,
            port,
            route,
            dialer,
        });
        session
            .serve(client, upstream, client_h2, upstream_h2)
            .await
    }

    /// Same as [`Relay::serve_with_pool`], but stops when `cancel` fires.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_with_pool_cancellable<C, U>(
        self,
        client: C,
        upstream: U,
        client_h2: bool,
        upstream_h2: bool,
        port: u16,
        route: Route,
        dialer: Option<UpstreamDialer>,
        cancel: Cancel,
    ) -> Result<(), BoxError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = Session::new(SessionConfig {
            engine: self.engine,
            host: self.host,
            package: self.package,
            protocol: self.protocol,
            port,
            route,
            dialer,
        });
        session
            .serve_cancellable(client, upstream, client_h2, upstream_h2, cancel)
            .await
    }
}

pub fn domain_blocked(engine: &Engine, host: &str, package: &str) -> Option<String> {
    let host = diting_go_compat::text::go_lower(diting_go_compat::text::go_trim_space(host));
    if host.is_empty() || !engine.policy().is_active() {
        return None;
    }
    let verdict = engine.policy().evaluate(&host, package, 0)?;
    if !verdict.blocked {
        return None;
    }
    Some(if verdict.reason.is_empty() {
        "domain_rule".to_string()
    } else {
        verdict.reason
    })
}

pub fn target(request: &Request<Incoming>, flow_host: &str, default_port: u16) -> (String, u16) {
    if let Some(authority) = request.uri().authority() {
        return (
            authority.host().to_string(),
            authority.port_u16().unwrap_or(default_port),
        );
    }
    if let Some(value) = request
        .headers()
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
    {
        return local::authority_parts(value, default_port);
    }
    (flow_host.to_string(), default_port)
}

pub fn normalize_request<B>(
    request: Request<B>,
    host: &str,
    port: u16,
    default_port: u16,
) -> Result<Request<B>, String> {
    let target = match request.uri().path_and_query() {
        Some(path_and_query) => path_and_query.as_str().to_string(),
        None => "/".to_string(),
    };
    let (mut parts, body) = request.into_parts();
    parts.uri = Uri::try_from(&target).map_err(|error| format!("request target: {error}"))?;
    if is_upgrade_request(&parts.headers) {
        strip_hop_by_hop_for_upgrade(&mut parts.headers);
    } else {
        strip_hop_by_hop(&mut parts.headers);
    }
    if !parts.headers.contains_key(http::header::HOST) {
        let authority = if port == default_port {
            host.to_string()
        } else if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if let Ok(value) = http::header::HeaderValue::from_str(&authority) {
            parts.headers.insert(http::header::HOST, value);
        }
    }
    Ok(Request::from_parts(parts, body))
}

pub fn is_upgrade_request(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        && headers.contains_key(http::header::UPGRADE)
}

fn strip_hop_by_hop_for_upgrade(headers: &mut http::HeaderMap) {
    let upgrade = headers.get(http::header::UPGRADE).cloned();
    strip_hop_by_hop(headers);
    headers.insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("Upgrade"),
    );
    if let Some(upgrade) = upgrade {
        headers.insert(http::header::UPGRADE, upgrade);
    }
}

pub fn strip_hop_by_hop(headers: &mut http::HeaderMap) {
    let nominated: Vec<http::HeaderName> = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| http::HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    let keeps_trailers = headers
        .get_all(http::header::TE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("trailers"));
    headers.remove(http::header::TE);
    if keeps_trailers {
        headers.insert(http::header::TE, http::HeaderValue::from_static("trailers"));
    }
}

fn boxed_body(body: Bytes) -> ResponseBody {
    Full::new(body)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn validated_headers(
    content_type: &str,
    headers: &[(&str, String)],
) -> Result<http::HeaderMap, ()> {
    let mut map = http::HeaderMap::new();
    let content_type = http::HeaderValue::from_str(content_type).map_err(|_| ())?;
    map.append(http::header::CONTENT_TYPE, content_type);
    for (name, value) in headers {
        let name = http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| ())?;
        let value = http::HeaderValue::from_str(value).map_err(|_| ())?;
        map.append(name, value);
    }
    Ok(map)
}

fn invalid_header_response() -> Response<ResponseBody> {
    let mut response = Response::new(boxed_body(Bytes::from_static(
        b"DITING relay: invalid response header\n",
    )));
    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("close"),
    );
    response
}

pub fn full_response(
    status: StatusCode,
    content_type: &str,
    headers: &[(&str, String)],
    body: impl Into<Bytes>,
) -> Response<ResponseBody> {
    let headers = match validated_headers(content_type, headers) {
        Ok(headers) => headers,
        Err(()) => return invalid_header_response(),
    };
    let mut response = Response::new(boxed_body(body.into()));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;

    #[test]
    fn hop_by_hop_headers_are_dropped() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", "keep-alive".parse().unwrap());
        headers.insert("transfer-encoding", "chunked".parse().unwrap());
        headers.insert("upgrade", "websocket".parse().unwrap());
        headers.insert(http::header::ACCEPT, "text/html".parse().unwrap());
        strip_hop_by_hop(&mut headers);
        assert!(headers.get("connection").is_none());
        assert!(headers.get("transfer-encoding").is_none());
        assert!(headers.get("upgrade").is_none());
        assert_eq!(headers.get(http::header::ACCEPT).unwrap(), "text/html");
    }

    #[test]
    fn connection_named_headers_are_removed_and_trailers_are_kept() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", "keep-alive, x-hop".parse().unwrap());
        headers.insert("x-hop", "private".parse().unwrap());
        headers.insert("te", "gzip, trailers".parse().unwrap());
        strip_hop_by_hop(&mut headers);
        assert!(headers.get("x-hop").is_none());
        assert_eq!(headers.get("te").unwrap(), "trailers");
    }

    #[test]
    fn upgrade_requests_keep_the_upgrade_tokens() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", "keep-alive, Upgrade, x-hop".parse().unwrap());
        headers.insert("upgrade", "websocket".parse().unwrap());
        headers.insert("x-hop", "private".parse().unwrap());
        assert!(is_upgrade_request(&headers));
        strip_hop_by_hop_for_upgrade(&mut headers);
        assert_eq!(headers.get("connection").unwrap(), "Upgrade");
        assert_eq!(headers.get("upgrade").unwrap(), "websocket");
        assert!(headers.get("x-hop").is_none());
    }

    #[test]
    fn the_protocol_labels_match_the_go_columns() {
        assert_eq!(Protocol::Https.name(), "HTTPS");
        assert_eq!(Protocol::Http.name(), "HTTP/1.1");
        assert_eq!(Protocol::Https.scheme(), "https");
        assert_eq!(Protocol::Http.scheme(), "http");
        assert_eq!(Protocol::Http.default_port(), 80);
    }

    #[test]
    fn a_full_response_carries_its_headers() {
        let response = full_response(
            StatusCode::FOUND,
            "text/plain",
            &[("Location", "https://example.test/".to_string())],
            "x",
        );
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers().get("location").unwrap(),
            "https://example.test/"
        );
    }

    #[test]
    fn an_invalid_header_value_answers_500_instead_of_panicking() {
        let response = full_response(
            StatusCode::FOUND,
            "text/plain",
            &[("Location", "https://a\r\nb/".to_string())],
            "x",
        );
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(response.headers().get("connection").unwrap(), "close");
        assert!(response.headers().get("location").is_none());
    }
}
