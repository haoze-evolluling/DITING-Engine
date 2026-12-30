use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::engine::Engine;
use crate::mitm::cancel::Cancel;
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
    if host.is_empty() || !engine.policy().is_active() || !engine.policy().has_rules() {
        return None;
    }
    let verdict = engine.policy().evaluate(&host, package, 0)?;
    let reason = crate::pause::effective_block(
        verdict.blocked,
        &verdict.reason,
        engine.block_paused(),
        engine.allowlist_only(),
    )?;
    Some(if reason.is_empty() {
        "domain_rule".to_string()
    } else {
        reason
    })
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn parse_authority(value: &str, default_port: u16) -> Result<(String, u16), &'static str> {
    let value = value.trim();
    if value.is_empty()
        || !value.is_ascii()
        || value.chars().any(|c| {
            c.is_ascii_whitespace() || c.is_control() || matches!(c, '@' | '*' | '/' | '\\')
        })
    {
        return Err("invalid_host");
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err("invalid_host");
        };
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| "invalid_host")?;
        let port = if tail.is_empty() {
            default_port
        } else {
            let Some(port) = tail.strip_prefix(':') else {
                return Err("invalid_host");
            };
            parse_port(port)?
        };
        (host, port)
    } else if let Some((host, port)) = value.rsplit_once(':') {
        if host.contains(':') {
            return Err("invalid_host");
        }
        (host, parse_port(port)?)
    } else {
        (value, default_port)
    };
    let host = normalize_host(host);
    if host.is_empty()
        || host.starts_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'))
    {
        return Err("invalid_host");
    }
    Ok((host, port))
}

fn parse_port(port: &str) -> Result<u16, &'static str> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid_host");
    }
    port.parse::<u16>().map_err(|_| "invalid_host")
}

fn authority_value(host: &str, port: u16, default_port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    }
}

pub fn target<B>(
    request: &Request<B>,
    flow_host: &str,
    default_port: u16,
) -> Result<(String, u16), &'static str> {
    let mut host_values = request.headers().get_all(http::header::HOST).iter();
    let header_value = host_values.next();
    if host_values.next().is_some() {
        return Err("duplicate_host");
    }
    let header = match header_value {
        Some(value) => {
            let text = value.to_str().map_err(|_| "invalid_host")?;
            Some(parse_authority(text, default_port)?)
        }
        None => None,
    };
    let uri = match request.uri().authority() {
        Some(authority) => Some(parse_authority(authority.as_str(), default_port)?),
        None => None,
    };
    if let (Some((uri_host, uri_port)), Some((header_host, header_port))) = (&uri, &header) {
        if uri_host != header_host || uri_port != header_port {
            return Err("host_mismatch");
        }
    }
    let (host, port) = match (uri, header) {
        (Some(target), _) => target,
        (None, Some(target)) => target,
        (None, None) => (normalize_host(flow_host), default_port),
    };
    let flow_host = normalize_host(flow_host);
    if flow_host.is_empty() || host != flow_host {
        return Err("host_mismatch");
    }
    Ok((host, port))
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
    let authority = authority_value(host, port, default_port);
    let value = http::header::HeaderValue::from_str(&authority)
        .map_err(|error| format!("Host header: {error}"))?;
    parts.headers.insert(http::header::HOST, value);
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
        "proxy-authenticate",
        "proxy-authorization",
        "trailer",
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
    fn proxy_credentials_and_trailer_headers_are_dropped() {
        let mut headers = HeaderMap::new();
        headers.insert("proxy-authorization", "Basic c2VjcmV0".parse().unwrap());
        headers.insert("proxy-authenticate", "Basic realm=\"x\"".parse().unwrap());
        headers.insert("trailer", "x-checksum".parse().unwrap());
        headers.insert(http::header::HOST, "example.test".parse().unwrap());
        strip_hop_by_hop(&mut headers);
        assert!(headers.get("proxy-authorization").is_none());
        assert!(headers.get("proxy-authenticate").is_none());
        assert!(headers.get("trailer").is_none());
        assert_eq!(headers.get(http::header::HOST).unwrap(), "example.test");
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

    fn request_with(uri: &str, hosts: &[&str]) -> Request<()> {
        let mut request = Request::new(());
        *request.uri_mut() = uri.parse().expect("uri");
        for host in hosts {
            request
                .headers_mut()
                .append(http::header::HOST, host.parse().expect("host"));
        }
        request
    }

    #[test]
    fn a_matching_host_and_authority_resolve_the_target() {
        let request = request_with("http://Allowed.Example./path", &["allowed.example."]);
        assert_eq!(
            target(&request, "allowed.example", 80),
            Ok(("allowed.example".to_string(), 80))
        );
        let request = request_with(
            "http://allowed.example:8080/path",
            &["allowed.example:8080"],
        );
        assert_eq!(
            target(&request, "allowed.example", 80),
            Ok(("allowed.example".to_string(), 8080))
        );
        let request = request_with("/path", &["allowed.example"]);
        assert_eq!(
            target(&request, "allowed.example", 443),
            Ok(("allowed.example".to_string(), 443))
        );
    }

    #[test]
    fn a_host_header_that_disagrees_with_the_authority_is_rejected() {
        let request = request_with("http://allowed.example/", &["blocked.example"]);
        assert_eq!(
            target(&request, "allowed.example", 80),
            Err("host_mismatch")
        );
    }

    #[test]
    fn duplicate_host_headers_are_rejected() {
        let request = request_with("/", &["allowed.example", "blocked.example"]);
        assert_eq!(
            target(&request, "allowed.example", 443),
            Err("duplicate_host")
        );
    }

    #[test]
    fn decorated_or_invalid_hosts_are_rejected() {
        for host in [
            "allowed.example@blocked.example",
            "blocked.example:abc",
            "blocked.example:80:90",
            "*.allowed.example",
        ] {
            let request = request_with("/", &[host]);
            assert_eq!(
                target(&request, "allowed.example", 443),
                Err("invalid_host"),
                "{host}"
            );
        }
    }

    #[test]
    fn a_request_for_another_flow_host_is_rejected() {
        let request = request_with("/", &["blocked.example"]);
        assert_eq!(
            target(&request, "allowed.example", 443),
            Err("host_mismatch")
        );
        let request = request_with("http://blocked.example/", &[]);
        assert_eq!(
            target(&request, "allowed.example", 443),
            Err("host_mismatch")
        );
    }

    #[test]
    fn normalize_request_rewrites_host_to_the_validated_authority() {
        let request = request_with("/path?x=1", &["Allowed.Example.:8080"]);
        let normalized =
            normalize_request(request, "allowed.example", 8080, 80).expect("normalize");
        assert_eq!(normalized.uri().to_string(), "/path?x=1");
        assert_eq!(
            normalized
                .headers()
                .get_all(http::header::HOST)
                .iter()
                .count(),
            1
        );
        assert_eq!(
            normalized.headers().get(http::header::HOST).unwrap(),
            "allowed.example:8080"
        );

        let request = request_with("/", &["allowed.example", "allowed.example"]);
        let normalized =
            normalize_request(request, "allowed.example", 443, 443).expect("normalize");
        assert_eq!(
            normalized.headers().get(http::header::HOST).unwrap(),
            "allowed.example"
        );
        assert_eq!(
            normalized
                .headers()
                .get_all(http::header::HOST)
                .iter()
                .count(),
            1
        );
    }

    #[test]
    fn domain_blocked_honors_pause_and_allowlist_only() {
        let engine = Engine::new();
        let error = engine.apply_rule_snapshot(
            r#"{"filterEnabled":true,"globalAllow":["allowed.example"],"globalBlock":["blocked.example"]}"#,
        );
        assert!(error.is_empty(), "{error}");
        assert_eq!(
            domain_blocked(&engine, "blocked.example", "app").as_deref(),
            Some("blocked.example")
        );
        assert_eq!(domain_blocked(&engine, "allowed.example", "app"), None);
        engine.set_block_pause_until(crate::engine::now_ms() + 60_000);
        assert_eq!(domain_blocked(&engine, "blocked.example", "app"), None);
        engine.set_block_pause_until(0);
        engine.set_allowlist_only(true);
        assert_eq!(
            domain_blocked(&engine, "other.example", "app").as_deref(),
            Some("allowlist_only")
        );
        assert_eq!(domain_blocked(&engine, "allowed.example", "app"), None);
    }
}
