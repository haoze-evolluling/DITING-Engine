use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use diting_upstream_core::doh::{should_retry, status_kind, StatusKind};
use diting_upstream_core::tuning::TUNING;
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tower_service::Service;

use crate::resolver::dial::Dialer;
use crate::resolver::trust::UpstreamTrust;

pub const DNS_MESSAGE: &str = "application/dns-message";

pub struct DohClient {
    client: Client<DohConnector, Full<Bytes>>,
}

impl DohClient {
    pub fn new(trust: Arc<UpstreamTrust>, dialer: Dialer, host_count: usize) -> Self {
        let connector = DohConnector {
            tls: trust.client_config(&crate::resolver::trust::DOH_ALPN),
            dialer,
        };
        let max_idle_per_host = pool_max_idle_per_host(
            TUNING.doh_max_idle_conns,
            TUNING.doh_max_idle_conns_per_host,
            host_count,
        );
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_nanos(
                TUNING.doh_idle_conn_timeout_ns.max(1) as u64
            ))
            .pool_max_idle_per_host(max_idle_per_host)
            .build(connector);
        Self { client }
    }

    pub async fn query(&self, uri: &Uri, query: &[u8]) -> Result<Vec<u8>, String> {
        let budget = Duration::from_nanos(TUNING.query_timeout_doh_ns.max(1) as u64);
        let retry_delay = Duration::from_nanos(TUNING.doh_retry_delay_ns.max(1) as u64);

        let mut response = None;
        for attempt in 1..=2u32 {
            let request = match build_request(uri, query) {
                Ok(request) => request,
                Err(error) => return Err(error),
            };
            match tokio::time::timeout(budget, self.client.request(request)).await {
                Ok(Ok(answer)) => {
                    response = Some(answer);
                    break;
                }
                Ok(Err(error)) => {
                    let text = error.to_string();
                    if should_retry(attempt, &text) {
                        tokio::time::sleep(retry_delay).await;
                        continue;
                    }
                    return Err(format!("DoH request failed: {text}"));
                }
                Err(_) => return Err("DoH request failed: timed out".to_string()),
            }
        }
        let Some(response) = response else {
            return Err("DoH request failed: no response".to_string());
        };

        match status_kind(response.status().as_u16() as i32) {
            StatusKind::Ok => {}
            StatusKind::RateLimited => return Err("DoH rate limited (403)".to_string()),
            StatusKind::Other => return Err(format!("DoH status {}", response.status().as_u16())),
        }

        let limit = TUNING.max_read_bytes.max(1) as usize;
        let mut body = response.into_body();
        let mut out = Vec::new();
        while out.len() < limit {
            let Some(frame) = body.frame().await else {
                break;
            };
            let frame = frame.map_err(|error| format!("DoH read: {error}"))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if append_limited(&mut out, &data, limit) {
                break;
            }
        }
        Ok(out)
    }
}

fn pool_max_idle_per_host(total: i64, per_host: i64, host_count: usize) -> usize {
    let total = total.max(1) as usize;
    let per_host = per_host.max(1) as usize;
    let hosts = host_count.max(1);
    if hosts > total {
        return 0;
    }
    per_host.min(total / hosts).max(1)
}

fn append_limited(out: &mut Vec<u8>, chunk: &[u8], limit: usize) -> bool {
    let remaining = limit.saturating_sub(out.len());
    let take = remaining.min(chunk.len());
    out.extend_from_slice(&chunk[..take]);
    out.len() >= limit
}

fn build_request(uri: &Uri, query: &[u8]) -> Result<Request<Full<Bytes>>, String> {
    Request::builder()
        .method(Method::POST)
        .uri(uri.clone())
        .header(http::header::CONTENT_TYPE, DNS_MESSAGE)
        .header(http::header::ACCEPT, DNS_MESSAGE)
        .body(Full::new(Bytes::copy_from_slice(query)))
        .map_err(|error| format!("DoH request: {error}"))
}

#[derive(Clone)]
struct DohConnector {
    tls: Arc<ClientConfig>,
    dialer: Dialer,
}

impl Service<Uri> for DohConnector {
    type Response = TokioIo<TlsIo>;
    type Error = io::Error;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, io::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls = Arc::clone(&self.tls);
        let dialer = self.dialer.clone();
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DoH URL has no host"))?
                .to_string();
            let port = uri.port_u16().unwrap_or(443);
            let tcp = dialer
                .connect_tcp(&host, &port.to_string())
                .await
                .map_err(io::Error::other)?;
            let name = ServerName::try_from(host)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let stream = TlsConnector::from(tls).connect(name, tcp).await?;
            let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
            Ok(TokioIo::new(TlsIo { stream, h2 }))
        })
    }
}

struct TlsIo {
    stream: TlsStream<TcpStream>,
    h2: bool,
}

impl AsyncRead for TlsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Connection for TlsIo {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        if self.h2 {
            connected.negotiated_h2()
        } else {
            connected
        }
    }
}

impl fmt::Debug for TlsIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsIo")
            .field("h2", &self.h2)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{append_limited, pool_max_idle_per_host};

    #[test]
    fn the_total_idle_budget_is_split_across_hosts() {
        assert_eq!(pool_max_idle_per_host(5, 2, 1), 2);
        assert_eq!(pool_max_idle_per_host(5, 2, 2), 2);
        assert_eq!(pool_max_idle_per_host(5, 2, 3), 1);
        assert_eq!(pool_max_idle_per_host(5, 2, 6), 0);
        assert_eq!(pool_max_idle_per_host(0, 0, 1), 1);
        assert_eq!(pool_max_idle_per_host(1, 4, 1), 1);
    }

    #[test]
    fn limited_append_stops_at_the_cap() {
        let mut out = Vec::new();
        assert!(!append_limited(&mut out, b"abc", 5));
        assert_eq!(out, b"abc");
        assert!(append_limited(&mut out, b"defg", 5));
        assert_eq!(out, b"abcde");
        assert!(append_limited(&mut out, b"more", 5));
        assert_eq!(out, b"abcde");
    }
}
