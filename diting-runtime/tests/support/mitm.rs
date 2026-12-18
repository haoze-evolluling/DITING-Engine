//! Loopback MITM fixture: local HTTP/HTTPS origin, in-memory client pipe, and
//! an event pump that feeds `Events` writes back to the test client.
//!
//! Nothing here touches the network beyond `127.0.0.1`; every connection is
//! driven through `mitm::handler::handle_tcp` exactly like the tunnel does.

#![allow(dead_code)]

use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use diting_cert_core::ca::CertAuthority;
use diting_runtime::mitm::http::BoxError;
use diting_runtime::mitm::now_ms;
use diting_runtime::resolver::UpstreamTrust;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;

#[path = "mitm_io.rs"]
mod io;
pub use io::*;

pub const TEST_UID: i32 = 1000;
pub const TEST_APP: &str = "com.example.app";

/// A throwaway CA that issues leaves for loopback origins and signs the
/// upstream trust used by the MITM session.
pub struct TestAuthority {
    authority: CertAuthority,
    now: i64,
}

impl TestAuthority {
    pub fn new() -> TestAuthority {
        let now = now_ms() / 1000;
        let authority = CertAuthority::generate(now)
            .expect("mint the test CA")
            .authority;
        TestAuthority { authority, now }
    }

    pub fn ca_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.authority.ca_der().to_vec())
    }

    pub fn trust(&self) -> UpstreamTrust {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_der()).expect("add the test CA");
        UpstreamTrust::from_roots(roots)
    }

    fn leaf(&self, host: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        self.leaf_with_policies(host, &[])
    }

    fn leaf_with_policies(
        &self,
        host: &str,
        policies: &[&str],
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let issued = self
            .authority
            .issue_with_policies(host, self.now, policies)
            .expect("issue a leaf");
        let chain =
            rustls_pemfile::certs(&mut std::io::BufReader::new(issued.chain_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .expect("parse the leaf chain");
        let key =
            rustls_pemfile::private_key(&mut std::io::BufReader::new(issued.key_pem.as_bytes()))
                .expect("parse the leaf key")
                .expect("the leaf key exists");
        (chain, key)
    }

    pub fn server_config(&self, host: &str) -> Arc<rustls::ServerConfig> {
        self.server_config_alpn(host, &[])
    }

    pub fn server_config_alpn(&self, host: &str, alpn: &[&str]) -> Arc<rustls::ServerConfig> {
        let (chain, key) = self.leaf(host);
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the default versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("the leaf signs the origin");
        config.alpn_protocols = alpn.iter().map(|value| value.as_bytes().to_vec()).collect();
        Arc::new(config)
    }

    pub fn server_config_mtls(&self, host: &str) -> Arc<rustls::ServerConfig> {
        let (chain, key) = self.leaf(host);
        let mut verifier_roots = RootCertStore::empty();
        verifier_roots
            .add(self.ca_der())
            .expect("trust the test CA");
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(verifier_roots))
            .allow_unauthenticated()
            .build()
            .expect("client verifier");
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the default versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .expect("the leaf signs the origin");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    pub fn server_config_ev(&self, host: &str) -> Arc<rustls::ServerConfig> {
        let (chain, key) = self.leaf_with_policies(host, &["2.23.140.1.1"]);
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports the default versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("the leaf signs the origin");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }
}

pub fn root_store_from_pem(pem: &str) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_bytes())).flatten() {
        roots.add(cert).expect("add the CA certificate");
    }
    roots
}

pub fn tls_client_config(roots: RootCertStore) -> Arc<rustls::ClientConfig> {
    tls_client_config_alpn(roots, &[])
}

pub fn tls_client_config_alpn(roots: RootCertStore, alpn: &[&str]) -> Arc<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the ring provider supports the default versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|value| value.as_bytes().to_vec()).collect();
    Arc::new(config)
}

/// A canned HTTP/1.1 origin reply.
#[derive(Clone)]
pub struct HttpReply {
    pub status: u16,
    pub reason: String,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpReply {
    pub fn html(body: &str) -> HttpReply {
        HttpReply::with_type(200, "OK", "text/html; charset=utf-8", body.as_bytes())
    }

    pub fn text(body: &str) -> HttpReply {
        HttpReply::with_type(200, "OK", "text/plain; charset=utf-8", body.as_bytes())
    }

    pub fn bytes(body: Vec<u8>) -> HttpReply {
        HttpReply::with_type(200, "OK", "application/octet-stream", &body)
    }

    pub fn with_type(status: u16, reason: &str, content_type: &str, body: &[u8]) -> HttpReply {
        HttpReply {
            status,
            reason: reason.to_string(),
            content_type: content_type.to_string(),
            headers: Vec::new(),
            body: body.to_vec(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> HttpReply {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn encode(&self, close: bool) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
            if close { "close" } else { "keep-alive" }
        );
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

#[derive(Clone)]
pub enum HyperReply {
    Fixed(HttpReply),
    Route(Vec<(String, HttpReply)>),
    Trailers {
        reply: HttpReply,
        trailers: Vec<(String, String)>,
    },
    Stream {
        content_type: String,
        headers: Vec<(String, String)>,
        chunks: Vec<Vec<u8>>,
        delay: Duration,
        trailers: Vec<(String, String)>,
    },
}

pub enum OriginMode {
    /// Record every received byte and never reply.
    Record,
    /// Record every received byte and reply once after the first chunk.
    RawReply(Vec<u8>),
    /// Record the raw bytes before TLS, then answer HTTP/1.1 with the canned reply.
    TlsHttp(HttpReply),
    /// Answer HTTP/1.1 requests with the canned reply, keeping the connection alive.
    Http(HttpReply),
    /// Pick a reply by request path prefix, falling back to the last entry.
    HttpRoute(Vec<(String, HttpReply)>),
    /// Complete an HTTP/1.1 protocol upgrade and echo bytes on the upgraded stream.
    UpgradeEcho,
    /// Answer with hyper over HTTP/1.1 or the negotiated ALPN (HTTP/2).
    Hyper(HyperReply),
}

/// A loopback origin server that records everything the MITM sends it.
pub struct Origin {
    pub addr: std::net::SocketAddr,
    received: Arc<Mutex<Vec<u8>>>,
    connections: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Origin {
    pub async fn start_plain(mode: OriginMode) -> Origin {
        Origin::start(None, mode).await
    }

    pub async fn start_tls(host: &str, authority: &TestAuthority, mode: OriginMode) -> Origin {
        Origin::start(Some(authority.server_config(host)), mode).await
    }

    pub async fn start_tls_alpn(
        host: &str,
        authority: &TestAuthority,
        mode: OriginMode,
        alpn: &[&str],
    ) -> Origin {
        Origin::start(Some(authority.server_config_alpn(host, alpn)), mode).await
    }

    pub async fn start_tls_mtls(host: &str, authority: &TestAuthority, mode: OriginMode) -> Origin {
        Origin::start(Some(authority.server_config_mtls(host)), mode).await
    }

    pub async fn start_tls_ev(host: &str, authority: &TestAuthority, mode: OriginMode) -> Origin {
        Origin::start(Some(authority.server_config_ev(host)), mode).await
    }

    async fn start(tls: Option<Arc<rustls::ServerConfig>>, mode: OriginMode) -> Origin {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the loopback origin");
        let addr = listener.local_addr().expect("the origin address");
        let received = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let received_task = Arc::clone(&received);
        let connections_task = Arc::clone(&connections);
        let active_task = Arc::clone(&active);
        let stop_task = Arc::clone(&stop);
        let mode = Arc::new(mode);
        let task = tokio::spawn(async move {
            while !stop_task.load(Ordering::Acquire) {
                let accepted = tokio::select! {
                    result = listener.accept() => result,
                    _ = tokio::time::sleep(Duration::from_millis(20)) => continue,
                };
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                connections_task.fetch_add(1, Ordering::Relaxed);
                active_task.fetch_add(1, Ordering::Relaxed);
                let active_guard = ActiveConnection(Arc::clone(&active_task));
                let mode = Arc::clone(&mode);
                let received = Arc::clone(&received_task);
                let tls = tls.clone();
                tokio::spawn(async move {
                    let _active = active_guard;
                    if let Some(config) = tls {
                        let record_raw = matches!(*mode, OriginMode::TlsHttp(_));
                        if record_raw {
                            let (stream, raw) =
                                record_before_tls(stream, Arc::clone(&received)).await;
                            let acceptor = tokio_rustls::TlsAcceptor::from(config);
                            if let Ok(stream) = acceptor.accept(stream).await {
                                serve_origin(stream, &mode, received).await;
                            }
                            drop(raw);
                        } else {
                            let acceptor = tokio_rustls::TlsAcceptor::from(config);
                            if let Ok(stream) = acceptor.accept(stream).await {
                                let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                                if let OriginMode::Hyper(reply) = &*mode {
                                    serve_hyper(stream, h2, reply.clone()).await;
                                } else {
                                    serve_origin(stream, &mode, received).await;
                                }
                            }
                        }
                    } else if let OriginMode::Hyper(reply) = &*mode {
                        serve_hyper(stream, false, reply.clone()).await;
                    } else {
                        serve_origin(stream, &mode, received).await;
                    }
                });
            }
        });
        Origin {
            addr,
            received,
            connections,
            active,
            stop,
            task,
        }
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    pub fn active_connections(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn received(&self) -> Vec<u8> {
        self.received
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn clear(&self) {
        self.received
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }

    /// Asserts that the origin saw exactly the bytes the client sent.
    pub fn assert_replayed(&self, sent: &[u8]) {
        let received = self.received();
        assert_eq!(
            received, sent,
            "the replayed stream must be byte-for-byte identical"
        );
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.task.abort();
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.stop();
    }
}

struct ActiveConnection(Arc<AtomicUsize>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn serve_origin<S>(mut stream: S, mode: &OriginMode, received: Arc<Mutex<Vec<u8>>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer: Vec<u8> = Vec::new();
    let mut scratch = [0u8; 16 * 1024];
    let mut replied = false;
    loop {
        let read = match stream.read(&mut scratch).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        received
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .extend_from_slice(&scratch[..read]);
        match mode {
            OriginMode::Record => {}
            OriginMode::RawReply(reply) => {
                if !replied {
                    replied = true;
                    if stream.write_all(reply).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
            }
            OriginMode::Http(reply) | OriginMode::TlsHttp(reply) => {
                buffer.extend_from_slice(&scratch[..read]);
                while let Some(end) = header_end(&buffer) {
                    let request: Vec<u8> = buffer.drain(..end).collect();
                    let close = String::from_utf8_lossy(&request)
                        .to_ascii_lowercase()
                        .contains("connection: close");
                    if stream.write_all(&reply.encode(close)).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    if close {
                        return;
                    }
                }
            }
            OriginMode::HttpRoute(routes) => {
                buffer.extend_from_slice(&scratch[..read]);
                while let Some(end) = header_end(&buffer) {
                    let request: Vec<u8> = buffer.drain(..end).collect();
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let close = text.to_ascii_lowercase().contains("connection: close");
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let reply = routes
                        .iter()
                        .find(|(prefix, _)| path.starts_with(prefix))
                        .map(|(_, reply)| reply)
                        .or_else(|| routes.last().map(|(_, reply)| reply));
                    let Some(reply) = reply else {
                        return;
                    };
                    if stream.write_all(&reply.encode(close)).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    if close {
                        return;
                    }
                }
            }
            OriginMode::UpgradeEcho => {
                if replied {
                    if stream.write_all(&scratch[..read]).await.is_err() {
                        return;
                    }
                    continue;
                }
                buffer.extend_from_slice(&scratch[..read]);
                if let Some(end) = header_end(&buffer) {
                    if stream
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                        )
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if stream.write_all(&buffer[end..]).await.is_err() {
                        return;
                    }
                    replied = true;
                    buffer.clear();
                }
            }
            OriginMode::Hyper(_) => {}
        }
    }
}

fn base_builder(reply: &HttpReply) -> http::response::Builder {
    let status = StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status);
    if !reply.content_type.is_empty() {
        builder = builder.header(http::header::CONTENT_TYPE, &reply.content_type);
    }
    for (name, value) in &reply.headers {
        builder = builder.header(name, value);
    }
    builder
}

fn fixed_body(bytes: Vec<u8>) -> UnsyncBoxBody<Bytes, BoxError> {
    Full::new(Bytes::from(bytes))
        .map_err(|never| -> BoxError { match never {} })
        .boxed_unsync()
}

fn select_fixed(reply: &HyperReply, request: &Request<Incoming>) -> HttpReply {
    match reply {
        HyperReply::Fixed(reply) => reply.clone(),
        HyperReply::Route(routes) => {
            let path = request.uri().path();
            routes
                .iter()
                .find(|(prefix, _)| path.starts_with(prefix))
                .map(|(_, reply)| reply)
                .or_else(|| routes.last().map(|(_, reply)| reply))
                .cloned()
                .unwrap_or_else(|| HttpReply::text(""))
        }
        HyperReply::Trailers { reply, .. } => reply.clone(),
        HyperReply::Stream { .. } => HttpReply::text(""),
    }
}

fn trailer_map(trailers: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in trailers {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(value),
        ) {
            map.insert(name, value);
        }
    }
    map
}

fn frame_stream(
    reply: HttpReply,
    chunks: Vec<Vec<u8>>,
    delay: Duration,
    trailers: Vec<(String, String)>,
    head: bool,
) -> UnsyncBoxBody<Bytes, BoxError> {
    if head || matches!(reply.status, 204 | 304) || (100..200).contains(&reply.status) {
        return fixed_body(Vec::new());
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
    tokio::spawn(async move {
        for (index, chunk) in chunks.into_iter().enumerate() {
            if index > 0 && !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if tx.send(Ok(Frame::data(Bytes::from(chunk)))).await.is_err() {
                return;
            }
        }
        if !trailers.is_empty() {
            let _ = tx.send(Ok(Frame::trailers(trailer_map(&trailers)))).await;
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|frame| (frame, rx))
    });
    StreamBody::new(stream).boxed_unsync()
}

fn hyper_answer(
    reply: &HyperReply,
    request: &Request<Incoming>,
) -> Response<UnsyncBoxBody<Bytes, BoxError>> {
    let head = request.method() == http::Method::HEAD;
    match reply {
        HyperReply::Stream {
            content_type,
            headers,
            chunks,
            delay,
            trailers,
        } => {
            let fixed = HttpReply {
                status: 200,
                reason: "OK".to_string(),
                content_type: content_type.clone(),
                headers: headers.clone(),
                body: Vec::new(),
            };
            let mut builder = base_builder(&fixed);
            if !trailers.is_empty() {
                let names = trailers
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                builder = builder.header(http::header::TRAILER, names);
            }
            if head || matches!(fixed.status, 204 | 304) {
                return builder
                    .body(fixed_body(Vec::new()))
                    .expect("stream response");
            }
            let body = frame_stream(fixed, chunks.clone(), *delay, trailers.clone(), head);
            builder.body(body).expect("stream response")
        }
        HyperReply::Trailers { reply, trailers } => {
            let mut builder = base_builder(reply);
            if !trailers.is_empty() {
                let names = trailers
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                builder = builder.header(http::header::TRAILER, names);
            }
            if head || matches!(reply.status, 204 | 304) {
                return builder
                    .body(fixed_body(Vec::new()))
                    .expect("trailer response");
            }
            let body = frame_stream(
                reply.clone(),
                vec![reply.body.clone()],
                Duration::ZERO,
                trailers.clone(),
                head,
            );
            builder.body(body).expect("trailer response")
        }
        _ => {
            let reply = select_fixed(reply, request);
            let mut builder = base_builder(&reply);
            let status =
                StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            if status != StatusCode::NO_CONTENT && status != StatusCode::NOT_MODIFIED {
                builder = builder.header(http::header::CONTENT_LENGTH, reply.body.len());
            }
            let body =
                if head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
                    Vec::new()
                } else {
                    reply.body
                };
            builder.body(fixed_body(body)).expect("hyper response")
        }
    }
}

async fn serve_hyper<S>(stream: S, h2: bool, reply: HyperReply)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let reply = Arc::new(reply);
    let service = service_fn(move |request: Request<Incoming>| {
        let reply = Arc::clone(&reply);
        async move { Ok::<_, Infallible>(hyper_answer(&reply, &request)) }
    });
    if h2 {
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    } else {
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }
}

/// Reads the first flight from the peer and records it, then hands the stream
/// back so the TLS acceptor can consume the very same bytes.
async fn record_before_tls<S>(
    mut stream: S,
    received: Arc<Mutex<Vec<u8>>>,
) -> (RecordedStream<S>, Vec<u8>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut scratch = [0u8; 16 * 1024];
    let mut recorded = Vec::new();
    loop {
        let read = match stream.read(&mut scratch).await {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        recorded.extend_from_slice(&scratch[..read]);
        // Stop as soon as a full ClientHello record is in hand.
        if recorded.len() >= 5 {
            let record_len = usize::from(u16::from_be_bytes([recorded[3], recorded[4]]));
            if recorded.len() >= 5 + record_len {
                break;
            }
        }
    }
    received
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .extend_from_slice(&recorded);
    let stream = RecordedStream {
        inner: stream,
        prefix: recorded.clone(),
        at: 0,
    };
    (stream, recorded)
}

/// Replays the recorded prefix to the inner stream, then passes it through.
struct RecordedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    at: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.at < self.prefix.len() {
            let rest = &self.prefix[self.at..];
            let take = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..take]);
            self.at += take;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}
