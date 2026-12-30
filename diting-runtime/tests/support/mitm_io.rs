//! Client-side half of the MITM fixture: the in-memory client pipe, the
//! `Events` pump, the per-connection harness, and HTTP/1.1 response parsing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use diting_runtime::mitm::handler::{handle_tcp, handle_tcp_cancellable};
use diting_runtime::mitm::{now_ms, HttpLogSink};
use diting_runtime::netstack::TcpKey;
use diting_runtime::tunnel::gate::FlowContext;
use diting_runtime::tunnel::queue::{Event, Events, FlowKey};
use diting_runtime::tunnel::stats::TunnelCounters;
use diting_runtime::tunnel::Inbound;
use diting_runtime::Engine;
use rustls::pki_types::ServerName;
use smoltcp::wire::IpEndpoint;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

use super::{header_end, root_store_from_pem, tls_client_config_alpn, Origin, TEST_UID};

/// One client connection as seen by `handle_tcp`: bytes flow in through the
/// channel pair and `Event::Write`s come back through the event hub.
pub struct ClientPipe {
    to_server: mpsc::UnboundedSender<ClientToServer>,
    from_server: mpsc::UnboundedReceiver<ServerToClient>,
    pending: Vec<u8>,
    pending_at: usize,
    eof: bool,
}

enum ClientToServer {
    Data(Vec<u8>),
    Eof,
}

pub enum ServerToClient {
    Data(Vec<u8>),
    Eof,
}

impl ClientPipe {
    pub fn send(&self, data: &[u8]) {
        let _ = self.to_server.send(ClientToServer::Data(data.to_vec()));
    }

    pub fn eof(&self) {
        let _ = self.to_server.send(ClientToServer::Eof);
    }
}

impl AsyncRead for ClientPipe {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            if self.pending_at < self.pending.len() {
                let rest = &self.pending[self.pending_at..];
                let take = rest.len().min(buf.remaining());
                buf.put_slice(&rest[..take]);
                self.pending_at += take;
                if self.pending_at == self.pending.len() {
                    self.pending.clear();
                    self.pending_at = 0;
                }
                return std::task::Poll::Ready(Ok(()));
            }
            if self.eof {
                return std::task::Poll::Ready(Ok(()));
            }
            match self.from_server.poll_recv(cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(None) => {
                    self.eof = true;
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(ServerToClient::Data(data))) => {
                    self.pending = data;
                    self.pending_at = 0;
                }
                std::task::Poll::Ready(Some(ServerToClient::Eof)) => {
                    self.eof = true;
                    return std::task::Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for ClientPipe {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if data.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        match self.to_server.send(ClientToServer::Data(data.to_vec())) {
            Ok(()) => std::task::Poll::Ready(Ok(data.len())),
            Err(_) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the client pipe is closed",
            ))),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let _ = self.to_server.send(ClientToServer::Eof);
        std::task::Poll::Ready(Ok(()))
    }
}

type Routes = Arc<Mutex<HashMap<TcpKey, mpsc::UnboundedSender<ServerToClient>>>>;

/// Pumps `Events` from a background thread and routes writes back to the
/// matching client pipe by `TcpKey`. One hub can serve many connections.
pub struct EventHub {
    events: Arc<Events>,
    routes: Routes,
    stop: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    pump: Mutex<Option<JoinHandle<()>>>,
}

impl EventHub {
    pub fn start() -> Arc<EventHub> {
        let events = Arc::new(Events::new(2048));
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let thread_events = Arc::clone(&events);
        let thread_routes = Arc::clone(&routes);
        let thread_stop = Arc::clone(&stop);
        let thread_paused = Arc::clone(&paused);
        let pump = thread::Builder::new()
            .name("mitm-test-pump".to_string())
            .spawn(move || pump_events(thread_events, thread_routes, thread_stop, thread_paused))
            .expect("spawn the event pump");
        Arc::new(EventHub {
            events,
            routes,
            stop,
            paused,
            pump: Mutex::new(Some(pump)),
        })
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
    }

    pub fn events(&self) -> Arc<Events> {
        Arc::clone(&self.events)
    }

    pub fn register(&self, key: TcpKey) -> mpsc::UnboundedReceiver<ServerToClient> {
        let (sender, receiver) = mpsc::unbounded_channel();
        self.routes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(key, sender);
        receiver
    }

    pub fn unregister(&self, key: &TcpKey) {
        self.routes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(key);
    }
}

impl Drop for EventHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.events.close();
        let pump = self
            .pump
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(pump) = pump {
            let _ = pump.join();
        }
    }
}

fn pump_events(
    events: Arc<Events>,
    routes: Routes,
    stop: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) {
        if paused.load(Ordering::Acquire) {
            thread::sleep(Duration::from_millis(2));
            continue;
        }
        let Some(event) = events.pop(Duration::from_millis(20)) else {
            continue;
        };
        match event {
            Event::Write(flow, data, credit) => {
                if let Some(credit) = credit {
                    credit.add_permits(data.len());
                }
                let sender = routes
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .get(&flow.key)
                    .cloned();
                if let Some(sender) = sender {
                    let _ = sender.send(ServerToClient::Data(data));
                }
            }
            Event::CloseWrite(flow) => route_eof(&routes, &flow.key),
            Event::Abort(flow) => route_eof(&routes, &flow.key),
            _ => {}
        }
    }
}

fn route_eof(routes: &Routes, key: &TcpKey) {
    let sender = routes
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(key)
        .cloned();
    if let Some(sender) = sender {
        let _ = sender.send(ServerToClient::Eof);
    }
}

/// One MITM flow wired to the handler, a hub, and a client pipe.
pub struct Harness {
    pub engine: Arc<Engine>,
    pub key: TcpKey,
    pub hub: Arc<EventHub>,
    counters: Arc<TunnelCounters>,
    cancel: Option<watch::Sender<bool>>,
    to_server: mpsc::UnboundedSender<ClientToServer>,
    from_server: Option<mpsc::UnboundedReceiver<ServerToClient>>,
    handler: tokio::task::JoinHandle<()>,
    forwarder: tokio::task::JoinHandle<()>,
}

impl Harness {
    pub fn start(engine: Arc<Engine>, key: TcpKey, app: &str) -> Harness {
        let hub = EventHub::start();
        Harness::start_on(&hub, engine, key, app)
    }

    pub fn start_cancellable(engine: Arc<Engine>, key: TcpKey, app: &str) -> Harness {
        let hub = EventHub::start();
        Harness::start_on_cancellable(&hub, engine, key, app)
    }

    pub fn start_on(hub: &Arc<EventHub>, engine: Arc<Engine>, key: TcpKey, app: &str) -> Harness {
        let (harness, _) = Harness::build(hub, engine, key, app, false);
        harness
    }

    pub fn start_on_cancellable(
        hub: &Arc<EventHub>,
        engine: Arc<Engine>,
        key: TcpKey,
        app: &str,
    ) -> Harness {
        let (harness, _) = Harness::build(hub, engine, key, app, true);
        harness
    }

    fn build(
        hub: &Arc<EventHub>,
        engine: Arc<Engine>,
        key: TcpKey,
        app: &str,
        cancellable: bool,
    ) -> (Harness, Option<watch::Sender<bool>>) {
        let from_server = hub.register(key);
        let events = hub.events();
        let counters = Arc::new(TunnelCounters::default());
        let (inbound_tx, inbound_rx) = mpsc::channel::<Inbound>(64);
        let (to_server, mut from_client) = mpsc::unbounded_channel::<ClientToServer>();
        let forwarder = tokio::spawn(async move {
            while let Some(message) = from_client.recv().await {
                let item = match message {
                    ClientToServer::Data(data) => Inbound::Data(data),
                    ClientToServer::Eof => Inbound::Eof,
                };
                if inbound_tx.send(item).await.is_err() {
                    break;
                }
            }
        });
        let context = FlowContext {
            uid: TEST_UID,
            app: app.to_string(),
        };
        let (handler, cancel) = if cancellable {
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let handler = tokio::spawn(handle_tcp_cancellable(
                Arc::clone(&engine),
                events,
                Arc::clone(&counters),
                FlowKey::new(key, 0),
                context,
                inbound_rx,
                cancel_rx,
            ));
            (handler, Some(cancel_tx))
        } else {
            let handler = tokio::spawn(handle_tcp(
                Arc::clone(&engine),
                events,
                Arc::clone(&counters),
                FlowKey::new(key, 0),
                context,
                inbound_rx,
            ));
            (handler, None)
        };
        let returned = cancel.clone();
        (
            Harness {
                engine,
                key,
                hub: Arc::clone(hub),
                counters,
                cancel,
                to_server,
                from_server: Some(from_server),
                handler,
                forwarder,
            },
            returned,
        )
    }

    pub fn client(&mut self) -> ClientPipe {
        ClientPipe {
            to_server: self.to_server.clone(),
            from_server: self
                .from_server
                .take()
                .expect("the harness hands out one client pipe"),
            pending: Vec::new(),
            pending_at: 0,
            eof: false,
        }
    }

    pub fn counters(&self) -> Arc<TunnelCounters> {
        Arc::clone(&self.counters)
    }

    pub fn cancel_flow(&self) {
        if let Some(cancel) = &self.cancel {
            let _ = cancel.send(true);
        }
    }

    pub async fn wait_handler(&mut self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, &mut self.handler)
            .await
            .is_ok()
    }

    pub fn handler_finished(&self) -> bool {
        self.handler.is_finished()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.handler.abort();
        self.forwarder.abort();
        self.hub.unregister(&self.key);
    }
}

pub fn key_for(local: std::net::SocketAddr, remote_port: u16) -> TcpKey {
    let local: IpEndpoint = local.to_string().parse().expect("local endpoint");
    let remote: IpEndpoint = format!("10.0.0.2:{remote_port}")
        .parse()
        .expect("remote endpoint");
    TcpKey::new(local, remote)
}

/// Builds a minimal TLS 1.2 ClientHello record with SNI and optional ALPN.
/// Useful for asserting exact replay of raw client bytes.
pub fn build_client_hello(host: &str, alpn: &[&str]) -> Vec<u8> {
    build_client_hello_with_padding(host, alpn, 0)
}

/// Like [`build_client_hello`], but appends an ignored padding extension so
/// the record can exceed the 4 KiB peek window or cross TLS record boundaries.
pub fn build_client_hello_with_padding(host: &str, alpn: &[&str], padding: usize) -> Vec<u8> {
    let mut extensions = Vec::new();
    if padding > 0 {
        // padding extension (type 21) — ignored by every parser. It comes
        // before SNI/ALPN so a fixed 4 KiB peek cannot reach the host.
        extensions.extend_from_slice(&0x0015u16.to_be_bytes());
        extensions.extend_from_slice(&(padding as u16).to_be_bytes());
        extensions.resize(extensions.len() + padding, 0);
    }

    // server_name
    let mut sni = Vec::new();
    sni.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes());
    sni.push(0x00);
    sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni.extend_from_slice(host.as_bytes());
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni);

    if !alpn.is_empty() {
        let mut list = Vec::new();
        for protocol in alpn {
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol.as_bytes());
        }
        let mut body = Vec::new();
        body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        body.extend_from_slice(&list);
        extensions.extend_from_slice(&0x0010u16.to_be_bytes());
        extensions.extend_from_slice(&(body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&body);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0); // session id
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1);
    body.push(0); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

pub async fn tls_connect(
    pipe: ClientPipe,
    ca_pem: &str,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<ClientPipe>, String> {
    tls_connect_alpn(pipe, ca_pem, host, &[]).await
}

pub async fn tls_connect_alpn(
    pipe: ClientPipe,
    ca_pem: &str,
    host: &str,
    alpn: &[&str],
) -> Result<tokio_rustls::client::TlsStream<ClientPipe>, String> {
    let config = tls_client_config_alpn(root_store_from_pem(ca_pem), alpn);
    let name = ServerName::try_from(host.to_string()).map_err(|error| error.to_string())?;
    tokio_rustls::TlsConnector::from(config)
        .connect(name, pipe)
        .await
        .map_err(|error| error.to_string())
}

pub async fn h2_sender<S>(
    stream: S,
) -> Result<hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

pub fn h2_get_request(host: &str, path: &str) -> http::Request<http_body_util::Full<bytes::Bytes>> {
    http::Request::builder()
        .method(http::Method::GET)
        .uri(path)
        .header(http::header::HOST, host)
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .expect("h2 request")
}

#[derive(Debug, Clone)]
pub struct H2Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub trailers: Vec<(String, String)>,
}

impl H2Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| key.to_ascii_lowercase() == name)
            .map(|(_, value)| value.as_str())
    }
}

pub async fn h2_get(
    sender: &mut hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>,
    host: &str,
    path: &str,
) -> Result<H2Response, String> {
    h2_send(sender, h2_get_request(host, path)).await
}

pub async fn h2_send(
    sender: &mut hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>,
    request: http::Request<http_body_util::Full<bytes::Bytes>>,
) -> Result<H2Response, String> {
    use http_body_util::BodyExt;
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| error.to_string())?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    let collected = response
        .into_body()
        .collect()
        .await
        .map_err(|error| error.to_string())?;
    let trailers = collected
        .trailers()
        .map(|map| {
            map.iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_string(),
                        String::from_utf8_lossy(value.as_bytes()).into_owned(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(H2Response {
        status,
        headers,
        body: collected.to_bytes().to_vec(),
        trailers,
    })
}

pub fn http_get(host: &str, path: &str, accept: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\n\r\n").into_bytes()
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| key.to_ascii_lowercase() == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Reads HTTP/1.1 responses (content-length, chunked, or until EOF) and keeps
/// leftover bytes for keep-alive connections.
pub struct ResponseReader {
    buffer: Vec<u8>,
}

impl Default for ResponseReader {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponseReader {
    pub fn new() -> ResponseReader {
        ResponseReader { buffer: Vec::new() }
    }

    pub async fn read<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
    ) -> std::io::Result<HttpResponse> {
        let mut scratch = [0u8; 16 * 1024];
        let head_end = loop {
            if let Some(end) = header_end(&self.buffer) {
                break end;
            }
            let read = stream.read(&mut scratch).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed before a response head arrived",
                ));
            }
            self.buffer.extend_from_slice(&scratch[..read]);
        };
        let head = String::from_utf8_lossy(&self.buffer[..head_end]).into_owned();
        self.buffer.drain(..head_end);
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_string(), value.trim().to_string()));
            }
        }
        let lookup = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        };
        let body = if status == 204 || status == 304 {
            Vec::new()
        } else if lookup("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"))
        {
            self.read_chunked(stream, &mut scratch).await?
        } else if let Some(length) =
            lookup("content-length").and_then(|value| value.parse::<usize>().ok())
        {
            self.read_exact(stream, &mut scratch, length).await?
        } else {
            let mut body = std::mem::take(&mut self.buffer);
            loop {
                let read = stream.read(&mut scratch).await?;
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&scratch[..read]);
            }
            body
        };
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }

    async fn read_exact<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        scratch: &mut [u8],
        length: usize,
    ) -> std::io::Result<Vec<u8>> {
        while self.buffer.len() < length {
            let read = stream.read(scratch).await?;
            if read == 0 {
                break;
            }
            self.buffer.extend_from_slice(&scratch[..read]);
        }
        let take = length.min(self.buffer.len());
        Ok(self.buffer.drain(..take).collect())
    }

    async fn read_chunked<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        scratch: &mut [u8],
    ) -> std::io::Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let line_end = loop {
                if let Some(end) = self.buffer.windows(2).position(|window| window == b"\r\n") {
                    break end;
                }
                let read = stream.read(scratch).await?;
                if read == 0 {
                    return Ok(body);
                }
                self.buffer.extend_from_slice(&scratch[..read]);
            };
            let line = String::from_utf8_lossy(&self.buffer[..line_end]).into_owned();
            self.buffer.drain(..line_end + 2);
            let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
                .unwrap_or(0);
            if size == 0 {
                // consume the trailing CRLF (or trailer headers) after the last chunk
                loop {
                    let end = loop {
                        if let Some(end) =
                            self.buffer.windows(2).position(|window| window == b"\r\n")
                        {
                            break end;
                        }
                        let read = stream.read(scratch).await?;
                        if read == 0 {
                            return Ok(body);
                        }
                        self.buffer.extend_from_slice(&scratch[..read]);
                    };
                    let trailer = self.buffer[..end].to_vec();
                    self.buffer.drain(..end + 2);
                    if trailer.is_empty() {
                        return Ok(body);
                    }
                }
            }
            let chunk = self.read_exact(stream, scratch, size).await?;
            body.extend_from_slice(&chunk);
            self.read_exact(stream, scratch, 2).await?;
        }
    }
}

/// Records every `HttpLogSink::event` so tests can assert outcomes.
#[derive(Clone, Default)]
pub struct RecordingLog {
    events: Arc<Mutex<Vec<LogRow>>>,
}

/// One recorded `log_http` row: package, authority, protocol, outcome, rule.
pub type LogRow = (String, String, String, String, String);

impl RecordingLog {
    pub fn new() -> RecordingLog {
        RecordingLog::default()
    }

    pub fn entries(&self) -> Vec<LogRow> {
        self.events
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn outcomes(&self) -> Vec<String> {
        self.entries().into_iter().map(|entry| entry.3).collect()
    }

    pub fn has(&self, authority: &str, outcome: &str) -> bool {
        self.entries()
            .iter()
            .any(|entry| entry.1 == authority && entry.3 == outcome)
    }
}

impl HttpLogSink for RecordingLog {
    fn event(&self, package: &str, authority: &str, protocol: &str, outcome: &str, rule: &str) {
        self.events
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push((
                package.to_string(),
                authority.to_string(),
                protocol.to_string(),
                outcome.to_string(),
                rule.to_string(),
            ));
    }
}

/// Creates a scratch certificate directory unique to this test.
pub fn scratch_cert_dir(name: &str) -> String {
    let dir = std::env::temp_dir().join(format!(
        "diting-mitm-matrix-{name}-{}-{}",
        std::process::id(),
        now_ms()
    ));
    dir.to_string_lossy().into_owned()
}

pub async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<HttpResponse> {
    let mut reader = ResponseReader::new();
    reader.read(stream).await
}

pub async fn wait_for_origin(origin: &Origin, expected: usize, timeout: Duration) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let received = origin.received();
        if received.len() >= expected {
            return received;
        }
        if tokio::time::Instant::now() >= deadline {
            return received;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

pub async fn connect_origin(addr: std::net::SocketAddr) -> TcpStream {
    TcpStream::connect(addr).await.expect("connect the origin")
}
