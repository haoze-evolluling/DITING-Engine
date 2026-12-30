use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Incoming};
use hyper::client::conn::TrySendError;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::engine::Engine;
use crate::mitm::activity::{guarded, idle_watch, Activity, ActivityGuard};
use crate::mitm::cancel::Cancel;
use crate::mitm::http::{
    is_upgrade_request, normalize_request, strip_hop_by_hop, target, BoxError, Protocol,
    ResponseBody,
};
use crate::mitm::inject;
use crate::mitm::limits::{idle_timeout_response_body, LimitedBody};
use crate::mitm::local;
use crate::mitm::settings::{MitmSettings, SettingsSnapshot};
use crate::outbound::Route;

pub use crate::mitm::activity::SESSION_IDLE_TIMEOUT;
const MAX_IDLE_PER_KEY: usize = 2;
const MAX_UPGRADES: usize = 256;

pub type RequestBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;
pub trait UpstreamStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> UpstreamStream for T {}
pub type UpstreamIo = Box<dyn UpstreamStream>;

pub struct Dialed {
    pub stream: UpstreamIo,
    pub h2: bool,
}

#[derive(Debug)]
pub enum DialError {
    Refused(&'static str),
    Timeout(&'static str),
    Other(String),
}

pub type DialFuture = Pin<Box<dyn Future<Output = Result<Dialed, DialError>> + Send>>;
pub type UpstreamDialer = Arc<dyn Fn(bool) -> DialFuture + Send + Sync>;

type PoolLock = StdMutex<HashMap<PoolKey, Vec<UpConn>>>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub route: Route,
}

enum Sender {
    H1(hyper::client::conn::http1::SendRequest<RequestBody>),
    H2(hyper::client::conn::http2::SendRequest<RequestBody>),
}

struct UpConn {
    sender: Sender,
}

impl UpConn {
    fn is_h2(&self) -> bool {
        matches!(self.sender, Sender::H2(_))
    }

    fn is_closed(&self) -> bool {
        match &self.sender {
            Sender::H1(sender) => sender.is_closed(),
            Sender::H2(sender) => sender.is_closed(),
        }
    }

    fn duplicate(&self) -> Option<UpConn> {
        match &self.sender {
            Sender::H2(sender) => Some(UpConn {
                sender: Sender::H2(sender.clone()),
            }),
            Sender::H1(_) => None,
        }
    }
}

struct Ready {
    stream: UpstreamIo,
    h2: bool,
}

pub struct SessionConfig {
    pub engine: Arc<Engine>,
    pub host: String,
    pub package: String,
    pub protocol: Protocol,
    pub port: u16,
    pub route: Route,
    pub dialer: Option<UpstreamDialer>,
}

struct RequestTemplate {
    method: http::Method,
    uri: http::Uri,
    version: http::Version,
    headers: http::HeaderMap,
}

impl RequestTemplate {
    fn from_request<B>(request: &Request<B>) -> RequestTemplate {
        RequestTemplate {
            method: request.method().clone(),
            uri: request.uri().clone(),
            version: request.version(),
            headers: request.headers().clone(),
        }
    }

    fn build_empty(&self) -> Request<RequestBody> {
        let mut request = Request::new(empty_body());
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.uri.clone();
        *request.version_mut() = self.version;
        *request.headers_mut() = self.headers.clone();
        request
    }
}

enum AttemptError {
    Try(Box<TrySendError<Request<RequestBody>>>),
    Closed(hyper::Error),
}

struct SendSuccess {
    response: Response<Incoming>,
    upgrade_conn: Option<UpConn>,
}

pub struct Session {
    engine: Arc<Engine>,
    host: String,
    package: String,
    protocol: Protocol,
    client_h2: AtomicBool,
    key: PoolKey,
    dialer: Option<UpstreamDialer>,
    pool: PoolLock,
    key_locks: StdMutex<HashMap<PoolKey, Arc<tokio::sync::Mutex<()>>>>,
    ready: StdMutex<Option<Ready>>,
    tasks: StdMutex<JoinSet<()>>,
    upgrades: StdMutex<JoinSet<()>>,
    shutdown: watch::Sender<bool>,
    idle_timeout: Duration,
    request_header_timeout: Duration,
    upstream_response_header_timeout: Duration,
    upstream_response_body_idle_timeout: Duration,
    activity: Arc<Activity>,
}

impl Session {
    pub fn new(config: SessionConfig) -> Arc<Session> {
        let host =
            diting_go_compat::text::go_lower(diting_go_compat::text::go_trim_space(&config.host))
                .into_owned();
        let key = PoolKey {
            https: config.protocol.is_https(),
            host: host.clone(),
            port: config.port,
            route: config.route,
        };
        let limits = config.engine.mitm_state().settings().limits();
        let (shutdown, _) = watch::channel(false);
        Arc::new(Session {
            engine: config.engine,
            host,
            package: config.package,
            protocol: config.protocol,
            client_h2: AtomicBool::new(false),
            key,
            dialer: config.dialer,
            pool: StdMutex::new(HashMap::new()),
            key_locks: StdMutex::new(HashMap::new()),
            ready: StdMutex::new(None),
            tasks: StdMutex::new(JoinSet::new()),
            upgrades: StdMutex::new(JoinSet::new()),
            shutdown,
            idle_timeout: limits.session_idle_timeout(),
            request_header_timeout: limits.request_header_timeout(),
            upstream_response_header_timeout: limits.upstream_response_header_timeout(),
            upstream_response_body_idle_timeout: limits.upstream_response_body_idle_timeout(),
            activity: Arc::new(Activity::default()),
        })
    }

    pub async fn serve<C, U>(
        self: &Arc<Self>,
        client: C,
        upstream: U,
        client_h2: bool,
        upstream_h2: bool,
    ) -> Result<(), BoxError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_inner(client, upstream, client_h2, upstream_h2, None)
            .await
    }

    pub async fn serve_cancellable<C, U>(
        self: &Arc<Self>,
        client: C,
        upstream: U,
        client_h2: bool,
        upstream_h2: bool,
        cancel: Cancel,
    ) -> Result<(), BoxError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_inner(client, upstream, client_h2, upstream_h2, Some(cancel))
            .await
    }

    async fn serve_inner<C, U>(
        self: &Arc<Self>,
        client: C,
        upstream: U,
        client_h2: bool,
        upstream_h2: bool,
        cancel: Option<Cancel>,
    ) -> Result<(), BoxError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.client_h2.store(client_h2, Ordering::Release);
        *self.ready.lock().unwrap_or_else(|e| e.into_inner()) = Some(Ready {
            stream: Box::new(upstream),
            h2: upstream_h2,
        });
        let cancelled = self.carry(client, client_h2, cancel.clone()).await;
        if cancelled || cancel.as_ref().is_some_and(Cancel::is_cancelled) {
            self.shutdown_async().await;
            return Ok(());
        }
        let mut upgrades = {
            let mut slot = self.upgrades.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, JoinSet::new())
        };
        loop {
            let mut waiter = cancel.clone();
            tokio::select! {
                joined = upgrades.join_next() => {
                    if joined.is_none() {
                        break;
                    }
                }
                _ = wait_cancel(&mut waiter) => {
                    upgrades.abort_all();
                    while upgrades.join_next().await.is_some() {}
                    break;
                }
            }
        }
        self.shutdown_async().await;
        Ok(())
    }

    fn begin_request(&self) -> ActivityGuard {
        self.activity.inflight.fetch_add(1, Ordering::Relaxed);
        ActivityGuard(Arc::clone(&self.activity))
    }

    async fn carry<C>(
        self: &Arc<Self>,
        client: C,
        client_h2: bool,
        mut cancel: Option<Cancel>,
    ) -> bool
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let this = Arc::clone(self);
        let service = service_fn(move |request: Request<Incoming>| {
            let session = Arc::clone(&this);
            let guard = session.begin_request();
            async move {
                let response = session.handle(request).await;
                let response = response.map(|body| guarded(body, guard));
                Ok::<Response<ResponseBody>, Infallible>(response)
            }
        });
        let idle = idle_watch(Arc::clone(&self.activity), self.idle_timeout);
        tokio::pin!(idle);
        let stop = wait_cancel(&mut cancel);
        tokio::pin!(stop);
        if client_h2 {
            let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(client), service);
            tokio::pin!(connection);
            tokio::select! {
                result = connection.as_mut() => { log_end(result); false }
                _ = &mut idle => false,
                _ = &mut stop => true,
            }
        } else {
            let connection = hyper::server::conn::http1::Builder::new()
                .keep_alive(true)
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(self.request_header_timeout)
                .serve_connection(TokioIo::new(client), service)
                .with_upgrades();
            tokio::pin!(connection);
            tokio::select! {
                result = connection.as_mut() => { log_end(result); false }
                _ = &mut idle => false,
                _ = &mut stop => true,
            }
        }
    }

    async fn shutdown_async(&self) {
        let _ = self.shutdown.send(true);
        self.pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
        *self.ready.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let mut upgrades = {
            let mut slot = self.upgrades.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, JoinSet::new())
        };
        upgrades.abort_all();
        while upgrades.join_next().await.is_some() {}
        let mut tasks = {
            let mut slot = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    fn reap_tasks(&self) {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        while tasks.try_join_next().is_some() {}
    }

    fn spawn_driver(&self, future: impl Future<Output = ()> + Send + 'static) {
        let mut shutdown = self.shutdown.subscribe();
        let task = async move {
            if *shutdown.borrow() {
                return;
            }
            tokio::select! {
                _ = async { let _ = shutdown.changed().await; } => {}
                _ = future => {}
            }
        };
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        while tasks.try_join_next().is_some() {}
        tasks.spawn(task);
    }

    fn spawn_upgrade(
        &self,
        upgrade_conn: Option<UpConn>,
        client_upgrade: hyper::upgrade::OnUpgrade,
        upstream_upgrade: hyper::upgrade::OnUpgrade,
    ) {
        let mut shutdown = self.shutdown.subscribe();
        let task = async move {
            let _keep = upgrade_conn;
            let relay = async {
                let (Ok(client), Ok(upstream)) = tokio::join!(client_upgrade, upstream_upgrade)
                else {
                    return;
                };
                let mut client = TokioIo::new(client);
                let mut upstream = TokioIo::new(upstream);
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            };
            tokio::select! {
                _ = async { let _ = shutdown.changed().await; } => {}
                _ = relay => {}
            }
        };
        let mut upgrades = self.upgrades.lock().unwrap_or_else(|e| e.into_inner());
        while upgrades.try_join_next().is_some() {}
        if upgrades.len() >= MAX_UPGRADES {
            return;
        }
        upgrades.spawn(task);
    }

    fn key_lock(&self, key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.key_locks.lock().unwrap_or_else(|e| e.into_inner());
        match locks.get(key) {
            Some(held) => Arc::clone(held),
            None => {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(key.clone(), Arc::clone(&lock));
                lock
            }
        }
    }

    fn take_ready(&self, http1: bool) -> Option<Ready> {
        let mut slot = self.ready.lock().unwrap_or_else(|e| e.into_inner());
        let ready = slot.as_ref()?;
        if http1 && ready.h2 {
            return None;
        }
        slot.take()
    }

    async fn connection_for(&self, http1: bool) -> Result<(UpConn, bool), DialError> {
        let guard = self.key_lock(&self.key);
        let _serialized = guard.lock().await;
        if let Some(found) = self.pooled(http1) {
            return Ok((found, true));
        }
        if let Some(ready) = self.take_ready(http1) {
            let h2 = ready.h2;
            let connection = self.start_with_timeout(ready.stream, h2).await?;
            return Ok((self.register(connection), false));
        }
        let dialed = self.dial(http1).await?;
        let h2 = dialed.h2 && !http1;
        let connection = self.start_with_timeout(dialed.stream, h2).await?;
        Ok((self.register(connection), false))
    }

    async fn start_with_timeout(&self, stream: UpstreamIo, h2: bool) -> Result<UpConn, DialError> {
        match tokio::time::timeout(
            self.upstream_response_header_timeout,
            self.start(stream, h2),
        )
        .await
        {
            Ok(result) => result.map_err(DialError::Other),
            Err(_) => Err(DialError::Timeout("upstream handshake timeout")),
        }
    }

    async fn dial(&self, http1: bool) -> Result<Dialed, DialError> {
        let dialer = self
            .dialer
            .as_ref()
            .ok_or_else(|| DialError::Other("the session has no upstream dialer".to_string()))?;
        dialer(http1).await
    }

    async fn start(&self, stream: UpstreamIo, h2: bool) -> Result<UpConn, String> {
        let sender = if h2 {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .map_err(|error| format!("upstream HTTP/2 handshake failed: {error}"))?;
            self.spawn_driver(async move {
                let _ = connection.await;
            });
            Sender::H2(sender)
        } else {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|error| format!("upstream HTTP/1.1 handshake failed: {error}"))?;
            self.spawn_driver(async move {
                let _ = connection.with_upgrades().await;
            });
            Sender::H1(sender)
        };
        Ok(UpConn { sender })
    }

    fn register(&self, connection: UpConn) -> UpConn {
        if let Some(shared) = connection.duplicate() {
            self.pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(self.key.clone())
                .or_default()
                .push(shared);
        }
        connection
    }

    fn pooled(&self, http1: bool) -> Option<UpConn> {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let entries = pool.get_mut(&self.key)?;
        entries.retain(|conn| !conn.is_closed());
        if !http1 {
            if let Some(shared) = entries
                .iter()
                .find(|conn| conn.is_h2())
                .and_then(UpConn::duplicate)
            {
                return Some(shared);
            }
        }
        let at = entries.iter().position(|conn| match &conn.sender {
            Sender::H1(sender) => sender.is_ready(),
            Sender::H2(_) => false,
        })?;
        Some(entries.swap_remove(at))
    }

    fn give_back(&self, connection: UpConn) {
        if connection.is_h2() || connection.is_closed() {
            return;
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let entries = pool.entry(self.key.clone()).or_default();
        entries.retain(|other| !other.is_closed());
        if entries.iter().filter(|other| !other.is_h2()).count() < MAX_IDLE_PER_KEY {
            entries.push(connection);
        }
    }

    async fn handle(&self, mut request: Request<Incoming>) -> Response<ResponseBody> {
        self.reap_tasks();
        let snapshot = self.settings().snapshot();
        let limits = snapshot.limits.clone();
        let (host, port) = match target(&request, &self.host, self.key.port) {
            Ok(target) => target,
            Err(reason) => {
                self.log_with(&snapshot, &self.host, "error", reason);
                return self.sanitize(local::bad_request(reason));
            }
        };
        let head_request = request.method() == http::Method::HEAD;
        let upgrading = is_upgrade_request(request.headers());
        let client_upgrade = upgrading.then(|| hyper::upgrade::on(&mut request));
        inject::strip_accept_encoding(request.headers_mut());

        if local::is_asset_host(&host) {
            return local::asset_response_with_snapshot(&request, &snapshot);
        }
        if let Some(blocked) = self.blocked_by(&snapshot, &host, &request) {
            return match blocked {
                Blocked::Request(rule) => {
                    self.log_with(&snapshot, &host, "blocked", &rule);
                    local::no_content_response()
                }
                Blocked::Domain(rule) => {
                    self.log_with(&snapshot, &host, "blocked", &rule);
                    local::blocked_response()
                }
            };
        }
        if request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            .is_some_and(|length| length > limits.max_request_body_bytes as u64)
        {
            self.log_with(&snapshot, &host, "blocked", "request_body_limit");
            return self.sanitize(local::payload_too_large("request body exceeds limit"));
        }
        let request = if limits.pressure.allows_url_rewrite() {
            match snapshot.remove_params.rewrite(request.uri(), &host) {
                Some(uri) => {
                    let (mut parts, body) = request.into_parts();
                    parts.uri = uri;
                    Request::from_parts(parts, body)
                }
                None => request,
            }
        } else {
            request
        };
        let retryable = is_idempotent(request.method()) && request.body().is_end_stream();
        let request = match normalize_request(request, &host, port, self.protocol.default_port()) {
            Ok(request) => request,
            Err(_) => return local::bad_gateway("invalid request target"),
        };
        let template = retryable.then(|| RequestTemplate::from_request(&request));
        let (parts, incoming) = request.into_parts();
        let incoming: RequestBody = incoming
            .map_err(|error| -> BoxError { Box::new(error) })
            .boxed_unsync();
        let body: RequestBody = LimitedBody::new(
            incoming,
            limits.max_request_body_bytes,
            "request body exceeds limit",
        )
        .boxed_unsync();
        let request = Request::from_parts(parts, body);
        let sent = match self.send(request, template, upgrading).await {
            Ok(sent) => sent,
            Err(DialError::Refused(reason)) => {
                self.record_refusal(&snapshot, &host, reason);
                return self.sanitize(local::blocked_response());
            }
            Err(DialError::Timeout(reason)) => {
                self.log_with(&snapshot, &host, "error", "upstream_timeout");
                return self.sanitize(local::gateway_timeout(reason));
            }
            Err(DialError::Other(error)) => {
                self.log_with(&snapshot, &host, "error", "upstream_write_failed");
                return self.sanitize(local::bad_gateway(&error));
            }
        };
        let SendSuccess {
            mut response,
            upgrade_conn,
        } = sent;
        let upstream_upgrade = (response.status() == StatusCode::SWITCHING_PROTOCOLS)
            .then(|| hyper::upgrade::on(&mut response));
        if upstream_upgrade.is_none() {
            strip_response_hop_by_hop(response.headers_mut());
        }
        let response = response.map(|body| {
            let body: ResponseBody = body
                .map_err(|error| -> BoxError { Box::new(error) })
                .boxed_unsync();
            idle_timeout_response_body(body, self.upstream_response_body_idle_timeout)
        });
        let response = self
            .rewrite_response(response, &host, head_request, &snapshot)
            .await;
        if let (Some(client_upgrade), Some(upstream_upgrade)) = (client_upgrade, upstream_upgrade) {
            self.spawn_upgrade(upgrade_conn, client_upgrade, upstream_upgrade);
        }
        self.log_with(&snapshot, &host, "allowed", "");
        self.sanitize(response)
    }

    fn sanitize(&self, mut response: Response<ResponseBody>) -> Response<ResponseBody> {
        // HTTP/2 forbids connection-specific response headers. Local answers use
        // them for HTTP/1.1 close semantics, so drop them on the h2 path.
        if !self.client_h2.load(Ordering::Acquire) {
            return response;
        }
        let headers = response.headers_mut();
        for name in [
            "connection",
            "proxy-connection",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
        ] {
            headers.remove(name);
        }
        response
    }

    async fn send(
        &self,
        request: Request<RequestBody>,
        template: Option<RequestTemplate>,
        http1: bool,
    ) -> Result<SendSuccess, DialError> {
        let mut pending = Some(request);
        let mut attempt = 0u8;
        loop {
            let (mut connection, reused) = self.connection_for(http1).await?;
            let can_retry = reused && attempt == 0;
            let request = match pending.take() {
                Some(request) => request,
                None => template
                    .as_ref()
                    .ok_or_else(|| DialError::Other("upstream connection failed".to_string()))?
                    .build_empty(),
            };
            let request = if connection.is_h2() {
                match self.absolute_request(request) {
                    Ok(request) => request,
                    Err(error) => return Err(DialError::Other(error)),
                }
            } else {
                request
            };
            let outcome = match tokio::time::timeout(self.upstream_response_header_timeout, async {
                match &mut connection.sender {
                    Sender::H1(sender) => sender
                        .try_send_request(request)
                        .await
                        .map_err(|error| AttemptError::Try(Box::new(error))),
                    Sender::H2(sender) => match sender.ready().await {
                        Ok(()) => sender
                            .try_send_request(request)
                            .await
                            .map_err(|error| AttemptError::Try(Box::new(error))),
                        Err(error) => {
                            drop(request);
                            Err(AttemptError::Closed(error))
                        }
                    },
                }
            })
            .await
            {
                Ok(outcome) => outcome,
                Err(_) => return Err(DialError::Timeout("upstream response timeout")),
            };
            match outcome {
                Ok(response) => {
                    let upgrading = response.status() == StatusCode::SWITCHING_PROTOCOLS;
                    if upgrading {
                        return Ok(SendSuccess {
                            response,
                            upgrade_conn: Some(connection),
                        });
                    }
                    self.give_back(connection);
                    return Ok(SendSuccess {
                        response,
                        upgrade_conn: None,
                    });
                }
                Err(AttemptError::Try(mut error)) => {
                    let text = describe_error(error.error());
                    if can_retry {
                        if let Some(returned) = error.take_message() {
                            pending = Some(returned);
                            attempt += 1;
                            continue;
                        }
                        if template.is_some() {
                            attempt += 1;
                            continue;
                        }
                    }
                    return Err(DialError::Other(text));
                }
                Err(AttemptError::Closed(error)) => {
                    if can_retry && template.is_some() {
                        attempt += 1;
                        continue;
                    }
                    return Err(DialError::Other(describe_error(&error)));
                }
            }
        }
    }

    fn settings(&self) -> &MitmSettings {
        self.engine.mitm_state().settings()
    }

    fn absolute_request(
        &self,
        request: Request<RequestBody>,
    ) -> Result<Request<RequestBody>, String> {
        let path = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        let authority = request
            .headers()
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.authority());
        let scheme = if self.protocol.is_https() {
            "https"
        } else {
            "http"
        };
        let uri = Uri::try_from(format!("{scheme}://{authority}{path}"))
            .map_err(|error| format!("upstream URI: {error}"))?;
        let (mut parts, body) = request.into_parts();
        parts.uri = uri;
        Ok(Request::from_parts(parts, body))
    }

    fn authority(&self) -> String {
        let host = if self.key.host.contains(':') && !self.key.host.starts_with('[') {
            format!("[{}]", self.key.host)
        } else {
            self.key.host.clone()
        };
        let default = if self.protocol.is_https() { 443 } else { 80 };
        if self.key.port == default {
            host
        } else {
            format!("{host}:{}", self.key.port)
        }
    }

    fn blocked_by(
        &self,
        snapshot: &SettingsSnapshot,
        host: &str,
        request: &Request<Incoming>,
    ) -> Option<Blocked> {
        let decision =
            snapshot.request_decision(self.protocol.scheme(), host, request.uri().path());
        let domain_host = match decision {
            Some(decision) if decision.matched => {
                return decision
                    .blocked
                    .then_some(Blocked::Request(decision.pattern));
            }
            Some(decision) => decision.domain_host,
            None => host.to_string(),
        };
        super::http::domain_blocked(&self.engine, &domain_host, &self.package).map(Blocked::Domain)
    }

    async fn rewrite_response(
        &self,
        upstream: Response<ResponseBody>,
        host: &str,
        head_request: bool,
        snapshot: &SettingsSnapshot,
    ) -> Response<ResponseBody> {
        let limits = &snapshot.limits;
        let has_body = !(head_request
            || upstream.status().is_informational()
            || matches!(
                upstream.status(),
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            ));
        if has_body
            && response_content_length(&upstream)
                .is_some_and(|length| length > limits.max_response_body_bytes as u64)
        {
            return local::bad_gateway("response body exceeds limit");
        }
        if !has_body || !is_html(&upstream) || !limits.pressure.allows_injection() {
            return inject::passthrough_limited(upstream, limits.max_response_body_bytes);
        }
        let cosmetic = !snapshot.cosmetic_rules_empty();
        let scriptlet = snapshot.scriptlet_tag(host);
        if !cosmetic && scriptlet.is_none() {
            return inject::passthrough_limited(upstream, limits.max_response_body_bytes);
        }
        let identity = response_encoding_is_identity(&upstream);
        if identity
            && response_content_length(&upstream)
                .is_some_and(|length| length > limits.max_decompressed_bytes as u64)
        {
            return inject::passthrough_limited(upstream, limits.max_response_body_bytes);
        }
        let Some(permit) = snapshot
            .transforms
            .try_acquire(limits.max_body_transforms, limits.max_body_transform_bytes)
        else {
            return inject::passthrough_limited(upstream, limits.max_response_body_bytes);
        };
        let mut tags = String::new();
        if cosmetic {
            tags.push_str(&diting_cosmetic_core::link_tag(
                host,
                diting_cosmetic_core::local::ASSET_HOST,
            ));
        }
        if let Some(tag) = scriptlet {
            tags.push_str(&tag);
        }
        inject::inject_html_limited(
            upstream,
            &tags,
            inject::InjectLimits {
                max_raw_bytes: limits.max_response_body_bytes,
                max_decompressed_bytes: limits.max_decompressed_bytes,
            },
            Some(permit),
        )
        .await
    }

    fn log_with(&self, snapshot: &SettingsSnapshot, authority: &str, outcome: &str, rule: &str) {
        snapshot.log_http(
            &self.package,
            authority,
            self.protocol.name(),
            outcome,
            rule,
        );
        if let Some(session) = self.engine.mitm_state().session() {
            session.filter().record_outcome(outcome, rule);
        }
    }

    fn record_refusal(&self, snapshot: &SettingsSnapshot, host: &str, reason: &str) {
        if let Some(mitm) = self.engine.mitm_state().session() {
            mitm.filter().record_rejection_reason(reason);
            if let Some(report) = mitm.filter().blacklist(host, reason, crate::mitm::now_ms()) {
                for line in crate::mitm::filter::blacklist_lines(&report) {
                    self.engine.log_error(&line);
                }
            }
        }
        self.log_with(snapshot, host, "handshake_failed", reason);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.abort_all();
        }
        if let Ok(mut upgrades) = self.upgrades.lock() {
            upgrades.abort_all();
        }
    }
}

async fn wait_cancel(cancel: &mut Option<Cancel>) {
    match cancel {
        Some(cancel) => cancel.cancelled().await,
        None => std::future::pending().await,
    }
}

enum Blocked {
    Request(String),
    Domain(String),
}

fn empty_body() -> RequestBody {
    Full::new(Bytes::new())
        .map_err(|never| -> BoxError { match never {} })
        .boxed_unsync()
}

fn strip_response_hop_by_hop(headers: &mut http::HeaderMap) {
    let trailers: Vec<http::HeaderValue> = headers
        .get_all(http::header::TRAILER)
        .iter()
        .cloned()
        .collect();
    strip_hop_by_hop(headers);
    headers.remove(http::header::TE);
    for value in trailers {
        headers.append(http::header::TRAILER, value);
    }
}

fn is_idempotent(method: &http::Method) -> bool {
    matches!(
        *method,
        http::Method::GET
            | http::Method::HEAD
            | http::Method::OPTIONS
            | http::Method::TRACE
            | http::Method::PUT
            | http::Method::DELETE
    )
}

fn response_content_length<B>(response: &Response<B>) -> Option<u64> {
    response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
}

fn response_encoding_is_identity<B>(response: &Response<B>) -> bool {
    inject::encoding_is_identity(response.headers())
}

fn is_html<B>(response: &Response<B>) -> bool {
    response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(inject::is_html)
}

fn describe_error(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !cause_text.is_empty() && !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

fn log_end(result: Result<(), hyper::Error>) {
    let _ = result;
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
