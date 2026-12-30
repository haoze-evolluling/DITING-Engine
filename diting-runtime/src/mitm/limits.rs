use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, SizeHint};

use crate::mitm::http::{BoxError, ResponseBody};

pub const DEFAULT_MAX_SESSIONS: usize = 4096;
pub const DEFAULT_FIRST_BYTE_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_CLIENT_HELLO_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_REQUEST_HEADER_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS: u64 = 15_000;
pub const DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_UPSTREAM_RESPONSE_BODY_IDLE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_SESSION_IDLE_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_BODY_TRANSFORMS: usize = 64;
pub const DEFAULT_MAX_BODY_TRANSFORM_BYTES: usize = 4 * 1024 * 1024;

/// Bytes reserved per active HTML body transform. Keeps the aggregate
/// transform budget meaningful without knowing the stream length up front.
pub const TRANSFORM_RESERVATION: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryPressure {
    #[default]
    Normal,
    Elevated,
    High,
}

impl MemoryPressure {
    pub fn name(self) -> &'static str {
        match self {
            MemoryPressure::Normal => "normal",
            MemoryPressure::Elevated => "elevated",
            MemoryPressure::High => "high",
        }
    }

    pub fn parse(value: &str) -> Result<MemoryPressure, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "normal" | "low" | "0" => Ok(MemoryPressure::Normal),
            "elevated" | "medium" | "moderate" | "1" => Ok(MemoryPressure::Elevated),
            "high" | "critical" | "2" => Ok(MemoryPressure::High),
            other => Err(format!("unsupported memory pressure '{other}'")),
        }
    }

    pub fn allows_injection(self) -> bool {
        self == MemoryPressure::Normal
    }

    pub fn allows_url_rewrite(self) -> bool {
        self < MemoryPressure::High
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MitmLimits {
    pub max_sessions: usize,
    pub first_byte_timeout_ms: u64,
    pub client_hello_timeout_ms: u64,
    pub request_header_timeout_ms: u64,
    pub tls_handshake_timeout_ms: u64,
    pub upstream_connect_timeout_ms: u64,
    pub upstream_response_header_timeout_ms: u64,
    pub upstream_response_body_idle_timeout_ms: u64,
    pub session_idle_timeout_ms: u64,
    pub max_request_body_bytes: usize,
    pub max_response_body_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub max_body_transforms: usize,
    pub max_body_transform_bytes: usize,
    pub pressure: MemoryPressure,
}

impl Default for MitmLimits {
    fn default() -> Self {
        MitmLimits {
            max_sessions: DEFAULT_MAX_SESSIONS,
            first_byte_timeout_ms: DEFAULT_FIRST_BYTE_TIMEOUT_MS,
            client_hello_timeout_ms: DEFAULT_CLIENT_HELLO_TIMEOUT_MS,
            request_header_timeout_ms: DEFAULT_REQUEST_HEADER_TIMEOUT_MS,
            tls_handshake_timeout_ms: DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS,
            upstream_connect_timeout_ms: DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS,
            upstream_response_header_timeout_ms: DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT_MS,
            upstream_response_body_idle_timeout_ms: DEFAULT_UPSTREAM_RESPONSE_BODY_IDLE_TIMEOUT_MS,
            session_idle_timeout_ms: DEFAULT_SESSION_IDLE_TIMEOUT_MS,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_response_body_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            max_body_transforms: DEFAULT_MAX_BODY_TRANSFORMS,
            max_body_transform_bytes: DEFAULT_MAX_BODY_TRANSFORM_BYTES,
            pressure: MemoryPressure::Normal,
        }
    }
}

impl MitmLimits {
    pub fn first_byte_timeout(&self) -> Duration {
        Duration::from_millis(self.first_byte_timeout_ms)
    }

    pub fn client_hello_timeout(&self) -> Duration {
        Duration::from_millis(self.client_hello_timeout_ms)
    }

    pub fn request_header_timeout(&self) -> Duration {
        Duration::from_millis(self.request_header_timeout_ms)
    }

    pub fn tls_handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.tls_handshake_timeout_ms)
    }

    pub fn upstream_connect_timeout(&self) -> Duration {
        Duration::from_millis(self.upstream_connect_timeout_ms)
    }

    pub fn upstream_response_header_timeout(&self) -> Duration {
        Duration::from_millis(self.upstream_response_header_timeout_ms)
    }

    pub fn upstream_response_body_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.upstream_response_body_idle_timeout_ms)
    }

    pub fn session_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.session_idle_timeout_ms)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_sessions == 0 {
            return Err("maxSessions must be greater than zero".to_string());
        }
        for (name, value) in [
            ("firstByteTimeoutMs", self.first_byte_timeout_ms),
            ("clientHelloTimeoutMs", self.client_hello_timeout_ms),
            ("requestHeaderTimeoutMs", self.request_header_timeout_ms),
            ("tlsHandshakeTimeoutMs", self.tls_handshake_timeout_ms),
            ("upstreamConnectTimeoutMs", self.upstream_connect_timeout_ms),
            (
                "upstreamResponseHeaderTimeoutMs",
                self.upstream_response_header_timeout_ms,
            ),
            (
                "upstreamResponseBodyIdleTimeoutMs",
                self.upstream_response_body_idle_timeout_ms,
            ),
            ("sessionIdleTimeoutMs", self.session_idle_timeout_ms),
        ] {
            if value == 0 {
                return Err(format!("{name} must be greater than zero"));
            }
        }
        for (name, value) in [
            ("maxRequestBodyBytes", self.max_request_body_bytes),
            ("maxResponseBodyBytes", self.max_response_body_bytes),
            ("maxDecompressedBytes", self.max_decompressed_bytes),
        ] {
            if value == 0 {
                return Err(format!("{name} must be greater than zero"));
            }
        }
        Ok(())
    }

    /// Applies a partial camelCase JSON payload; omitted fields keep their
    /// current values and invalid input leaves the previous snapshot intact.
    pub fn apply_json(&mut self, payload: &str) -> Result<(), String> {
        #[derive(serde::Deserialize, Default)]
        #[serde(default, rename_all = "camelCase")]
        struct RawLimits {
            max_sessions: Option<usize>,
            first_byte_timeout_ms: Option<u64>,
            client_hello_timeout_ms: Option<u64>,
            request_header_timeout_ms: Option<u64>,
            tls_handshake_timeout_ms: Option<u64>,
            upstream_connect_timeout_ms: Option<u64>,
            upstream_response_header_timeout_ms: Option<u64>,
            upstream_response_body_idle_timeout_ms: Option<u64>,
            session_idle_timeout_ms: Option<u64>,
            max_request_body_bytes: Option<usize>,
            max_response_body_bytes: Option<usize>,
            max_decompressed_bytes: Option<usize>,
            max_body_transforms: Option<usize>,
            max_body_transform_bytes: Option<usize>,
            pressure: Option<String>,
        }
        let raw: RawLimits = serde_json::from_str(payload)
            .map_err(|error| format!("SetMitmLimits: invalid JSON: {error}"))?;
        let mut next = self.clone();
        if let Some(value) = raw.max_sessions {
            next.max_sessions = value;
        }
        if let Some(value) = raw.first_byte_timeout_ms {
            next.first_byte_timeout_ms = value;
        }
        if let Some(value) = raw.client_hello_timeout_ms {
            next.client_hello_timeout_ms = value;
        }
        if let Some(value) = raw.request_header_timeout_ms {
            next.request_header_timeout_ms = value;
        }
        if let Some(value) = raw.tls_handshake_timeout_ms {
            next.tls_handshake_timeout_ms = value;
        }
        if let Some(value) = raw.upstream_connect_timeout_ms {
            next.upstream_connect_timeout_ms = value;
        }
        if let Some(value) = raw.upstream_response_header_timeout_ms {
            next.upstream_response_header_timeout_ms = value;
        }
        if let Some(value) = raw.upstream_response_body_idle_timeout_ms {
            next.upstream_response_body_idle_timeout_ms = value;
        }
        if let Some(value) = raw.session_idle_timeout_ms {
            next.session_idle_timeout_ms = value;
        }
        if let Some(value) = raw.max_request_body_bytes {
            next.max_request_body_bytes = value;
        }
        if let Some(value) = raw.max_response_body_bytes {
            next.max_response_body_bytes = value;
        }
        if let Some(value) = raw.max_decompressed_bytes {
            next.max_decompressed_bytes = value;
        }
        if let Some(value) = raw.max_body_transforms {
            next.max_body_transforms = value;
        }
        if let Some(value) = raw.max_body_transform_bytes {
            next.max_body_transform_bytes = value;
        }
        if let Some(pressure) = raw.pressure {
            next.pressure = MemoryPressure::parse(&pressure)?;
        }
        next.validate()?;
        *self = next;
        Ok(())
    }
}

#[derive(Default)]
pub struct SessionLimiter {
    active: AtomicUsize,
}

impl SessionLimiter {
    pub fn new() -> Arc<SessionLimiter> {
        Arc::new(SessionLimiter::default())
    }

    pub fn try_enter(self: &Arc<Self>, max_sessions: usize) -> Option<SessionPermit> {
        if max_sessions == 0 {
            return None;
        }
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < max_sessions).then_some(active + 1)
            })
            .ok()?;
        Some(SessionPermit {
            limiter: Arc::clone(self),
        })
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

pub struct SessionPermit {
    limiter: Arc<SessionLimiter>,
}

impl Drop for SessionPermit {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct TransformState {
    active: usize,
    bytes: usize,
}

pub struct TransformLimiter {
    state: Mutex<TransformState>,
}

impl Default for TransformLimiter {
    fn default() -> Self {
        TransformLimiter {
            state: Mutex::new(TransformState {
                active: 0,
                bytes: 0,
            }),
        }
    }
}

impl TransformLimiter {
    pub fn new() -> Arc<TransformLimiter> {
        Arc::new(TransformLimiter::default())
    }

    pub fn try_acquire(
        self: &Arc<Self>,
        max_transforms: usize,
        max_bytes: usize,
    ) -> Option<TransformPermit> {
        if max_transforms == 0 || max_bytes < TRANSFORM_RESERVATION {
            return None;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.active >= max_transforms
            || state.bytes.saturating_add(TRANSFORM_RESERVATION) > max_bytes
        {
            return None;
        }
        state.active += 1;
        state.bytes += TRANSFORM_RESERVATION;
        drop(state);
        Some(TransformPermit {
            limiter: Arc::clone(self),
        })
    }

    pub fn active(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).active
    }
}

pub struct TransformPermit {
    limiter: Arc<TransformLimiter>,
}

impl Drop for TransformPermit {
    fn drop(&mut self) {
        let mut state = self.limiter.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active = state.active.saturating_sub(1);
        state.bytes = state.bytes.saturating_sub(TRANSFORM_RESERVATION);
    }
}

/// Body wrapper that counts data frames and fails the stream once the
/// configured byte budget is exceeded. Trailers are passed through.
pub struct LimitedBody<B> {
    inner: Pin<Box<B>>,
    read: usize,
    limit: usize,
    message: &'static str,
}

impl<B> LimitedBody<B> {
    pub fn new(inner: B, limit: usize, message: &'static str) -> Self {
        LimitedBody {
            inner: Box::pin(inner),
            read: 0,
            limit,
            message,
        }
    }
}

impl<B> HttpBody for LimitedBody<B>
where
    B: HttpBody<Data = Bytes, Error = BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.read = this.read.saturating_add(data.len());
                    if this.read > this.limit {
                        return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            this.message,
                        )))));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().get_ref().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.as_ref().get_ref().size_hint()
    }
}

pub fn limited_response_body(
    body: ResponseBody,
    limit: usize,
    message: &'static str,
) -> ResponseBody {
    if limit == usize::MAX {
        return body;
    }
    LimitedBody::new(body, limit, message).boxed_unsync()
}

pub struct IdleTimeoutBody<B> {
    inner: Pin<Box<B>>,
    timeout: Duration,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    finished: bool,
}

impl<B> IdleTimeoutBody<B> {
    pub fn new(inner: B, timeout: Duration) -> Self {
        IdleTimeoutBody {
            inner: Box::pin(inner),
            timeout,
            sleep: None,
            finished: false,
        }
    }
}

impl<B> HttpBody for IdleTimeoutBody<B>
where
    B: HttpBody<Data = Bytes, Error = BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(None);
        }
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.sleep = None;
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.finished = true;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.finished = true;
                Poll::Ready(None)
            }
            Poll::Pending => {
                let timeout = this.timeout;
                let sleep = this
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if sleep.as_mut().poll(cx).is_ready() {
                    this.finished = true;
                    this.sleep = None;
                    Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream response body timeout",
                    )))))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.as_ref().get_ref().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.as_ref().get_ref().size_hint()
    }
}

pub fn idle_timeout_response_body(body: ResponseBody, timeout: Duration) -> ResponseBody {
    if timeout.is_zero() {
        return body;
    }
    IdleTimeoutBody::new(body, timeout).boxed_unsync()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;

    #[test]
    fn limits_json_updates_partially_and_rejects_invalid_values() {
        let mut limits = MitmLimits::default();
        limits
            .apply_json(r#"{"maxSessions":12,"pressure":"high","maxResponseBodyBytes":2048}"#)
            .expect("valid partial update");
        assert_eq!(limits.max_sessions, 12);
        assert_eq!(limits.pressure, MemoryPressure::High);
        assert_eq!(limits.max_response_body_bytes, 2048);
        assert_eq!(limits.first_byte_timeout_ms, DEFAULT_FIRST_BYTE_TIMEOUT_MS);
        assert_eq!(
            limits.upstream_response_header_timeout_ms,
            DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT_MS
        );
        assert_eq!(
            limits.upstream_response_body_idle_timeout_ms,
            DEFAULT_UPSTREAM_RESPONSE_BODY_IDLE_TIMEOUT_MS
        );

        let before = limits.clone();
        assert!(limits.apply_json(r#"{"maxSessions":0}"#).is_err());
        assert!(limits.apply_json(r#"{"pressure":"unknown"}"#).is_err());
        assert!(limits
            .apply_json(r#"{"upstreamResponseHeaderTimeoutMs":0}"#)
            .is_err());
        assert!(limits
            .apply_json(r#"{"upstreamResponseBodyIdleTimeoutMs":0}"#)
            .is_err());
        assert!(limits.apply_json("{").is_err());
        assert_eq!(limits, before, "invalid payloads do not change limits");
        limits
            .apply_json(
                r#"{"upstreamResponseHeaderTimeoutMs":500,"upstreamResponseBodyIdleTimeoutMs":750}"#,
            )
            .expect("upstream timeouts update");
        assert_eq!(limits.upstream_response_header_timeout_ms, 500);
        assert_eq!(limits.upstream_response_body_idle_timeout_ms, 750);
        limits
            .apply_json(r#"{"pressure":"elevated"}"#)
            .expect("pressure reset");
        assert_eq!(limits.pressure, MemoryPressure::Elevated);
        assert!(!MemoryPressure::High.allows_url_rewrite());
        assert!(MemoryPressure::Elevated.allows_url_rewrite());
        assert!(!MemoryPressure::Elevated.allows_injection());
        assert!(MemoryPressure::Normal.allows_injection());
    }

    #[test]
    fn session_limiter_enforces_the_cap_and_releases_on_drop() {
        let limiter = SessionLimiter::new();
        let first = limiter.try_enter(2).expect("first slot");
        let _second = limiter.try_enter(2).expect("second slot");
        assert!(limiter.try_enter(2).is_none());
        assert_eq!(limiter.active(), 2);
        drop(first);
        assert_eq!(limiter.active(), 1);
        let _third = limiter.try_enter(2).expect("slot reused");
        drop(_second);
        drop(_third);
        assert_eq!(limiter.active(), 0);
    }

    #[test]
    fn transform_limiter_respects_count_and_byte_budgets() {
        let limiter = TransformLimiter::new();
        let first = limiter
            .try_acquire(2, TRANSFORM_RESERVATION * 2)
            .expect("slot");
        assert_eq!(limiter.active(), 1);
        let second = limiter
            .try_acquire(2, TRANSFORM_RESERVATION * 2)
            .expect("slot");
        assert!(limiter.try_acquire(2, TRANSFORM_RESERVATION * 2).is_none());
        drop(first);
        assert!(limiter.try_acquire(2, TRANSFORM_RESERVATION - 1).is_none());
        drop(second);
        assert_eq!(limiter.active(), 0);
        assert!(limiter.try_acquire(0, TRANSFORM_RESERVATION * 4).is_none());
    }

    #[tokio::test]
    async fn a_limited_body_errors_once_the_budget_is_exceeded() {
        let body = Full::new(Bytes::from_static(b"0123456789"))
            .map_err(|never| -> BoxError { match never {} })
            .boxed_unsync();
        let mut limited = LimitedBody::new(body, 5, "too large");
        let error = limited
            .frame()
            .await
            .expect("a frame")
            .expect_err("the budget rejects the frame");
        assert!(error.to_string().contains("too large"));
    }

    struct StalledBody {
        first: Option<Bytes>,
    }

    impl HttpBody for StalledBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match self.get_mut().first.take() {
                Some(bytes) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                None => Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn an_idle_response_body_times_out_between_frames() {
        let body = StalledBody {
            first: Some(Bytes::from_static(b"first")),
        };
        let mut body = IdleTimeoutBody::new(body, Duration::from_millis(30));
        let frame = body
            .frame()
            .await
            .expect("the first frame arrives")
            .expect("first frame");
        assert_eq!(
            frame.into_data().expect("data frame"),
            Bytes::from_static(b"first")
        );
        let error = tokio::time::timeout(Duration::from_secs(1), body.frame())
            .await
            .expect("the idle wait is bounded")
            .expect("an error frame")
            .expect_err("the stalled body times out");
        let io_error = error
            .downcast_ref::<std::io::Error>()
            .expect("timeout is an io error");
        assert_eq!(io_error.kind(), std::io::ErrorKind::TimedOut);
        assert!(body.frame().await.is_none(), "a timed out body ends");
    }
}
