use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::mitm::http::{BoxError, ResponseBody};

pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct Activity {
    pub inflight: AtomicUsize,
    pub last: StdMutex<Option<Instant>>,
    pub done: Notify,
}

pub struct ActivityGuard(pub Arc<Activity>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        {
            let mut last = self.0.last.lock().unwrap_or_else(|e| e.into_inner());
            *last = Some(Instant::now());
        }
        if self.0.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.done.notify_one();
        }
    }
}

pub struct GuardedBody {
    pub inner: ResponseBody,
    pub _guard: ActivityGuard,
}

impl HttpBody for GuardedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub fn guarded(body: ResponseBody, guard: ActivityGuard) -> ResponseBody {
    GuardedBody {
        inner: body,
        _guard: guard,
    }
    .boxed_unsync()
}

pub async fn idle_watch(activity: Arc<Activity>, timeout: Duration) {
    let mut started = None;
    loop {
        if activity.inflight.load(Ordering::Acquire) > 0 {
            activity.done.notified().await;
            continue;
        }
        let now = Instant::now();
        let since = match *activity.last.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(last) => last,
            None => *started.get_or_insert(now),
        };
        let deadline = since + timeout;
        if now >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}
