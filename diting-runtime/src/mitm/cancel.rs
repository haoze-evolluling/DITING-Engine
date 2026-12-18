use tokio::sync::watch;

/// Cancellation signal shared by a tunnel flow and, for MITM flows, the active
/// [`Mitm`](crate::mitm::Mitm) session. Dropping either sender also cancels.
#[derive(Clone)]
pub struct Cancel {
    flow: Option<watch::Receiver<bool>>,
    mitm: Option<watch::Receiver<bool>>,
}

impl Cancel {
    pub fn never() -> Cancel {
        Cancel {
            flow: None,
            mitm: None,
        }
    }

    pub fn from_flow(rx: watch::Receiver<bool>) -> Cancel {
        Cancel {
            flow: Some(rx),
            mitm: None,
        }
    }

    pub fn with_mitm(mut self, rx: watch::Receiver<bool>) -> Cancel {
        self.mitm = Some(rx);
        self
    }

    pub fn is_cancelled(&self) -> bool {
        self.flow.as_ref().is_some_and(channel_cancelled)
            || self.mitm.as_ref().is_some_and(channel_cancelled)
    }

    /// Resolves when the flow or MITM session is cancelled. Cancel-safe to poll
    /// again in a `select!` loop.
    pub async fn cancelled(&mut self) {
        if self.is_cancelled() {
            return;
        }
        let Cancel { flow, mitm } = self;
        tokio::select! {
            _ = wait_channel(flow) => {}
            _ = wait_channel(mitm) => {}
        }
    }
}

fn channel_cancelled(rx: &watch::Receiver<bool>) -> bool {
    if *rx.borrow() {
        return true;
    }
    rx.has_changed().is_err()
}

async fn wait_channel(rx: &mut Option<watch::Receiver<bool>>) {
    let Some(rx) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        let cancelled = *rx.borrow();
        if cancelled {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Convenience helper for `select!` branches that borrow a shared [`Cancel`].
pub async fn wait_cancelled(cancel: &Cancel) {
    let mut copy = cancel.clone();
    copy.cancelled().await;
}
