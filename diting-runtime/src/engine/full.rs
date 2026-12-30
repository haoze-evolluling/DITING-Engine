use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::error::EngineError;
use crate::tunnel::{PacketLink, Session};

use super::{Engine, TrafficSink};

impl Engine {
    pub fn traffic(&self) -> &Arc<diting_telemetry_core::TrafficTracker> {
        &self.traffic
    }

    pub fn set_traffic_sink(&self, sink: Option<Arc<dyn TrafficSink>>) {
        *self
            .traffic_sink
            .write()
            .unwrap_or_else(|error| error.into_inner()) = sink;
    }

    pub fn set_tick_interval_ms(&self, millis: i64) {
        if millis <= 0 {
            return;
        }
        self.tick_interval_ms
            .store(millis as u64, Ordering::Release);
    }

    pub(super) fn traffic_sink(&self) -> Option<Arc<dyn TrafficSink>> {
        self.traffic_sink
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn start_full_with_link(
        self: &Arc<Self>,
        link: Arc<dyn PacketLink>,
    ) -> crate::error::EngineResult<()> {
        let mut slot = self.full.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(session) = slot.as_ref() {
            if session.is_running() {
                return Ok(());
            }
        }
        let session = Session::start(Arc::clone(self), link).map_err(EngineError::state)?;
        self.connlog.reset();
        self.flows
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .reset();
        self.total_queries.store(0, Ordering::Relaxed);
        self.blocked_queries.store(0, Ordering::Relaxed);
        *slot = Some(session);
        drop(slot);
        self.report_initial_outbound_status();
        self.start_traffic_ticker();
        Ok(())
    }

    pub fn restart_full_with_link(
        self: &Arc<Self>,
        link: Arc<dyn PacketLink>,
    ) -> crate::error::EngineResult<()> {
        let mut slot = self.full.lock().unwrap_or_else(|error| error.into_inner());
        let session = Session::start(Arc::clone(self), link).map_err(EngineError::state)?;
        let previous = slot.replace(session);
        drop(slot);
        if let Some(previous) = previous {
            previous.stop();
        }
        self.report_initial_outbound_status();
        let ticker_running = self
            .ticker
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some();
        if !ticker_running {
            self.start_traffic_ticker();
        }
        Ok(())
    }

    pub fn stop_full(&self) {
        let session = {
            let mut slot = self.full.lock().unwrap_or_else(|error| error.into_inner());
            slot.take()
        };
        if let Some(session) = session {
            session.stop();
        }
        self.stop_traffic_ticker();
    }

    pub fn reset_data_plane(&self) {
        let slot = self.full.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(session) = slot.as_ref() {
            session.abort_all();
        }
    }

    pub fn is_full_running(&self) -> bool {
        self.full
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(Session::is_running)
            .unwrap_or(false)
    }

    pub fn tun_document(&self) -> Option<serde_json::Value> {
        self.full
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(Session::document)
    }

    pub fn note_query(&self, blocked: bool) {
        self.total_queries.fetch_add(1, Ordering::Relaxed);
        if blocked {
            self.blocked_queries.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn total_queries(&self) -> u64 {
        self.total_queries.load(Ordering::Relaxed)
    }

    pub fn blocked_queries(&self) -> u64 {
        self.blocked_queries.load(Ordering::Relaxed)
    }

    fn start_traffic_ticker(self: &Arc<Self>) {
        let running = Arc::new(AtomicBool::new(true));
        {
            let mut slot = self
                .ticker
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(previous) = slot.take() {
                previous.store(false, Ordering::Release);
            }
            *slot = Some(Arc::clone(&running));
        }
        let engine = Arc::clone(self);
        self.spawn(async move {
            loop {
                let interval = engine.tick_interval_ms.load(Ordering::Acquire).max(100);
                tokio::time::sleep(Duration::from_millis(interval)).await;
                if !running.load(Ordering::Acquire) {
                    return;
                }
                let deltas = engine.traffic.tick();
                if let Some(sink) = engine.traffic_sink() {
                    let now = crate::resolver::now_ns();
                    let rows: Vec<(i32, i64, i64, String)> = deltas
                        .iter()
                        .map(|delta| {
                            (
                                delta.uid,
                                delta.tx as i64,
                                delta.rx as i64,
                                engine.attribution().package_for(delta.uid, now),
                            )
                        })
                        .collect();
                    sink.tick(&crate::tunnel::stats::traffic_payload(&rows));
                }
            }
        });
    }

    fn stop_traffic_ticker(&self) {
        let running = {
            let mut slot = self
                .ticker
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            slot.take()
        };
        if let Some(running) = running {
            running.store(false, Ordering::Release);
        }
    }

    fn report_initial_outbound_status(&self) {
        let outbound = self.outbound();
        if outbound.config().enabled() {
            outbound.report("connecting", "");
        } else {
            outbound.report("disabled", "");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::StatusSink;
    use crate::tunnel::MemoryLink;
    use std::sync::Mutex;

    #[test]
    fn restart_replaces_the_running_session_after_the_new_one_starts() {
        let engine = Arc::new(Engine::new());
        let first = Arc::new(MemoryLink::new(1400));
        engine.start_full_with_link(first.clone()).expect("start");
        assert!(engine.is_full_running());
        let second = Arc::new(MemoryLink::new(1400));
        engine
            .restart_full_with_link(second.clone())
            .expect("restart");
        assert!(engine.is_full_running());
        assert!(first.is_closed(), "the previous link is closed");
        assert!(!second.is_closed());
        engine.stop_full();
        assert!(second.is_closed());
    }

    #[test]
    fn restart_reports_the_initial_outbound_status() {
        struct Recorder(Mutex<Vec<(String, String)>>);
        impl StatusSink for Recorder {
            fn status(&self, state: &str, message: &str) {
                self.0
                    .lock()
                    .expect("recorder")
                    .push((state.to_string(), message.to_string()));
            }
        }
        let engine = Arc::new(Engine::new());
        let first = Arc::new(MemoryLink::new(1400));
        engine.start_full_with_link(first.clone()).expect("start");
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        engine.set_outbound_status_sink(Some(recorder.clone()));
        assert_eq!(
            *recorder.0.lock().expect("recorder"),
            vec![("disabled".to_string(), String::new())]
        );
        assert!(engine
            .configure_outbound_proxy(
                r#"{"enabled":true,"protocol":"socks5","host":"127.0.0.1","port":1080}"#
            )
            .is_empty());
        let second = Arc::new(MemoryLink::new(1400));
        engine
            .restart_full_with_link(second.clone())
            .expect("restart");
        assert_eq!(
            *recorder.0.lock().expect("recorder"),
            vec![
                ("disabled".to_string(), String::new()),
                ("connecting".to_string(), String::new())
            ]
        );
        engine.stop_full();
    }
}
