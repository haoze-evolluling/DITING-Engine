mod io;
mod stack;
mod tasks;
mod tcp;
mod udp;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use tokio::sync::{mpsc, Semaphore};

use crate::engine::Engine;
use crate::netstack::{Limits, Stats, TcpKey};
use crate::tunnel::link::PacketLink;
use crate::tunnel::queue::{Egress, Event, Events};
use crate::tunnel::stats::TunnelCounters;

pub const INGRESS_QUEUE: usize = 2048;
pub const EGRESS_QUEUE: usize = 2048;
pub(super) const FLOW_CHANNEL: usize = 64;
pub(super) const MAX_DNS_INFLIGHT: usize = 256;

pub(super) type UdpRelays = HashMap<TcpKey, (u64, mpsc::Sender<Vec<u8>>)>;

pub struct Session {
    stop: Arc<AtomicBool>,
    events: Arc<Events>,
    egress: Arc<Egress>,
    link: Arc<dyn PacketLink>,
    counters: Arc<TunnelCounters>,
    stack_stats: Arc<Mutex<Stats>>,
    threads: Vec<JoinHandle<()>>,
}

impl Session {
    pub fn start(engine: Arc<Engine>, link: Arc<dyn PacketLink>) -> Result<Self, String> {
        let mtu = link.mtu().clamp(576, 65535);
        let limits = Limits {
            mtu,
            ..Limits::default()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let events = Arc::new(Events::new(INGRESS_QUEUE));
        let egress = Arc::new(Egress::new(EGRESS_QUEUE));
        let counters = Arc::new(TunnelCounters::default());
        let stack_stats = Arc::new(Mutex::new(Stats::default()));
        let dns_permits = Arc::new(Semaphore::new(MAX_DNS_INFLIGHT));

        let reader = io::spawn_reader(
            Arc::clone(&link),
            Arc::clone(&stop),
            Arc::clone(&events),
            Arc::clone(&counters),
        )?;
        let writer = match io::spawn_writer(
            Arc::clone(&link),
            Arc::clone(&stop),
            Arc::clone(&egress),
            Arc::clone(&counters),
        ) {
            Ok(writer) => writer,
            Err(error) => {
                cleanup_partial_start(&stop, link.as_ref(), &events, &egress, vec![reader]);
                return Err(error);
            }
        };
        let stack = match stack::spawn_stack(
            engine,
            Arc::clone(&stop),
            Arc::clone(&events),
            Arc::clone(&egress),
            Arc::clone(&counters),
            Arc::clone(&stack_stats),
            dns_permits,
            limits,
        ) {
            Ok(stack) => stack,
            Err(error) => {
                cleanup_partial_start(&stop, link.as_ref(), &events, &egress, vec![reader, writer]);
                return Err(error);
            }
        };

        Ok(Self {
            stop,
            events,
            egress,
            link,
            counters,
            stack_stats,
            threads: vec![reader, stack, writer],
        })
    }

    pub fn document(&self) -> serde_json::Value {
        let stats = *self
            .stack_stats
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.counters.document(stats)
    }

    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::Acquire)
    }

    pub fn abort_all(&self) {
        self.events.push_command(Event::AbortAll);
    }

    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        self.link.close();
        self.events.close();
        self.egress.close();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn cleanup_partial_start(
    stop: &AtomicBool,
    link: &dyn PacketLink,
    events: &Events,
    egress: &Egress,
    threads: Vec<JoinHandle<()>>,
) {
    stop.store(true, Ordering::Release);
    link.close();
    events.close();
    egress.close();
    for thread in threads {
        let _ = thread.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::link::MemoryLink;
    use std::time::Duration;

    #[test]
    fn a_started_session_stops_and_closes_its_link() {
        let engine = Arc::new(Engine::new());
        let link = Arc::new(MemoryLink::new(1400));
        let session = Session::start(engine, link.clone()).expect("session starts");
        assert!(session.is_running());
        session.stop();
        assert!(link.is_closed());
    }

    #[test]
    fn partial_start_cleanup_stops_and_joins_started_threads() {
        let stop = Arc::new(AtomicBool::new(false));
        let events = Arc::new(Events::new(INGRESS_QUEUE));
        let egress = Arc::new(Egress::new(EGRESS_QUEUE));
        let link = Arc::new(MemoryLink::new(1400));
        let finished = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            let finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                finished.store(true, Ordering::Release);
            })
        };

        cleanup_partial_start(&stop, link.as_ref(), &events, &egress, vec![thread]);

        assert!(stop.load(Ordering::Acquire));
        assert!(link.is_closed());
        assert!(egress.is_closed());
        assert!(
            finished.load(Ordering::Acquire),
            "the started thread was joined"
        );
    }
}
