use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::engine::Engine;
use crate::netstack::{self, Netstack, Stats};
use crate::tunnel::queue::{Egress, Event, Events, FlowKey};
use crate::tunnel::stats::TunnelCounters;
use crate::tunnel::writeback::WriteBacklog;

use super::tasks::{reap_flows, Flow};
use super::tcp::{dispatch_tcp_output, open_tcp_flow};
use super::udp::dispatch_udp;
use super::UdpRelays;
use crate::netstack::TcpKey;

const MAX_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STATS_PUBLISH_INTERVAL: Duration = Duration::from_millis(250);

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_stack(
    engine: Arc<Engine>,
    stop: Arc<AtomicBool>,
    events: Arc<Events>,
    egress: Arc<Egress>,
    counters: Arc<TunnelCounters>,
    stack_stats: Arc<Mutex<Stats>>,
    dns_permits: Arc<Semaphore>,
    limits: crate::netstack::Limits,
) -> Result<thread::JoinHandle<()>, String> {
    thread::Builder::new()
        .name("diting-tun-stack".to_string())
        .spawn(move || {
            let pool = engine.buffer_pool();
            let mut net = Netstack::with_pool(limits, Arc::clone(&pool));
            let mut flows: HashMap<TcpKey, Flow> = HashMap::new();
            let mut udp_relays: UdpRelays = HashMap::new();
            let mut udp_generation = 0u64;
            let mut tcp_generation = 0u64;
            let mut writes = WriteBacklog::with_pool(pool);
            let mut tcp_output = Vec::new();
            let mut flow_tasks: JoinSet<()> = JoinSet::new();
            let mut last_publish = Instant::now();

            while !stop.load(Ordering::Acquire) {
                reap_flows(&mut flow_tasks);

                let timeout = poll_timeout(&mut net);
                if let Some(event) = events.pop(timeout) {
                    handle_event(
                        &counters,
                        &mut flows,
                        &mut udp_relays,
                        &mut writes,
                        &mut net,
                        event,
                    );
                    while let Some(event) = events.pop(Duration::ZERO) {
                        handle_event(
                            &counters,
                            &mut flows,
                            &mut udp_relays,
                            &mut writes,
                            &mut net,
                            event,
                        );
                    }
                }

                let now = netstack::now();
                net.poll(now);

                while let Some(key) = net.take_opened() {
                    counters.tcp_flows.fetch_add(1, Ordering::Relaxed);
                    tcp_generation = tcp_generation.wrapping_add(1);
                    if tcp_generation == 0 {
                        tcp_generation = 1;
                    }
                    open_tcp_flow(
                        &engine,
                        &events,
                        &counters,
                        &mut flow_tasks,
                        &mut flows,
                        &mut writes,
                        &mut net,
                        key,
                        tcp_generation,
                    );
                }
                writes.flush_all(&mut net);
                dispatch_tcp_output(
                    &engine,
                    &counters,
                    &mut flows,
                    &mut writes,
                    &mut net,
                    &mut tcp_output,
                );
                while let Some(datagram) = net.udp_take() {
                    counters.udp_datagrams.fetch_add(1, Ordering::Relaxed);
                    dispatch_udp(
                        &engine,
                        &events,
                        &counters,
                        &mut flow_tasks,
                        &dns_permits,
                        &mut udp_relays,
                        &mut udp_generation,
                        datagram,
                    );
                }

                net.poll(netstack::now());

                while let Some(packet) = net.take_egress() {
                    egress.push(packet);
                }
                expire_idle_flows(&mut flows, &mut writes, &mut net, netstack::now());

                if last_publish.elapsed() >= STATS_PUBLISH_INTERVAL {
                    last_publish = Instant::now();
                    *stack_stats
                        .lock()
                        .unwrap_or_else(|error| error.into_inner()) = net.stats();
                }
                counters
                    .ingress_dropped
                    .store(events.dropped(), Ordering::Relaxed);
                counters
                    .datagram_dropped
                    .store(events.datagram_dropped(), Ordering::Relaxed);
                counters
                    .egress_dropped
                    .store(egress.dropped(), Ordering::Relaxed);
                counters
                    .command_dropped
                    .store(events.command_dropped(), Ordering::Relaxed);
                counters
                    .command_aborts
                    .store(events.command_aborts(), Ordering::Relaxed);
            }

            for (_, flow) in flows.drain() {
                if let Some(cancel) = flow.cancel {
                    let _ = cancel.send(true);
                }
            }
            flow_tasks.abort_all();
            engine.block_on(async { while flow_tasks.join_next().await.is_some() {} });
            flows.clear();
            udp_relays.clear();
        })
        .map_err(|error| format!("TUN stack thread: {error}"))
}

fn poll_timeout(net: &mut Netstack) -> Duration {
    match net.poll_delay(netstack::now()) {
        Some(delay) => {
            let micros = delay.total_micros().max(1);
            Duration::from_micros(micros).min(MAX_POLL_INTERVAL)
        }
        None => MAX_POLL_INTERVAL,
    }
}

fn handle_event(
    counters: &Arc<TunnelCounters>,
    flows: &mut HashMap<TcpKey, Flow>,
    udp_relays: &mut UdpRelays,
    writes: &mut WriteBacklog,
    net: &mut Netstack,
    event: Event,
) {
    let now = netstack::now();
    match event {
        Event::Packet(packet) => net.ingress(packet, now),
        Event::Write(flow, data, credit) => {
            let key = flow.key;
            if !current_flow(flows, flow) {
                if let Some(credit) = credit {
                    credit.close();
                }
            } else if writes.enqueue_owned(key, data, credit, net) {
                counters.short_writes.fetch_add(1, Ordering::Relaxed);
                net.tcp_abort_now(&key);
                net.tcp_remove(&key);
                flows.remove(&key);
                writes.forget(&key);
            }
        }
        Event::CloseWrite(flow) => {
            if current_flow(flows, flow) {
                writes.close(flow.key, net);
            }
        }
        Event::Abort(flow) => {
            if current_flow(flows, flow) {
                let key = flow.key;
                net.tcp_abort_now(&key);
                net.tcp_remove(&key);
                flows.remove(&key);
                writes.forget(&key);
            }
        }
        Event::AbortAll => abort_all_flows(flows, udp_relays, writes, net),
        Event::Datagram {
            local,
            peer,
            payload,
        } => {
            if net.udp_send_now(local, peer, &payload).is_err() {
                counters.udp_replies_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        Event::UdpExpire { key, generation } => {
            if udp_relays
                .get(&key)
                .is_some_and(|(current, _)| *current == generation)
            {
                udp_relays.remove(&key);
            }
        }
    }
}

fn current_flow(flows: &HashMap<TcpKey, Flow>, flow: FlowKey) -> bool {
    flows
        .get(&flow.key)
        .is_some_and(|current| current.generation == flow.generation)
}

fn expire_idle_flows(
    flows: &mut HashMap<TcpKey, Flow>,
    writes: &mut WriteBacklog,
    net: &mut Netstack,
    now: smoltcp::time::Instant,
) {
    for key in net.expire_idle(now) {
        if let Some(flow) = flows.remove(&key) {
            if let Some(cancel) = flow.cancel {
                let _ = cancel.send(true);
            }
        }
        writes.forget(&key);
    }
}

fn abort_all_flows(
    flows: &mut HashMap<TcpKey, Flow>,
    udp_relays: &mut UdpRelays,
    writes: &mut WriteBacklog,
    net: &mut Netstack,
) {
    for (_, flow) in flows.drain() {
        if let Some(cancel) = flow.cancel {
            let _ = cancel.send(true);
        }
    }
    net.abort_all_tcp();
    writes.clear();
    udp_relays.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::gate::FlowContext;
    use crate::tunnel::queue::FlowKey;
    use tokio::sync::mpsc;

    fn key() -> TcpKey {
        TcpKey::new(
            "10.0.0.1:443".parse().expect("local"),
            "10.0.0.2:40000".parse().expect("remote"),
        )
    }

    #[test]
    fn stale_flow_events_are_ignored_after_a_key_is_reused() {
        let key = key();
        let (tx, _rx) = mpsc::channel(1);
        let mut flows = HashMap::new();
        flows.insert(
            key,
            Flow {
                tx,
                context: FlowContext::default(),
                cancel: None,
                generation: 2,
            },
        );
        let mut udp_relays = UdpRelays::new();
        let mut writes = WriteBacklog::default();
        let mut net = Netstack::new(crate::netstack::Limits::default());
        let counters = Arc::new(TunnelCounters::default());
        let stale = FlowKey::new(key, 1);
        let credit = Arc::new(Semaphore::new(1));

        handle_event(
            &counters,
            &mut flows,
            &mut udp_relays,
            &mut writes,
            &mut net,
            Event::Write(stale, vec![1], Some(Arc::clone(&credit))),
        );
        assert!(credit.is_closed(), "a stale write releases its credit");
        handle_event(
            &counters,
            &mut flows,
            &mut udp_relays,
            &mut writes,
            &mut net,
            Event::CloseWrite(stale),
        );
        handle_event(
            &counters,
            &mut flows,
            &mut udp_relays,
            &mut writes,
            &mut net,
            Event::Abort(stale),
        );
        assert!(
            flows.contains_key(&key),
            "stale events must not remove the current flow"
        );

        handle_event(
            &counters,
            &mut flows,
            &mut udp_relays,
            &mut writes,
            &mut net,
            Event::Abort(FlowKey::new(key, 2)),
        );
        assert!(
            !flows.contains_key(&key),
            "the current generation still aborts its flow"
        );
    }

    #[test]
    fn idle_flows_expire_with_session_state_and_tasks_cleaned_up() {
        use crate::netstack::Limits;
        use crate::test_wire as wire;
        use smoltcp::wire::TcpControl;

        let limits = Limits {
            tcp_idle: smoltcp::time::Duration::from_secs(5),
            ..Limits::default()
        };
        let mut net = Netstack::new(limits);
        let key = key();
        let now = crate::netstack::now();
        net.ingress(
            wire::emit_tcp(key.remote, key.local, 1000, None, TcpControl::Syn, &[]),
            now,
        );
        net.poll(now);
        let opened = net.take_opened().expect("syn opens a flow");
        let (tx, mut rx) = mpsc::channel(1);
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut flows = HashMap::new();
        flows.insert(
            opened,
            Flow {
                tx,
                context: FlowContext::default(),
                cancel: Some(cancel_tx),
                generation: 1,
            },
        );
        let mut writes = WriteBacklog::default();
        let credit = Arc::new(Semaphore::new(1));
        writes.enqueue(key, b"pending", Some(Arc::clone(&credit)), &mut net);

        expire_idle_flows(
            &mut flows,
            &mut writes,
            &mut net,
            now + smoltcp::time::Duration::from_secs(6),
        );

        assert!(flows.is_empty(), "the expired flow leaves the session map");
        assert!(net.tcp_flow(&key).is_none(), "the netstack flow is gone");
        assert_eq!(net.stats().tcp_expired, 1);
        assert!(*cancel_rx.borrow(), "flow tasks are cancelled");
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)),
            "dropping the flow closes the inbound channel"
        );
        assert!(credit.is_closed(), "pending write credit is released");
    }
}
