use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinSet;

use crate::attribution::PROTOCOL_TCP;
use crate::connection_limit::BucketKind;
use crate::engine::Engine;
use crate::netstack::{FlowOutput, Netstack, TcpKey};
use crate::tunnel::dnsflow::Inbound;
use crate::tunnel::gate::{self, FlowAction};
use crate::tunnel::queue::FlowKey;
use crate::tunnel::relay;
use crate::tunnel::stats::TunnelCounters;
use crate::tunnel::writeback::{WriteBacklog, MAX_PENDING_WRITE};

use super::tasks::{spawn_flow, Flow};
use super::FLOW_CHANNEL;

#[allow(clippy::too_many_arguments)]
pub(super) fn open_tcp_flow(
    engine: &Arc<Engine>,
    events: &Arc<crate::tunnel::queue::Events>,
    counters: &Arc<TunnelCounters>,
    flow_tasks: &mut JoinSet<()>,
    flows: &mut HashMap<TcpKey, Flow>,
    writes: &mut WriteBacklog,
    net: &mut Netstack,
    key: TcpKey,
    generation: u64,
) {
    let flow_key = FlowKey::new(key, generation);
    let context = gate::context_for(engine, PROTOCOL_TCP, key.remote, key.local);
    let action = if engine.mitm_state().active() {
        gate::admit_mitm_flow(engine, &key, &context)
    } else {
        gate::admit_flow(engine, true, &key, &context)
    };
    if matches!(action, FlowAction::Relay | FlowAction::Intercept)
        && !engine.allow_connection_rate(
            BucketKind::Connection,
            context.uid,
            crate::resolver::now_ns(),
        )
    {
        counters.blocked_flows.fetch_add(1, Ordering::Relaxed);
        net.tcp_abort_now(&key);
        net.tcp_remove(&key);
        return;
    }
    match action {
        FlowAction::HandleDns => {
            let (tx, rx) = mpsc::channel(FLOW_CHANNEL);
            let task_events = Arc::clone(events);
            let task_context = context.clone();
            spawn_flow(
                engine,
                flow_tasks,
                crate::tunnel::dnsflow::serve_tcp(
                    Arc::clone(engine),
                    task_events,
                    flow_key,
                    rx,
                    task_context,
                ),
            );
            replace_flow(
                flows,
                writes,
                key,
                Flow {
                    tx,
                    context,
                    cancel: None,
                    generation,
                },
            );
        }
        FlowAction::Intercept => {
            let (tx, rx) = mpsc::channel(FLOW_CHANNEL);
            let task_events = Arc::clone(events);
            let task_counters = Arc::clone(counters);
            let task_context = context.clone();
            let (cancel_tx, cancel_rx) = watch::channel(false);
            spawn_flow(
                engine,
                flow_tasks,
                crate::mitm::handler::handle_tcp_cancellable(
                    Arc::clone(engine),
                    task_events,
                    task_counters,
                    flow_key,
                    task_context,
                    rx,
                    cancel_rx,
                ),
            );
            replace_flow(
                flows,
                writes,
                key,
                Flow {
                    tx,
                    context,
                    cancel: Some(cancel_tx),
                    generation,
                },
            );
        }
        FlowAction::Relay => {
            let (tx, rx) = mpsc::channel(FLOW_CHANNEL);
            let task_events = Arc::clone(events);
            let task_counters = Arc::clone(counters);
            let credit = Arc::new(Semaphore::new(MAX_PENDING_WRITE));
            let upload = Arc::new(Semaphore::new(relay::UPLOAD_WINDOW));
            net.set_upload_gate(&key, Arc::clone(&upload));
            let (cancel_tx, cancel_rx) = watch::channel(false);
            spawn_flow(
                engine,
                flow_tasks,
                relay::relay_tcp(
                    Arc::clone(engine),
                    task_events,
                    task_counters,
                    flow_key,
                    context.uid,
                    rx,
                    Arc::clone(&credit),
                    Some(upload),
                    cancel_rx,
                ),
            );
            replace_flow(
                flows,
                writes,
                key,
                Flow {
                    tx,
                    context,
                    cancel: Some(cancel_tx),
                    generation,
                },
            );
        }
        FlowAction::Blocked => {
            counters.blocked_flows.fetch_add(1, Ordering::Relaxed);
            net.tcp_abort_now(&key);
            net.tcp_remove(&key);
        }
    }
}

fn replace_flow(
    flows: &mut HashMap<TcpKey, Flow>,
    writes: &mut WriteBacklog,
    key: TcpKey,
    flow: Flow,
) {
    if let Some(previous) = flows.insert(key, flow) {
        if let Some(cancel) = previous.cancel {
            let _ = cancel.send(true);
        }
        writes.forget(&key);
    }
}

pub(super) fn dispatch_tcp_output(
    engine: &Arc<Engine>,
    counters: &Arc<TunnelCounters>,
    flows: &mut HashMap<TcpKey, Flow>,
    writes: &mut WriteBacklog,
    net: &mut Netstack,
    output: &mut Vec<FlowOutput>,
) {
    net.collect_tcp_output_into(output);
    for output in output.drain(..) {
        let Some(flow) = flows.get(&output.key) else {
            if output.closed {
                net.tcp_remove(&output.key);
            }
            continue;
        };
        if !output.data.is_empty() {
            let len = output.data.len();
            match flow.tx.try_send(Inbound::Data(output.data)) {
                Ok(()) => engine.traffic().record(flow.context.uid, len as i64, 0),
                Err(mpsc::error::TrySendError::Full(Inbound::Data(data))) => {
                    counters.upload_backpressure.fetch_add(1, Ordering::Relaxed);
                    net.tcp_requeue(&output.key, data, output.eof);
                    continue;
                }
                Err(_) => {
                    net.tcp_abort_now(&output.key);
                    net.tcp_remove(&output.key);
                    flows.remove(&output.key);
                    writes.forget(&output.key);
                    continue;
                }
            }
        }
        if output.eof {
            match flow.tx.try_send(Inbound::Eof) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    counters.upload_backpressure.fetch_add(1, Ordering::Relaxed);
                    if !output.closed {
                        net.tcp_requeue_eof(&output.key);
                        continue;
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    net.tcp_abort_now(&output.key);
                    net.tcp_remove(&output.key);
                    flows.remove(&output.key);
                    writes.forget(&output.key);
                    continue;
                }
            }
        }
        if output.closed {
            flows.remove(&output.key);
            net.tcp_remove(&output.key);
            writes.forget(&output.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::Limits;
    use crate::test_wire as wire;
    use crate::tunnel::gate::FlowContext;
    use smoltcp::wire::TcpControl;

    fn key() -> TcpKey {
        TcpKey::new(
            "8.8.8.8:443".parse().expect("local"),
            "10.0.0.2:40000".parse().expect("remote"),
        )
    }

    fn connected_net() -> (Netstack, u32) {
        let mut net = Netstack::new(Limits::default());
        let key = key();
        let now = crate::netstack::now();
        net.ingress(
            wire::emit_tcp(key.remote, key.local, 1000, None, TcpControl::Syn, &[]),
            now,
        );
        net.poll(now);
        let syn_ack = wire::parse_tcp(&net.take_egress().expect("syn ack")).expect("parse syn ack");
        let server_seq = syn_ack.seq_number + 1;
        net.ingress(
            wire::emit_tcp(
                key.remote,
                key.local,
                1001,
                Some(server_seq),
                TcpControl::None,
                &[],
            ),
            now,
        );
        net.poll(now);
        while net.take_egress().is_some() {}
        (net, server_seq)
    }

    fn flow_with_channel(capacity: usize, generation: u64) -> (Flow, mpsc::Receiver<Inbound>) {
        let (tx, rx) = mpsc::channel(capacity);
        (
            Flow {
                tx,
                context: FlowContext::default(),
                cancel: None,
                generation,
            },
            rx,
        )
    }

    #[test]
    fn eof_waits_for_room_when_the_flow_channel_is_full() {
        let (mut net, server_seq) = connected_net();
        let key = key();
        let now = crate::netstack::now();
        net.ingress(
            wire::emit_tcp(
                key.remote,
                key.local,
                1001,
                Some(server_seq),
                TcpControl::Fin,
                &[],
            ),
            now,
        );
        net.poll(now);

        let (flow, mut rx) = flow_with_channel(1, 1);
        flow.tx
            .try_send(Inbound::Data(vec![1]))
            .expect("fill the flow channel");
        let mut flows = HashMap::new();
        flows.insert(key, flow);
        let engine = Arc::new(Engine::new());
        let counters = Arc::new(TunnelCounters::default());
        let mut writes = WriteBacklog::default();
        let mut output = Vec::new();

        dispatch_tcp_output(
            &engine,
            &counters,
            &mut flows,
            &mut writes,
            &mut net,
            &mut output,
        );
        assert!(matches!(rx.try_recv(), Ok(Inbound::Data(_))));
        assert!(rx.try_recv().is_err(), "EOF cannot enter a full channel");

        dispatch_tcp_output(
            &engine,
            &counters,
            &mut flows,
            &mut writes,
            &mut net,
            &mut output,
        );
        assert!(
            matches!(rx.try_recv(), Ok(Inbound::Eof)),
            "EOF is retried once room exists"
        );
        assert!(rx.try_recv().is_err());
        assert!(flows.contains_key(&key));
        assert!(counters.upload_backpressure.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn eof_after_data_is_retried_when_data_fills_the_channel() {
        let (mut net, server_seq) = connected_net();
        let key = key();
        let now = crate::netstack::now();
        net.ingress(
            wire::emit_tcp(
                key.remote,
                key.local,
                1001,
                Some(server_seq),
                TcpControl::None,
                b"abc",
            ),
            now,
        );
        net.poll(now);
        net.ingress(
            wire::emit_tcp(
                key.remote,
                key.local,
                1004,
                Some(server_seq),
                TcpControl::Fin,
                &[],
            ),
            now,
        );
        net.poll(now);

        let (flow, mut rx) = flow_with_channel(1, 1);
        let mut flows = HashMap::new();
        flows.insert(key, flow);
        let engine = Arc::new(Engine::new());
        let counters = Arc::new(TunnelCounters::default());
        let mut writes = WriteBacklog::default();
        let mut output = Vec::new();

        dispatch_tcp_output(
            &engine,
            &counters,
            &mut flows,
            &mut writes,
            &mut net,
            &mut output,
        );
        match rx.try_recv() {
            Ok(Inbound::Data(data)) => assert_eq!(data, b"abc"),
            other => panic!("unexpected item: {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "the data filled the only slot");

        dispatch_tcp_output(
            &engine,
            &counters,
            &mut flows,
            &mut writes,
            &mut net,
            &mut output,
        );
        assert!(
            matches!(rx.try_recv(), Ok(Inbound::Eof)),
            "the EOF after data is not lost"
        );
        assert!(rx.try_recv().is_err());
    }
}
