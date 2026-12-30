use super::*;
use crate::buffer_pool::{BufferPool, CHUNK_BUFFER};
use crate::netstack::Limits;
use crate::test_wire as wire;
use smoltcp::wire::TcpControl;
use std::sync::Arc;

fn key(port: u16) -> TcpKey {
    TcpKey::new(
        "8.8.8.8:443".parse().unwrap(),
        format!("10.0.0.2:{port}").parse().unwrap(),
    )
}

#[test]
fn recycled_sockets_are_reused_and_the_pool_stays_bounded() {
    let mut net = Netstack::new(Limits::default());
    for port in 1..=8u16 {
        let key = key(port);
        net.open_tcp(key, Instant::ZERO);
        assert_eq!(net.tcp_flow(&key).unwrap().state(), tcp::State::Listen);
        net.tcp_remove(&key);
        assert_eq!(
            net.pooled_tcp_sockets(),
            1,
            "sequential flows reuse the same socket"
        );
    }

    let keys: Vec<TcpKey> = (1..=64u16).map(key).collect();
    for &key in &keys {
        net.open_tcp(key, Instant::ZERO);
    }
    assert_eq!(net.pooled_tcp_sockets(), 0);
    for &key in &keys {
        net.tcp_remove(&key);
    }
    assert_eq!(net.tcp_flow_count(), 0);
    assert_eq!(net.pooled_tcp_sockets(), MAX_POOLED_TCP_SOCKETS);

    let reused = key(100);
    net.open_tcp(reused, Instant::ZERO);
    assert_eq!(net.pooled_tcp_sockets(), MAX_POOLED_TCP_SOCKETS - 1);
    assert_eq!(net.tcp_flow(&reused).unwrap().state(), tcp::State::Listen);
    net.tcp_remove(&reused);
    assert_eq!(net.pooled_tcp_sockets(), MAX_POOLED_TCP_SOCKETS);
}

#[test]
fn idle_and_gated_flows_leave_the_ready_queue_empty() {
    let mut net = Netstack::new(Limits::default());
    let key = key(9);
    let now = Instant::from_millis(1);
    net.ingress(
        wire::emit_tcp(key.remote, key.local, 1000, None, TcpControl::Syn, &[]),
        now,
    );
    net.poll(now);
    let syn_ack = wire::parse_tcp(&net.take_egress().unwrap()).unwrap();
    net.ingress(
        wire::emit_tcp(
            key.remote,
            key.local,
            1001,
            Some(syn_ack.seq_number + 1),
            TcpControl::None,
            &[],
        ),
        now,
    );
    net.poll(now);
    while net.take_egress().is_some() {}
    net.poll(now);
    assert!(net.tcp_ready.is_empty(), "idle flow is not rescanned");
    net.set_upload_gate(&key, Arc::new(tokio::sync::Semaphore::new(0)));
    net.poll(now);
    assert!(
        net.tcp_ready.is_empty(),
        "idle flow with an upload gate is not rescanned"
    );
}

#[test]
fn collected_chunks_come_from_the_shared_pool() {
    let pool = Arc::new(BufferPool::new());
    let mut net = Netstack::with_pool(Limits::default(), Arc::clone(&pool));
    let key = key(7);
    let now = Instant::from_millis(1);
    net.ingress(
        wire::emit_tcp(key.remote, key.local, 1000, None, TcpControl::Syn, &[]),
        now,
    );
    net.poll(now);
    let syn_ack = wire::parse_tcp(&net.take_egress().unwrap()).unwrap();
    assert!(syn_ack.is_syn_ack());
    net.ingress(
        wire::emit_tcp(
            key.remote,
            key.local,
            1001,
            Some(syn_ack.seq_number + 1),
            TcpControl::None,
            &[],
        ),
        now,
    );
    net.poll(now);
    while net.take_egress().is_some() {}

    let payload = vec![0x5au8; 1024];
    net.ingress(
        wire::emit_tcp(
            key.remote,
            key.local,
            1001,
            Some(syn_ack.seq_number + 1),
            TcpControl::None,
            &payload,
        ),
        now,
    );
    net.poll(now);
    let mut output = net.take_tcp_output();
    assert_eq!(output.len(), 1);
    let item = output.pop().unwrap();
    assert_eq!(item.data, payload);
    assert_eq!(item.data.capacity(), CHUNK_BUFFER);
    assert_eq!(pool.fresh_allocations(), 1);
    let ptr = item.data.as_ptr();
    pool.release(item.data);
    assert_eq!(pool.pooled_len(), 1);
    let again = pool.acquire_chunk();
    assert_eq!(again.as_ptr(), ptr);
}
