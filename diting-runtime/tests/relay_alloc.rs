//! Deterministic allocation probe for the single-task relay hot path.
//!
//! Runs in its own test binary because the counting allocator is process-wide.
//! The relay forwards preallocated pooled chunks in both directions; after a
//! warm-up the steady-state forwarding loop should reuse pooled read/write
//! buffers instead of allocating per chunk.

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use counting_alloc::{measure_async, CountingAllocator};
use diting_runtime::buffer_pool::BufferPool;
use diting_runtime::netstack::TcpKey;
use diting_runtime::tunnel::dnsflow::Inbound;
use diting_runtime::tunnel::queue::{Event, Events, FlowKey};
use diting_runtime::tunnel::relay::{relay_tcp, UPLOAD_WINDOW};
use diting_runtime::tunnel::stats::TunnelCounters;
use diting_runtime::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Semaphore};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

const CHUNK: usize = diting_runtime::buffer_pool::CHUNK_BUFFER;
const WARMUP_CHUNKS: usize = 4;
const MEASURED_CHUNKS: usize = 32;

fn pooled_chunks(pool: &BufferPool, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut chunk = pool.acquire_chunk();
            chunk.fill((index % 251) as u8);
            chunk
        })
        .collect()
}

#[tokio::test]
async fn steady_relay_forwarding_stays_within_the_allocation_budget() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local address");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buffer = vec![0u8; CHUNK];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = stream.shutdown().await;
    });

    let engine = Arc::new(Engine::new());
    let pool = engine.buffer_pool();
    let events = Arc::new(Events::new(4096));
    let counters = Arc::new(TunnelCounters::default());
    let key = TcpKey::new(
        format!("{addr}").parse().expect("local endpoint"),
        "10.0.0.2:40000".parse().expect("remote endpoint"),
    );
    let (tx, rx) = mpsc::channel(256);
    let credit = Arc::new(Semaphore::new(1 << 20));
    let upload = Arc::new(Semaphore::new(UPLOAD_WINDOW));
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let relay = tokio::spawn({
        let engine = Arc::clone(&engine);
        let events = Arc::clone(&events);
        let credit = Arc::clone(&credit);
        let upload = Arc::clone(&upload);
        async move {
            relay_tcp(
                engine,
                events,
                counters,
                FlowKey::new(key, 0),
                1000,
                rx,
                credit,
                Some(upload),
                cancel_rx,
            )
            .await;
        }
    });

    let received = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (progress_tx, mut progress_rx) = watch::channel(0usize);
    let consumer = std::thread::spawn({
        let events = Arc::clone(&events);
        let pool = Arc::clone(&pool);
        let received = Arc::clone(&received);
        let stop = Arc::clone(&stop);
        move || {
            while !stop.load(Ordering::Acquire) {
                let Some(event) = events.pop(Duration::from_millis(5)) else {
                    continue;
                };
                if let Event::Write(_, data, credit) = event {
                    let len = data.len();
                    if let Some(credit) = credit {
                        credit.add_permits(len);
                    }
                    pool.release(data);
                    let total = received.fetch_add(len, Ordering::AcqRel) + len;
                    let _ = progress_tx.send(total);
                }
            }
        }
    });

    let mut chunks = pooled_chunks(&pool, WARMUP_CHUNKS + MEASURED_CHUNKS);
    let measured = chunks.split_off(WARMUP_CHUNKS);
    for chunk in chunks {
        tx.send(Inbound::Data(chunk)).await.expect("send warmup");
    }
    let warmup_target = WARMUP_CHUNKS * CHUNK;
    while *progress_rx.borrow() < warmup_target {
        progress_rx.changed().await.expect("progress");
    }

    let target = warmup_target + MEASURED_CHUNKS * CHUNK;
    let ((), snapshot) = measure_async(async {
        for chunk in measured {
            tx.send(Inbound::Data(chunk)).await.expect("send measured");
        }
        while *progress_rx.borrow() < target {
            progress_rx.changed().await.expect("progress");
        }
    })
    .await;
    println!(
        "relay_alloc steady_forwarding: {MEASURED_CHUNKS} chunks ({:.1} KiB), allocations={}, bytes={}",
        MEASURED_CHUNKS as f64 * CHUNK as f64 / 1024.0,
        snapshot.allocations,
        snapshot.allocated_bytes,
    );
    assert_eq!(received.load(Ordering::Acquire), target);
    assert!(
        snapshot.allocations <= MEASURED_CHUNKS as u64 * 4,
        "steady relay forwarding allocated {} times for {MEASURED_CHUNKS} chunks",
        snapshot.allocations
    );

    let _ = tx.send(Inbound::Eof).await;
    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .expect("relay finishes")
        .expect("relay task");
    stop.store(true, Ordering::Release);
    consumer.join().expect("consumer thread");
    server.await.expect("server task");
    drop(cancel_tx);
}
