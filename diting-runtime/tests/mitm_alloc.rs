//! Deterministic allocation probe for the MITM hot path.
//!
//! Runs in its own test binary because the counting allocator is process-wide.
//! The thresholds encode the baseline measured on this branch: they are
//! deliberately loose (roughly 2x) so debug and release builds both pass, while
//! still failing on a regression that adds an allocation per byte or per request.

#[path = "support/counting_alloc.rs"]
mod counting_alloc;
#[path = "support/mitm.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use counting_alloc::{measure_async, AllocationSnapshot, CountingAllocator};
use diting_runtime::Engine;
use support::{
    http_get, key_for, scratch_cert_dir, tls_connect, Harness, HttpReply, Origin, OriginMode,
    ResponseReader, TestAuthority, TEST_APP, TEST_UID,
};
use tokio::io::AsyncWriteExt;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

const STEADY_REQUESTS: usize = 20;
const HANDSHAKES: usize = 5;
const SMALL_BODY: usize = 1024;

/// Serializes the measurement sections so parallel test threads do not
/// contaminate the process-wide counters.
static MEASURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn fixture(name: &str) -> (Arc<Engine>, String, Origin) {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let dir = scratch_cert_dir(name);
    let (ca_pem, _messages) = engine.mitm_state().start(&dir, &authority.trust());
    let mitm = engine.mitm_state().session().expect("active session");
    mitm.filter().set_allowed_uids_csv(&TEST_UID.to_string());
    let origin = Origin::start_tls(
        "bench.test",
        &authority,
        OriginMode::Http(HttpReply::bytes(vec![b'a'; SMALL_BODY])),
    )
    .await;
    (engine, ca_pem, origin)
}

async fn connect(engine: &Arc<Engine>, ca_pem: &str, origin: &Origin, port: u16) -> Harness {
    let mut harness = Harness::start(Arc::clone(engine), key_for(origin.addr, port), TEST_APP);
    let pipe = harness.client();
    let _ = tls_connect(pipe, ca_pem, "bench.test")
        .await
        .expect("trust the MITM certificate");
    harness
}

async fn request(client: &mut tokio_rustls::client::TlsStream<support::ClientPipe>) {
    client
        .write_all(&http_get("bench.test", "/data", "application/octet-stream"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(client)
        .await
        .expect("read the response");
    assert_eq!(response.status, 200);
    assert_eq!(response.body.len(), SMALL_BODY);
}

#[tokio::test]
async fn steady_state_requests_stay_within_the_allocation_budget() {
    // The lock is taken before any fixture work: the counters are process-wide,
    // so no other test may allocate while a measurement is in flight.
    let _guard = MEASURE_LOCK.lock().await;
    let (engine, ca_pem, origin) = fixture("alloc-steady").await;

    // Warm up: first connection, certificate mint, HTTP/1.1 driver setup.
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 41001), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "bench.test")
        .await
        .expect("warm up handshake");
    request(&mut client).await;

    let (_output, snapshot) = measure_async(async {
        for _ in 0..STEADY_REQUESTS {
            request(&mut client).await;
        }
    })
    .await;
    report("steady_requests", STEADY_REQUESTS, &snapshot);
    assert!(
        snapshot.allocations <= (STEADY_REQUESTS as u64) * 400,
        "steady-state request allocated {} times over {STEADY_REQUESTS} requests",
        snapshot.allocations
    );
    assert!(
        snapshot.allocated_bytes <= (STEADY_REQUESTS as u64) * 200 * 1024,
        "steady-state request allocated {} bytes over {STEADY_REQUESTS} requests",
        snapshot.allocated_bytes
    );
    drop(harness);
    drop(origin);
}

#[tokio::test]
async fn repeated_handshakes_stay_within_the_allocation_budget() {
    let _guard = MEASURE_LOCK.lock().await;
    let (engine, ca_pem, origin) = fixture("alloc-handshake").await;

    // Warm up the certificate cache so the measurement excludes the first mint.
    let warm = connect(&engine, &ca_pem, &origin, 41010).await;
    drop(warm);

    let (_output, snapshot) = measure_async(async {
        for index in 0..HANDSHAKES {
            let harness = connect(&engine, &ca_pem, &origin, 41011 + index as u16).await;
            drop(harness);
        }
    })
    .await;
    report("repeated_handshakes", HANDSHAKES, &snapshot);
    assert!(
        snapshot.allocations <= (HANDSHAKES as u64) * 2500,
        "repeated handshake allocated {} times over {HANDSHAKES} handshakes",
        snapshot.allocations
    );
    assert!(
        snapshot.allocated_bytes <= (HANDSHAKES as u64) * 3 * 1024 * 1024,
        "repeated handshake allocated {} bytes over {HANDSHAKES} handshakes",
        snapshot.allocated_bytes
    );
    drop(origin);
}

fn report(label: &str, units: usize, snapshot: &AllocationSnapshot) {
    println!(
        "mitm_alloc {label}: {units} units, allocations={} ({:.1}/unit), bytes={} ({:.1}/unit)",
        snapshot.allocations,
        snapshot.allocations as f64 / units as f64,
        snapshot.allocated_bytes,
        snapshot.allocated_bytes as f64 / units as f64,
    );
    let _ = Duration::from_secs(0);
}
