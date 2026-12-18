//! Phase 4 randomized and long-running stress tests: fixed-seed input
//! variation, repeated concurrent traffic with task/connection/memory checks,
//! hot-update consistency, backpressure cancellation and batch timeouts.

#[path = "support/counting_alloc.rs"]
mod counting_alloc;
#[path = "support/mitm.rs"]
mod support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use counting_alloc::{live_bytes, CountingAllocator};
use diting_runtime::Engine;
use support::{
    build_client_hello_with_padding, http_get, key_for, scratch_cert_dir, tls_connect, EventHub,
    Harness, HttpReply, HyperReply, Origin, OriginMode, ResponseReader, TestAuthority, TEST_APP,
    TEST_UID,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

/// The counting allocator and `num_alive_tasks` are process/runtime wide, so
/// stress tests in this binary run one at a time.
static SERIAL: Mutex<()> = Mutex::const_new(());
const WAIT: Duration = Duration::from_secs(15);

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }
}

fn start_mitm(engine: &Arc<Engine>, authority: &TestAuthority, name: &str) -> (String, String) {
    let dir = scratch_cert_dir(name);
    let trust = authority.trust();
    let (ca_pem, _messages) = engine.mitm_state().start(&dir, &trust);
    assert!(!ca_pem.is_empty(), "the MITM CA must be available");
    let mitm = engine
        .mitm_state()
        .session()
        .expect("the session is active");
    mitm.filter().set_allowed_uids_csv(&TEST_UID.to_string());
    (dir, ca_pem)
}

async fn wait_until<F>(label: &str, timeout: Duration, mut condition: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for {label}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

#[tokio::test]
async fn concurrent_hot_updates_never_expose_half_updated_snapshots() {
    let _guard = SERIAL.lock().await;
    let engine = Arc::new(Engine::new());
    let settings = engine.mitm_state().settings();
    settings
        .set_limits_json(
            r#"{"maxSessions":11,"firstByteTimeoutMs":111,"clientHelloTimeoutMs":1011}"#,
        )
        .expect("initial limits");
    let stop = Arc::new(AtomicBool::new(false));

    let limits_writer = {
        let engine = Arc::clone(&engine);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let first =
                r#"{"maxSessions":11,"firstByteTimeoutMs":111,"clientHelloTimeoutMs":1011}"#;
            let second =
                r#"{"maxSessions":22,"firstByteTimeoutMs":222,"clientHelloTimeoutMs":2022}"#;
            for round in 0..3000 {
                let payload = if round % 2 == 0 { first } else { second };
                engine
                    .mitm_state()
                    .settings()
                    .set_limits_json(payload)
                    .expect("valid limits payload");
            }
            stop.store(true, Ordering::Release);
        })
    };
    let cosmetic_writer = {
        let engine = Arc::clone(&engine);
        std::thread::spawn(move || {
            let rules = r##"{"globalHide":["#banner"],"globalException":[],"domains":{}}"##;
            for round in 0..3000 {
                engine
                    .mitm_state()
                    .settings()
                    .set_cosmetic_rules(if round % 2 == 0 { "" } else { rules });
            }
        })
    };

    let mut reads = 0usize;
    while !stop.load(Ordering::Acquire) || reads < 100 {
        let snapshot = settings.snapshot();
        let limits = &snapshot.limits;
        let first = limits.max_sessions == 11
            && limits.first_byte_timeout_ms == 111
            && limits.client_hello_timeout_ms == 1011;
        let second = limits.max_sessions == 22
            && limits.first_byte_timeout_ms == 222
            && limits.client_hello_timeout_ms == 2022;
        assert!(
            first || second,
            "torn limits snapshot: sessions={} firstByte={} clientHello={}",
            limits.max_sessions,
            limits.first_byte_timeout_ms,
            limits.client_hello_timeout_ms
        );
        let empty = snapshot.cosmetic_rules_empty();
        assert_eq!(
            empty,
            snapshot.cosmetic_payload_bytes == 0,
            "torn cosmetic snapshot: empty={empty} bytes={}",
            snapshot.cosmetic_payload_bytes
        );
        reads += 1;
    }
    limits_writer.join().expect("limits writer finishes");
    cosmetic_writer.join().expect("cosmetic writer finishes");
    assert!(reads > 10, "the reader observed {reads} snapshots");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_rule_updates_under_live_traffic_keep_responses_consistent() {
    let _guard = SERIAL.lock().await;
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stress-hot-reload");
    let origin = Origin::start_tls(
        "hot.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("ok"))),
    )
    .await;
    let block_a = r#"[{"pattern":"https://hot.test/a","kind":"block"}]"#;
    let block_b = r#"[{"pattern":"https://hot.test/b","kind":"block"}]"#;
    engine
        .mitm_state()
        .settings()
        .set_request_rules(block_a)
        .expect("initial rules");

    let stop = Arc::new(AtomicBool::new(false));
    let updater = {
        let engine = Arc::clone(&engine);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            for round in 0..400 {
                let payload = if round % 2 == 0 { block_b } else { block_a };
                engine
                    .mitm_state()
                    .settings()
                    .set_request_rules(payload)
                    .expect("valid request rules");
                std::thread::yield_now();
            }
            stop.store(true, Ordering::Release);
        })
    };

    let mitm = engine.mitm_state().session().expect("active session");
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 44101), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "hot.test")
        .await
        .expect("trust the MITM certificate");
    let mut blocked = 0usize;
    let mut allowed = 0usize;
    for index in 0..120 {
        let path = if index % 2 == 0 { "/a" } else { "/b" };
        client
            .write_all(&http_get("hot.test", path, "text/plain"))
            .await
            .expect("write request");
        let response = ResponseReader::new()
            .read(&mut client)
            .await
            .expect("read response under hot reload");
        match response.status {
            204 => blocked += 1,
            200 => {
                assert_eq!(response.body_text(), "ok", "request {index} {path}");
                allowed += 1;
            }
            other => panic!("request {index} {path} got unexpected status {other}"),
        }
    }
    updater.join().expect("rule updater finishes");
    assert!(stop.load(Ordering::Acquire));
    assert_eq!(
        mitm.active_sessions(),
        1,
        "the live session survives reloads"
    );
    assert!(
        blocked > 0 && allowed > 0,
        "both rule versions should be observed: blocked={blocked} allowed={allowed}"
    );

    engine
        .mitm_state()
        .settings()
        .set_request_rules(block_a)
        .expect("final rules");
    client
        .write_all(&http_get("hot.test", "/a", "text/plain"))
        .await
        .expect("write final blocked request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read final blocked response");
    assert_eq!(response.status, 204);
    client
        .write_all(&http_get("hot.test", "/b", "text/plain"))
        .await
        .expect("write final allowed request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read final allowed response");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "ok");
    let _ = client.shutdown().await;
    drop(client);
    assert!(harness.wait_handler(WAIT).await, "handler exits on EOF");
    wait_until("sessions to drain", WAIT, || mitm.active_sessions() == 0).await;
}

fn split_into_records(hello: &[u8], rng: &mut Rng) -> Vec<u8> {
    let handshake = &hello[5..];
    let mut out = Vec::new();
    let mut at = 0;
    while at < handshake.len() {
        let remaining = handshake.len() - at;
        let take = match rng.below(3) {
            0 => 1,
            1 => remaining.min(1 + rng.below(31)),
            _ => remaining.min(1 + rng.below(400)),
        };
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(take as u16).to_be_bytes());
        out.extend_from_slice(&handshake[at..at + take]);
        at += take;
    }
    out
}

#[tokio::test]
async fn fragmented_and_malformed_client_hello_bytes_replay_losslessly() {
    let _guard = SERIAL.lock().await;
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "stress-replay");
    let mitm = engine.mitm_state().session().expect("active session");
    mitm.filter().set_bypass_rules("frag.test");
    let origin = Origin::start_plain(OriginMode::Record).await;
    let hub = EventHub::start();
    let mut rng = Rng::new(0x5eed_0000_0000_0004);

    for case in 0..12 {
        let padding = rng.below(3000);
        let hello = build_client_hello_with_padding("frag.test", &["h2", "http/1.1"], padding);
        let payload = match case % 5 {
            0 => hello,
            1 => split_into_records(&hello, &mut rng),
            2 => {
                let cut = 1 + rng.below(hello.len() - 1);
                hello[..cut].to_vec()
            }
            3 => {
                let mut broken = hello;
                broken[5] = 0x02;
                broken
            }
            _ => {
                let len = 1 + rng.below(200);
                let mut random = vec![0u8; len];
                for byte in &mut random {
                    *byte = (rng.next() & 0xff) as u8;
                }
                random[0] = if rng.below(2) == 0 { 0x00 } else { 0xff };
                random
            }
        };
        origin.clear();
        let mut harness = Harness::start_on(
            &hub,
            Arc::clone(&engine),
            key_for(origin.addr, 44120 + case as u16),
            TEST_APP,
        );
        let client = harness.client();
        let mut at = 0;
        while at < payload.len() {
            let take = (1 + rng.below(180)).min(payload.len() - at);
            client.send(&payload[at..at + take]);
            at += take;
        }
        client.eof();
        let label = format!("case {case} replay of {} bytes", payload.len());
        wait_until(&label, WAIT, || origin.received().len() >= payload.len()).await;
        assert_eq!(origin.received(), payload, "{label}");
        drop(client);
        assert!(harness.wait_handler(WAIT).await, "{label}: handler exits");
        wait_until(&format!("{label}: origin connection closes"), WAIT, || {
            origin.active_connections() == 0
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_concurrent_rounds_leave_no_tasks_connections_or_memory_growth() {
    let _guard = SERIAL.lock().await;
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stress-rounds");
    let origin = Origin::start_tls(
        "stress.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("ok"))),
    )
    .await;
    let mitm = engine.mitm_state().session().expect("active session");
    let hub = EventHub::start();
    let baseline_tasks = alive_tasks();

    const ROUNDS: usize = 10;
    const PER_ROUND: usize = 32;
    let mut live_by_round = Vec::new();
    for round in 0..ROUNDS {
        let mut work = Vec::new();
        for index in 0..PER_ROUND {
            let engine = Arc::clone(&engine);
            let hub = Arc::clone(&hub);
            let ca_pem = ca_pem.clone();
            let addr = origin.addr;
            let connection_port = 44150 + (round * PER_ROUND + index) as u16;
            work.push(async move {
                let mut harness =
                    Harness::start_on(&hub, engine, key_for(addr, connection_port), TEST_APP);
                let mut client = tls_connect(harness.client(), &ca_pem, "stress.test")
                    .await
                    .map_err(|error| format!("round {round} conn {index} handshake: {error}"))?;
                client
                    .write_all(&http_get("stress.test", "/", "text/plain"))
                    .await
                    .map_err(|error| format!("round {round} conn {index} write: {error}"))?;
                let response = ResponseReader::new()
                    .read(&mut client)
                    .await
                    .map_err(|error| format!("round {round} conn {index} read: {error}"))?;
                if response.status != 200 || response.body_text() != "ok" {
                    return Err(format!(
                        "round {round} conn {index} got status {} body {:?}",
                        response.status,
                        response.body_text()
                    ));
                }
                let _ = client.shutdown().await;
                drop(client);
                if !harness.wait_handler(WAIT).await {
                    return Err(format!("round {round} conn {index} handler did not exit"));
                }
                Ok::<(), String>(())
            });
        }
        for result in futures_util::future::join_all(work).await {
            if let Err(error) = result {
                panic!("{error}");
            }
        }
        wait_until(
            &format!("round {round} origin connections to close"),
            WAIT,
            || origin.active_connections() == 0,
        )
        .await;
        wait_until(&format!("round {round} sessions to drain"), WAIT, || {
            mitm.active_sessions() == 0
        })
        .await;
        wait_until(&format!("round {round} tasks to settle"), WAIT, || {
            alive_tasks() <= baseline_tasks + 1
        })
        .await;
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        let live = live_bytes();
        println!(
            "mitm_stress round {round}: connections={} live_bytes={live} alive_tasks={}",
            origin.connections(),
            alive_tasks()
        );
        live_by_round.push(live);
    }

    assert_eq!(
        origin.connections(),
        ROUNDS * PER_ROUND,
        "every connection reached the origin exactly once"
    );
    assert!(
        alive_tasks() <= baseline_tasks + 1,
        "tasks leaked: baseline={baseline_tasks} now={}",
        alive_tasks()
    );
    let early = live_by_round[1];
    let late = *live_by_round.last().expect("rounds recorded");
    let spread = live_by_round.iter().max().copied().unwrap_or(0)
        - live_by_round.iter().min().copied().unwrap_or(0);
    assert!(
        late <= early + 2 * 1024 * 1024 && spread <= 3 * 1024 * 1024,
        "live bytes grew across rounds (early={early}, late={late}, spread={spread}): {live_by_round:?}"
    );
    // The shared TLS session cache is bounded at 256 entries and is full by
    // the last rounds, so the tail must stay flat; a per-connection leak would
    // keep growing through these rounds.
    let tail = &live_by_round[ROUNDS - 3..];
    let tail_max = tail.iter().max().copied().unwrap_or(0);
    let tail_min = tail.iter().min().copied().unwrap_or(0);
    assert!(
        tail_max - tail_min <= 256 * 1024,
        "live bytes still grow in late rounds ({tail_min}..{tail_max}): {live_by_round:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_backpressured_slow_client_releases_tasks_and_connections() {
    let _guard = SERIAL.lock().await;
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stress-backpressure-cancel");
    let origin = Origin::start_tls(
        "slow.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::bytes(vec![
            b'a';
            4 * 1024 * 1024
        ]))),
    )
    .await;
    let mitm = engine.mitm_state().session().expect("active session");
    let baseline_tasks = alive_tasks();
    let mut harness =
        Harness::start_cancellable(Arc::clone(&engine), key_for(origin.addr, 44301), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "slow.test")
        .await
        .expect("trust the MITM certificate");
    harness.hub.pause();
    client
        .write_all(&http_get("slow.test", "/large", "application/octet-stream"))
        .await
        .expect("write request");
    wait_until("the response to start queueing", WAIT, || {
        !harness.hub.events().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let queued = harness.hub.events().len();
    assert!(queued > 0 && queued < 4096, "bounded write queue: {queued}");
    assert_eq!(
        harness.hub.events().command_dropped(),
        0,
        "credit backpressure keeps the queue below overflow"
    );

    harness.cancel_flow();
    assert!(
        harness.wait_handler(WAIT).await,
        "cancelling a backpressured flow exits the handler promptly"
    );
    wait_until("sessions to drain after cancel", WAIT, || {
        mitm.active_sessions() == 0
    })
    .await;
    harness.hub.resume();
    wait_until("the event queue to drain", WAIT, || {
        harness.hub.events().is_empty()
    })
    .await;
    drop(client);
    drop(harness);
    wait_until("the origin connection to close", WAIT, || {
        origin.active_connections() == 0
    })
    .await;
    wait_until("tasks to settle after cancel", WAIT, || {
        alive_tasks() <= baseline_tasks + 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_peeks_time_out_and_release_handlers_without_leaks() {
    let _guard = SERIAL.lock().await;
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "stress-timeouts");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"firstByteTimeoutMs":40,"clientHelloTimeoutMs":40}"#)
        .expect("valid limits");
    let origin = Origin::start_plain(OriginMode::Record).await;
    let mitm = engine.mitm_state().session().expect("active session");
    let hub = EventHub::start();
    let baseline_tasks = alive_tasks();

    let mut idle = Vec::new();
    for index in 0..8u16 {
        let mut harness = Harness::start_on_cancellable(
            &hub,
            Arc::clone(&engine),
            key_for(origin.addr, 44320 + index),
            TEST_APP,
        );
        let pipe = harness.client();
        idle.push((harness, pipe));
    }
    let mut partial = Vec::new();
    let hello = support::build_client_hello("partial.test", &["http/1.1"]);
    for index in 0..8u16 {
        let mut harness = Harness::start_on_cancellable(
            &hub,
            Arc::clone(&engine),
            key_for(origin.addr, 44340 + index),
            TEST_APP,
        );
        let pipe = harness.client();
        pipe.send(&hello[..10]);
        partial.push((harness, pipe));
    }

    tokio::time::sleep(Duration::from_millis(120)).await;
    for (index, (harness, _pipe)) in idle.iter().enumerate() {
        assert!(
            harness.handler_finished(),
            "idle connection {index} should time out on the first byte"
        );
    }
    for (_harness, pipe) in &partial {
        pipe.eof();
    }
    for (mut harness, _pipe) in idle {
        assert!(
            harness.wait_handler(WAIT).await,
            "idle handler finishes after its timeout"
        );
    }
    for (mut harness, _pipe) in partial {
        assert!(
            harness.wait_handler(WAIT).await,
            "partial ClientHello handler finishes after EOF"
        );
    }
    wait_until("timed-out sessions to drain", WAIT, || {
        mitm.active_sessions() == 0
    })
    .await;
    wait_until("timed-out origin connections to close", WAIT, || {
        origin.active_connections() == 0
    })
    .await;
    wait_until("tasks to settle after timeouts", WAIT, || {
        alive_tasks() <= baseline_tasks + 1
    })
    .await;
}
