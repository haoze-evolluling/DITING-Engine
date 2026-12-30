//! Phase 2 stability matrix: backpressure, task cancellation, limits,
//! memory-pressure degradation and configuration snapshot consistency.

#[path = "support/mitm.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use diting_runtime::mitm::limits::MemoryPressure;
use diting_runtime::tunnel::MemoryLink;
use diting_runtime::Engine;
use support::{
    build_client_hello, h2_get, h2_sender, http_get, key_for, scratch_cert_dir, tls_connect,
    tls_connect_alpn, Harness, HttpReply, HyperReply, Origin, OriginMode, RecordingLog,
    ResponseReader, TestAuthority, TEST_APP, TEST_UID,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const WAIT: Duration = Duration::from_secs(5);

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

fn install_log(engine: &Arc<Engine>) -> RecordingLog {
    let log = RecordingLog::new();
    engine
        .mitm_state()
        .settings()
        .set_http_log(Some(Arc::new(log.clone())));
    log
}

fn origin_ca_pem(authority: &TestAuthority) -> String {
    let der = authority.ca_der();
    diting_cert_core::pem::encode("CERTIFICATE", der.as_ref())
}

fn cosmetic_rules(engine: &Arc<Engine>) {
    engine.mitm_state().settings().set_cosmetic_rules(
        r##"{"globalHide":["#ad"],"globalException":[],
             "domains":{"pressure.test":{"hide":[".banner"],"exception":[]}}}"##,
    );
}

async fn wait_active_sessions(mitm: &Arc<diting_runtime::mitm::Mitm>, expected: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while mitm.active_sessions() != expected {
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "active sessions stayed {} instead of {expected}",
                mitm.active_sessions()
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn slow_client_backpressure_bounds_the_write_queue_and_resumes() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-backpressure");
    let body_len = 4 * 1024 * 1024;
    let origin = Origin::start_tls(
        "slow.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::bytes(vec![b'a'; body_len]))),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43001), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "slow.test")
        .await
        .expect("trust the MITM certificate");
    harness.hub.pause();
    client
        .write_all(&http_get("slow.test", "/large", "application/octet-stream"))
        .await
        .expect("send request");

    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if !harness.hub.events().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the response should start writing"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let events = harness.hub.events();
    let queued = events.len();
    assert!(queued > 0, "response writes are waiting in the queue");
    assert!(
        queued < 4096,
        "the MITM write queue stays bounded under a slow client: {queued}"
    );
    assert_eq!(
        events.command_dropped(),
        0,
        "credit backpressure must not drop queued events"
    );
    assert!(
        !harness.handler_finished(),
        "a backpressured session stays alive instead of aborting"
    );

    harness.hub.resume();
    let response = tokio::time::timeout(WAIT, ResponseReader::new().read(&mut client))
        .await
        .expect("the response completes after the client catches up")
        .expect("read the response");
    assert_eq!(response.status, 200);
    assert_eq!(response.body.len(), body_len);
}

#[tokio::test]
async fn cancelling_a_flow_terminates_the_mitm_session_and_releases_its_slot() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-cancel");
    let origin = Origin::start_tls(
        "cancel.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("ok"))),
    )
    .await;
    let mut harness =
        Harness::start_cancellable(Arc::clone(&engine), key_for(origin.addr, 43002), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "cancel.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("cancel.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.body_text(), "ok");
    let mitm = engine.mitm_state().session().expect("active session");
    assert_eq!(mitm.active_sessions(), 1);

    harness.cancel_flow();
    assert!(
        harness.wait_handler(WAIT).await,
        "the handler exits when its flow is cancelled"
    );
    wait_active_sessions(&mitm, 0).await;
    let mut scratch = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut scratch)).await;
    assert!(read.is_ok(), "the client connection is closed on cancel");
}

#[tokio::test]
async fn cancelling_during_a_partial_client_hello_stops_the_handler() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "stability-cancel-peek");
    let origin = Origin::start_tls(
        "peek.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("never"))),
    )
    .await;
    let mut harness =
        Harness::start_cancellable(Arc::clone(&engine), key_for(origin.addr, 43003), TEST_APP);
    let pipe = harness.client();
    let hello = build_client_hello("peek.test", &["http/1.1"]);
    pipe.send(&hello[..8]);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !harness.handler_finished(),
        "a partial ClientHello is pending"
    );
    harness.cancel_flow();
    assert!(
        harness.wait_handler(WAIT).await,
        "cancelling during ClientHello peek exits promptly"
    );
}

#[tokio::test]
async fn stopping_mitm_cancels_active_sessions_and_restart_accepts_new_connections() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (dir, ca_pem) = start_mitm(&engine, &authority, "stability-stop");
    let origin = Origin::start_tls(
        "restart.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("restarted"))),
    )
    .await;
    let mut first = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43004), TEST_APP);
    let pipe = first.client();
    let mut client = tls_connect(pipe, &ca_pem, "restart.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("restart.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.body_text(), "restarted");
    let mitm = engine.mitm_state().session().expect("active session");
    assert_eq!(mitm.active_sessions(), 1);

    engine.mitm_state().stop();
    assert!(mitm.is_closed(), "stop closes the old MITM session");
    assert!(
        first.wait_handler(WAIT).await,
        "stopping MITM cancels active handlers"
    );
    wait_active_sessions(&mitm, 0).await;
    assert!(!engine.mitm_state().active());

    let (new_pem, _messages) = engine.mitm_state().start(&dir, &authority.trust());
    assert!(!new_pem.is_empty(), "restart yields the same CA");
    let restarted = engine.mitm_state().session().expect("restarted session");
    restarted
        .filter()
        .set_allowed_uids_csv(&TEST_UID.to_string());
    let mut second = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43005), TEST_APP);
    let pipe = second.client();
    let mut client = tls_connect(pipe, &new_pem, "restart.test")
        .await
        .expect("trust the restarted certificate");
    client
        .write_all(&http_get("restart.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.body_text(), "restarted");
    assert_eq!(restarted.active_sessions(), 1);
}

#[test]
fn engine_full_stop_and_restart_close_the_old_links() {
    let engine = Arc::new(Engine::new());
    let first_link = Arc::new(MemoryLink::new(1400));
    let first: Arc<dyn diting_runtime::PacketLink> = first_link.clone();
    engine
        .start_full_with_link(first)
        .expect("start the full tunnel");
    assert!(engine.is_full_running());
    engine.stop_full();
    assert!(!engine.is_full_running());
    assert!(first_link.is_closed(), "the old link is closed on stop");

    let second_link = Arc::new(MemoryLink::new(1400));
    let second: Arc<dyn diting_runtime::PacketLink> = second_link.clone();
    engine
        .start_full_with_link(second)
        .expect("restart the full tunnel");
    assert!(engine.is_full_running());
    engine.stop_full();
    assert!(!engine.is_full_running());
    assert!(second_link.is_closed(), "the restarted link closes on stop");
}

#[tokio::test]
async fn max_sessions_falls_back_to_transparent_relay_and_frees_on_close() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-session-limit");
    let log = install_log(&engine);
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"maxSessions":1}"#)
        .expect("valid limits");
    let origin = Origin::start_tls(
        "limit.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("origin-ok"))),
    )
    .await;
    let origin_pem = origin_ca_pem(&authority);

    let mut first = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43006), TEST_APP);
    let pipe = first.client();
    let mut first_client = tls_connect(pipe, &ca_pem, "limit.test")
        .await
        .expect("the first connection is intercepted");
    let mitm = engine.mitm_state().session().expect("active session");
    assert_eq!(mitm.active_sessions(), 1);

    let mut second = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43007), TEST_APP);
    let pipe = second.client();
    let mut second_client = tls_connect(pipe, &origin_pem, "limit.test")
        .await
        .expect("the second connection is transparently relayed to the real origin");
    second_client
        .write_all(&http_get("limit.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut second_client)
        .await
        .expect("transparent response");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "origin-ok");
    assert!(
        log.entries().iter().any(|entry| {
            entry.1 == "limit.test" && entry.3 == "passthrough" && entry.4 == "max_sessions"
        }),
        "the session limit fallback is logged: {:?}",
        log.entries()
    );
    drop(second);
    drop(second_client);

    first_client
        .write_all(&http_get("limit.test", "/", "text/plain"))
        .await
        .expect("the intercepted connection still answers");
    let response = ResponseReader::new()
        .read(&mut first_client)
        .await
        .expect("intercepted response");
    assert_eq!(response.body_text(), "origin-ok");
    drop(first_client);
    drop(first);
    wait_active_sessions(&mitm, 0).await;

    let mut third = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43008), TEST_APP);
    let pipe = third.client();
    let mut third_client = tls_connect(pipe, &ca_pem, "limit.test")
        .await
        .expect("a freed slot is intercepted again");
    third_client
        .write_all(&http_get("limit.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut third_client)
        .await
        .expect("intercepted response after release");
    assert_eq!(response.body_text(), "origin-ok");
    assert_eq!(mitm.active_sessions(), 1);
}

#[tokio::test]
async fn slow_first_byte_connection_is_released_after_the_configured_timeout() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "stability-first-byte");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"firstByteTimeoutMs":80}"#)
        .expect("valid limits");
    let mitm = engine.mitm_state().session().expect("active session");
    let mut harness = Harness::start_cancellable(
        Arc::clone(&engine),
        key_for("127.0.0.1:9".parse().expect("local"), 43009),
        TEST_APP,
    );
    let _pipe = harness.client();
    let started = tokio::time::Instant::now();
    assert!(
        harness.wait_handler(Duration::from_secs(2)).await,
        "an idle first-byte wait is released by the configured timeout"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(60),
        "the configured budget is not bypassed: {:?}",
        started.elapsed()
    );
    assert_eq!(mitm.active_sessions(), 0);
}

#[tokio::test]
async fn slow_tls_handshake_times_out_and_releases_the_session() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "stability-tls-timeout");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"tlsHandshakeTimeoutMs":300}"#)
        .expect("valid limits");
    let origin = Origin::start_tls(
        "slowtls.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("never"))),
    )
    .await;
    let mut harness =
        Harness::start_cancellable(Arc::clone(&engine), key_for(origin.addr, 43015), TEST_APP);
    let ca_pem = engine.mitm_state().session().expect("session").ca_pem();
    let pipe = harness.client();
    let config =
        support::tls_client_config_alpn(support::root_store_from_pem(&ca_pem), &["http/1.1"]);
    let name = rustls::pki_types::ServerName::try_from("slowtls.test".to_string())
        .expect("valid server name");
    // Send the ClientHello, then stop driving the client handshake so the
    // server-side accept must time out.
    let mut stalled = Box::pin(tokio_rustls::TlsConnector::from(config).connect(name, pipe));
    let waker = futures_util::task::noop_waker();
    let mut context = std::task::Context::from_waker(&waker);
    let _ = std::future::Future::poll(stalled.as_mut(), &mut context);
    let started = tokio::time::Instant::now();
    assert!(
        harness.wait_handler(Duration::from_secs(3)).await,
        "a stalled client TLS handshake is released"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "the configured handshake budget is honored: {:?}",
        started.elapsed()
    );
    let mitm = engine.mitm_state().session().expect("active session");
    wait_active_sessions(&mitm, 0).await;
}

#[tokio::test]
async fn slow_request_headers_time_out_and_release_the_session() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-header-timeout");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"requestHeaderTimeoutMs":120,"sessionIdleTimeoutMs":10000}"#)
        .expect("valid limits");
    let origin = Origin::start_tls(
        "headers.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("never"))),
    )
    .await;
    let mut harness =
        Harness::start_cancellable(Arc::clone(&engine), key_for(origin.addr, 43016), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "headers.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: headers.test\r\n")
        .await
        .expect("send partial headers");
    let started = tokio::time::Instant::now();
    assert!(
        harness.wait_handler(Duration::from_secs(2)).await,
        "an incomplete request head is released by the header timeout"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(80),
        "the configured header budget is honored: {:?}",
        started.elapsed()
    );
    let mitm = engine.mitm_state().session().expect("active session");
    wait_active_sessions(&mitm, 0).await;
}

#[tokio::test]
async fn slow_upstream_response_headers_time_out_with_504_and_release_the_session() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-upstream-header");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"upstreamResponseHeaderTimeoutMs":120,"sessionIdleTimeoutMs":10000}"#)
        .expect("valid limits");
    let origin = Origin::start_tls("headers.test", &authority, OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43017), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "headers.test")
        .await
        .expect("trust the MITM certificate");
    let started = tokio::time::Instant::now();
    client
        .write_all(&http_get("headers.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        ResponseReader::new().read(&mut client),
    )
    .await
    .expect("the upstream header timeout answers in time")
    .expect("504 response");
    assert_eq!(response.status, 504);
    assert!(
        response.body_text().contains("upstream response timeout"),
        "{}",
        response.body_text()
    );
    assert!(
        started.elapsed() >= Duration::from_millis(80),
        "the configured upstream header budget is honored: {:?}",
        started.elapsed()
    );
    drop(client);
    let mitm = engine.mitm_state().session().expect("active session");
    wait_active_sessions(&mitm, 0).await;
    assert!(
        harness.wait_handler(Duration::from_secs(2)).await,
        "the timed out session handler exits"
    );
}

#[tokio::test]
async fn a_stalled_h2_upstream_times_out_with_504() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-upstream-h2-handshake");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"upstreamResponseHeaderTimeoutMs":120,"sessionIdleTimeoutMs":10000}"#)
        .expect("valid limits");
    let origin =
        Origin::start_tls_alpn("h2stall.test", &authority, OriginMode::Record, &["h2"]).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43019), TEST_APP);
    let pipe = harness.client();
    let client = tls_connect_alpn(pipe, &ca_pem, "h2stall.test", &["h2"])
        .await
        .expect("trust the MITM certificate with h2");
    let mut sender = h2_sender(client).await.expect("client h2 handshake");
    let started = tokio::time::Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        h2_get(&mut sender, "h2stall.test", "/"),
    )
    .await
    .expect("the stalled h2 handshake answers in time")
    .expect("504 response");
    assert_eq!(response.status, 504);
    assert!(
        String::from_utf8_lossy(&response.body).contains("timeout"),
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    assert!(
        started.elapsed() >= Duration::from_millis(80),
        "the configured upstream timeout budget is honored: {:?}",
        started.elapsed()
    );
    drop(sender);
    let mitm = engine.mitm_state().session().expect("active session");
    wait_active_sessions(&mitm, 0).await;
    assert!(
        harness.wait_handler(Duration::from_secs(2)).await,
        "the timed out h2 session handler exits"
    );
}

#[tokio::test]
async fn stalled_upstream_response_bodies_time_out_and_release_the_session() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-upstream-body");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(
            r#"{"upstreamResponseBodyIdleTimeoutMs":120,"sessionIdleTimeoutMs":10000}"#,
        )
        .expect("valid limits");
    let origin = Origin::start_tls(
        "bodytimeout.test",
        &authority,
        OriginMode::Hyper(HyperReply::Stream {
            content_type: "text/plain".to_string(),
            headers: Vec::new(),
            chunks: vec![b"first".to_vec(), b"second".to_vec()],
            delay: Duration::from_millis(800),
            trailers: Vec::new(),
        }),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43018), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "bodytimeout.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("bodytimeout.test", "/", "text/plain"))
        .await
        .expect("write request");
    let started = tokio::time::Instant::now();
    let mut raw = Vec::new();
    let mut scratch = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), client.read(&mut scratch)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => raw.extend_from_slice(&scratch[..read]),
            Ok(Err(_)) => break,
            Err(_) => panic!("the stalled response body did not time out"),
        }
    }
    let elapsed = started.elapsed();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("200 OK"), "response head arrived: {text}");
    assert!(text.contains("first"), "the first chunk arrived: {text}");
    assert!(
        !text.contains("second"),
        "the delayed chunk never arrives: {text}"
    );
    assert!(
        elapsed < Duration::from_millis(600),
        "the body idle timeout fires before the delayed chunk: {elapsed:?}"
    );
    drop(client);
    let mitm = engine.mitm_state().session().expect("active session");
    wait_active_sessions(&mitm, 0).await;
    assert!(
        harness.wait_handler(Duration::from_secs(2)).await,
        "the timed out session handler exits"
    );
}

#[tokio::test]
async fn responses_over_the_configured_limit_fail_explicitly() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-response-limit");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"maxResponseBodyBytes":1024}"#)
        .expect("valid limits");
    let origin = Origin::start_tls(
        "body.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::bytes(vec![b'a'; 4096]))),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43010), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "body.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("body.test", "/", "application/octet-stream"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("the oversized response is rejected before streaming");
    assert_eq!(response.status, 502);
    assert!(
        response.body_text().contains("response body exceeds limit"),
        "{}",
        response.body_text()
    );
}

#[tokio::test]
async fn requests_over_the_configured_body_limit_answer_413() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-request-limit");
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"maxRequestBodyBytes":16}"#)
        .expect("valid limits");
    let origin = Origin::start_tls(
        "request-limit.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("nope"))),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43011), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "request-limit.test")
        .await
        .expect("trust the MITM certificate");
    let mut request =
        b"POST / HTTP/1.1\r\nHost: request-limit.test\r\nContent-Length: 64\r\n\r\n".to_vec();
    request.extend_from_slice(&[b'x'; 64]);
    client.write_all(&request).await.expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("the oversized request is rejected");
    assert_eq!(response.status, 413);
}

#[tokio::test]
async fn memory_pressure_skips_injection_and_resumes_when_normal() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-pressure");
    cosmetic_rules(&engine);
    let origin = Origin::start_tls(
        "pressure.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::html(
            "<html><head></head><body>pressure</body></html>",
        ))),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43012), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "pressure.test")
        .await
        .expect("trust the MITM certificate");
    for _ in 0..2 {
        client
            .write_all(&http_get("pressure.test", "/", "text/html"))
            .await
            .expect("write request");
        let response = ResponseReader::new()
            .read(&mut client)
            .await
            .expect("read response");
        let body = response.body_text();
        assert!(body.contains("pressure"));
        assert!(
            body.contains("cosmetic.css?h=pressure.test"),
            "normal pressure injects: {body}"
        );
    }

    engine
        .mitm_state()
        .settings()
        .set_memory_pressure(MemoryPressure::High);
    client
        .write_all(&http_get("pressure.test", "/", "text/html"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response under pressure");
    assert_eq!(response.status, 200);
    let body = response.body_text();
    assert!(body.contains("pressure"), "forwarding still works: {body}");
    assert!(
        !body.contains("cosmetic.css"),
        "high pressure skips injection: {body}"
    );

    engine
        .mitm_state()
        .settings()
        .set_memory_pressure(MemoryPressure::Normal);
    client
        .write_all(&http_get("pressure.test", "/", "text/html"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response after recovery");
    assert!(
        response
            .body_text()
            .contains("cosmetic.css?h=pressure.test"),
        "injection resumes at normal pressure: {}",
        response.body_text()
    );
}

#[tokio::test]
async fn high_pressure_skips_remove_param_rewrite() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "stability-pressure-rewrite");
    engine
        .mitm_state()
        .settings()
        .set_remove_param_rules(r#"[{"pattern":"example.test","param":"utm_source"}]"#)
        .expect("valid remove-param rules");
    let origin = Origin::start_plain(OriginMode::Http(HttpReply::html(
        "<html><head></head><body>ok</body></html>",
    )))
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43013), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(&http_get(
            "example.test",
            "/page?utm_source=1&keep=2",
            "text/html",
        ))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.status, 200);
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let received = origin.received();
        if String::from_utf8_lossy(&received).contains("/page?keep=2") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "normal pressure removes the tracked parameter"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    origin.clear();
    engine
        .mitm_state()
        .settings()
        .set_memory_pressure(MemoryPressure::High);
    client
        .write_all(&http_get(
            "example.test",
            "/page?utm_source=1&keep=2",
            "text/html",
        ))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.status, 200);
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let received = origin.received();
        if String::from_utf8_lossy(&received).contains("utm_source=1") {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "high pressure leaves the URL unmodified"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn hot_rule_updates_apply_to_subsequent_requests_without_reconnecting() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "stability-hot");
    let log = install_log(&engine);
    let origin = Origin::start_tls(
        "hot.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("hot-body"))),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 43014), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "hot.test")
        .await
        .expect("trust the MITM certificate");

    client
        .write_all(&http_get("hot.test", "/allowed", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.status, 200);

    engine
        .mitm_state()
        .settings()
        .set_request_rules(r#"[{"pattern":"https://hot.test/ads","kind":"block"}]"#)
        .expect("valid request rules");
    client
        .write_all(&http_get("hot.test", "/ads", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read blocked response");
    assert_eq!(response.status, 204);
    assert!(log.has("hot.test", "blocked"), "{:?}", log.entries());

    engine
        .mitm_state()
        .settings()
        .set_request_rules("")
        .expect("clear rules");
    client
        .write_all(&http_get("hot.test", "/ads", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response after clear");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "hot-body");
}
