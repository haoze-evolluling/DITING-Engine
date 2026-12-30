//! Security regressions for MITM passthrough, candidate scope, host
//! normalization and request-rule matching. Driven through the real
//! `handle_tcp` path with the loopback fixture in `support/mitm.rs`.

#[path = "support/mitm.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use diting_runtime::Engine;
use support::{
    http_get, key_for, scratch_cert_dir, tls_connect, Harness, HttpReply, Origin, OriginMode,
    RecordingLog, ResponseReader, TestAuthority, TEST_APP, TEST_UID,
};
use tokio::io::AsyncWriteExt;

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

async fn expect_close(pipe: &mut support::ClientPipe) {
    let mut scratch = [0u8; 64];
    use tokio::io::AsyncReadExt;
    let _ = tokio::time::timeout(WAIT, pipe.read(&mut scratch)).await;
}

#[tokio::test]
async fn a_blocked_host_with_unsupported_alpn_is_closed_not_replayed() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "blocked-alpn");
    let log = install_log(&engine);
    let error =
        engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["blocked.test"]}"#);
    assert!(error.is_empty(), "{error}");

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40101), TEST_APP);
    let mut client = harness.client();
    let hello = support::build_client_hello("blocked.test", &["foo/1"]);
    client
        .write_all(&hello)
        .await
        .expect("write the ClientHello");
    expect_close(&mut client).await;
    assert!(log.has("blocked.test", "blocked"), "{:?}", log.outcomes());
    assert!(
        origin.received().is_empty(),
        "a blocked host must not be replayed through the unsupported-ALPN fallback"
    );
}

#[tokio::test]
async fn a_blocked_host_with_an_incomplete_client_hello_is_closed_not_replayed() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "blocked-incomplete-hello");
    let log = install_log(&engine);
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"clientHelloTimeoutMs":60}"#)
        .expect("valid limits");
    let error =
        engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["blocked.test"]}"#);
    assert!(error.is_empty(), "{error}");

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40107), TEST_APP);
    let mut client = harness.client();
    let hello = support::build_client_hello("blocked.test", &["http/1.1"]);
    client
        .write_all(&hello[..hello.len() - 7])
        .await
        .expect("write the truncated ClientHello");
    expect_close(&mut client).await;
    assert!(log.has("blocked.test", "blocked"), "{:?}", log.outcomes());
    assert!(
        origin.received().is_empty(),
        "a blocked host must not be replayed through the incomplete-ClientHello fallback"
    );
}

#[tokio::test]
async fn a_blocked_sensitive_host_is_blocked_instead_of_passed_through() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "blocked-sensitive");
    let log = install_log(&engine);
    let error =
        engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["bank.example.test"]}"#);
    assert!(error.is_empty(), "{error}");

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40102), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(&http_get("bank.example.test", "/", "text/html"))
        .await
        .expect("write the request");
    expect_close(&mut client).await;
    assert!(
        log.has("bank.example.test", "blocked"),
        "{:?}",
        log.outcomes()
    );
    assert!(
        origin.received().is_empty(),
        "a blocked sensitive host must not be relayed raw"
    );
}

#[tokio::test]
async fn max_sessions_fallback_still_blocks_http_domains() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "blocked-max-sessions");
    let log = install_log(&engine);
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"maxSessions":1}"#)
        .expect("valid limits");
    let error =
        engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["blocked.test"]}"#);
    assert!(error.is_empty(), "{error}");

    let holder = Origin::start_tls(
        "hold.test",
        &authority,
        OriginMode::TlsHttp(HttpReply::text("hold")),
    )
    .await;
    let mut first = Harness::start(Arc::clone(&engine), key_for(holder.addr, 40103), TEST_APP);
    let pipe = first.client();
    let _first_client = tls_connect(pipe, &ca_pem, "hold.test")
        .await
        .expect("the first connection is intercepted");
    let mitm = engine.mitm_state().session().expect("active session");
    assert_eq!(mitm.active_sessions(), 1);

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40104), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(&http_get("blocked.test", "/", "text/html"))
        .await
        .expect("write the request");
    expect_close(&mut client).await;
    assert!(log.has("blocked.test", "blocked"), "{:?}", log.outcomes());
    assert!(
        origin.received().is_empty(),
        "the max_sessions fallback must not replay a blocked domain"
    );
}

#[tokio::test]
async fn a_duplicate_host_with_a_sensitive_second_name_is_passed_through() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "duplicate-host-sensitive");
    let log = install_log(&engine);
    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let origin = Origin::start_plain(OriginMode::RawReply(reply)).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40105), TEST_APP);
    let mut client = harness.client();
    let sent =
        b"GET / HTTP/1.1\r\nHost: example.test\r\nHost: bank.example.test\r\nConnection: close\r\n\r\n"
            .to_vec();
    client
        .write_all(&sent)
        .await
        .expect("write the duplicate-host request");
    let response = tokio::time::timeout(WAIT, ResponseReader::new().read(&mut client))
        .await
        .expect("the replayed reply arrives")
        .expect("read the reply");
    assert_eq!(response.status, 200);
    assert_eq!(origin.received(), sent);
    assert!(
        log.has("example.test", "passthrough"),
        "{:?}",
        log.outcomes()
    );
}

#[tokio::test]
async fn a_decorated_host_header_answers_400_without_reaching_the_origin() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "decorated-host");
    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40106), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.test@blocked.test\r\n\r\n")
        .await
        .expect("write the decorated-host request");
    let response = tokio::time::timeout(WAIT, ResponseReader::new().read(&mut client))
        .await
        .expect("a response arrives")
        .expect("read the response");
    assert_eq!(response.status, 400);
    assert!(
        origin.received().is_empty(),
        "the decorated request never reaches the origin"
    );
}
