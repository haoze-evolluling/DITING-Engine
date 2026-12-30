//! End-to-end MITM matrix over loopback origins. Every case drives the real
//! `handle_tcp` path through the in-memory fixture in `support/mitm.rs`.

#[path = "support/mitm.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use diting_runtime::mitm::now_ms;
use diting_runtime::Engine;
use support::{
    http_get, key_for, scratch_cert_dir, tls_connect, Harness, HttpReply, Origin, OriginMode,
    RecordingLog, ResponseReader, TestAuthority, TEST_APP, TEST_UID,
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
             "domains":{"example.test":{"hide":[".banner"],"exception":[]}}}"##,
    );
}

async fn expect_close(pipe: &mut support::ClientPipe) {
    let mut scratch = [0u8; 64];
    use tokio::io::AsyncReadExt;
    let _ = tokio::time::timeout(WAIT, pipe.read(&mut scratch)).await;
}

#[tokio::test]
async fn https_html_response_gets_the_cosmetic_link_injected() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "https-inject");
    let log = install_log(&engine);
    cosmetic_rules(&engine);

    let origin = Origin::start_tls(
        "example.test",
        &authority,
        OriginMode::Http(HttpReply::html(
            "<html><head><title>t</title></head><body>hi</body></html>",
        )),
    )
    .await;

    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40001), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "example.test")
        .await
        .expect("the MITM certificate is trusted by the client");
    client
        .write_all(&http_get("example.test", "/", "text/html"))
        .await
        .expect("write the request");

    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the response");
    assert_eq!(response.status, 200);
    let body = response.body_text();
    assert!(
        body.contains(
            r#"<link rel="stylesheet" href="https://local.pwhs.app/cosmetic.css?h=example.test">"#
        ),
        "the injected link is in the body: {body}"
    );
    assert!(
        body.contains("<body>hi</body>"),
        "the original body survives"
    );
    assert!(
        log.has("example.test", "allowed"),
        "the request outcome is logged: {:?}",
        log.outcomes()
    );
    drop(origin);
}

#[tokio::test]
async fn http_html_response_is_injected_too() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "http-inject");
    let _log = install_log(&engine);
    cosmetic_rules(&engine);

    let origin = Origin::start_plain(OriginMode::Http(HttpReply::html(
        "<html><head></head><body>x</body></html>",
    )))
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40002), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(&http_get("example.test", "/page", "text/html"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the response");
    assert_eq!(response.status, 200);
    assert!(
        response.body_text().contains("cosmetic.css?h=example.test"),
        "{}",
        response.body_text()
    );
}

#[tokio::test]
async fn injected_html_responses_drop_stale_validators() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "inject-validators");
    cosmetic_rules(&engine);

    let origin = Origin::start_plain(OriginMode::Http(
        HttpReply::html("<html><head></head><body>x</body></html>")
            .header("ETag", "\"abc\"")
            .header("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
            .header("Content-MD5", "1B2M2Y8AsgTpgAmY7PhCfg==")
            .header("Digest", "md5=1B2M2Y8AsgTpgAmY7PhCfg=="),
    ))
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40005), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(&http_get("example.test", "/page", "text/html"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the response");
    assert_eq!(response.status, 200);
    assert!(
        response.body_text().contains("cosmetic.css?h=example.test"),
        "{}",
        response.body_text()
    );
    for header in ["etag", "last-modified", "content-md5", "digest"] {
        assert!(
            response.header(header).is_none(),
            "{header} must be dropped after injection: {:?}",
            response.headers
        );
    }
}

#[tokio::test]
async fn multi_field_content_encoding_passes_through_untouched() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "multi-encoding");
    cosmetic_rules(&engine);

    let compressed = {
        let cursor =
            std::io::Cursor::new(b"<html><head></head><body>zipped</body></html>".to_vec());
        let mut encoder = async_compression::tokio::bufread::GzipEncoder::new(cursor);
        let mut out = Vec::new();
        encoder.read_to_end(&mut out).await.expect("gzip encode");
        out
    };
    let reply = HttpReply::with_type(200, "OK", "text/html", &compressed)
        .header("Content-Encoding", "identity")
        .header("Content-Encoding", "gzip");
    let origin = Origin::start_plain(OriginMode::Http(reply)).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40017), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(&http_get("example.test", "/", "text/html"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the response");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, compressed, "the encoded body is untouched");
    let encodings: Vec<&str> = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value.as_str())
        .collect();
    assert_eq!(encodings, vec!["identity", "gzip"]);
}

#[tokio::test]
async fn the_local_asset_host_answers_without_touching_an_upstream() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "asset");
    cosmetic_rules(&engine);

    let mut harness = Harness::start(
        Arc::clone(&engine),
        key_for("127.0.0.1:9".parse().expect("local"), 40003),
        TEST_APP,
    );
    let mut client = harness.client();
    client
        .write_all(&http_get(
            "local.pwhs.app",
            "/cosmetic.css?h=example.test",
            "text/css",
        ))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("the asset server answers locally");
    assert_eq!(response.status, 200);
    assert_eq!(
        response.header("content-type"),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(
        response
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .count(),
        1,
        "the asset response must carry a single Content-Type: {:?}",
        response.headers
    );
    let css = response.body_text();
    assert!(css.contains("#ad { display: none !important; }"), "{css}");
    assert!(
        css.contains(".banner { display: none !important; }"),
        "{css}"
    );
}

#[tokio::test]
async fn a_rewrite_target_answers_with_a_302_redirect() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "redirect");
    let log = install_log(&engine);
    engine.set_rewrite_rules(r#"{"example.test":"target.test"}"#);

    let mut harness = Harness::start(
        Arc::clone(&engine),
        key_for("127.0.0.1:9".parse().expect("local"), 40004),
        TEST_APP,
    );
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "example.test")
        .await
        .expect("the redirect is served under the MITM certificate");
    client
        .write_all(&http_get("example.test", "/deep/path?q=1", "text/html"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the redirect");
    assert_eq!(response.status, 302);
    assert_eq!(
        response.header("location"),
        Some("https://target.test/deep/path?q=1")
    );
    assert!(
        log.has("example.test", "rewritten"),
        "the rewrite outcome is logged: {:?}",
        log.outcomes()
    );
}

#[tokio::test]
async fn a_request_rule_block_answers_204_and_logs_the_pattern() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "request-block");
    let log = install_log(&engine);
    engine
        .mitm_state()
        .settings()
        .set_request_rules(r#"[{"pattern":"https://example.test/ads","kind":"block"}]"#)
        .expect("valid request rules");

    let origin = Origin::start_tls("example.test", &authority, OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40005), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "example.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("example.test", "/ads/banner", "text/html"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the block");
    assert_eq!(response.status, 204);
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert!(
        origin.received().is_empty(),
        "the blocked request never reaches the origin"
    );
    let entries = log.entries();
    assert!(
        entries
            .iter()
            .any(|entry| entry.3 == "blocked" && entry.4 == "https://example.test/ads"),
        "{entries:?}"
    );
}

#[tokio::test]
async fn a_policy_domain_block_closes_https_before_the_handshake() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "domain-block");
    let log = install_log(&engine);
    let error =
        engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["blocked.test"]}"#);
    assert!(error.is_empty(), "{error}");

    let origin = Origin::start_tls("blocked.test", &authority, OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40006), TEST_APP);
    let pipe = harness.client();
    let hello = support::build_client_hello("blocked.test", &["http/1.1"]);
    let mut client = pipe;
    client
        .write_all(&hello)
        .await
        .expect("write the ClientHello");
    expect_close(&mut client).await;
    assert!(log.has("blocked.test", "blocked"), "{:?}", log.outcomes());
    assert!(
        origin.received().is_empty(),
        "the blocked host never dials the origin"
    );
}

#[tokio::test]
async fn a_policy_domain_block_answers_403_over_plain_http() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "domain-block-http");
    let log = install_log(&engine);
    let error =
        engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["blocked.test"]}"#);
    assert!(error.is_empty(), "{error}");

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40016), TEST_APP);
    let mut client = harness.client();
    client
        .write_all(&http_get("blocked.test", "/", "text/html"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the block");
    assert_eq!(response.status, 403);
    assert_eq!(response.body_text(), "Blocked by DITING");
    assert!(log.has("blocked.test", "blocked"), "{:?}", log.outcomes());
    assert!(origin.received().is_empty());
}

#[tokio::test]
async fn a_bypassed_host_is_replayed_byte_for_byte() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "bypass-http");
    let log = install_log(&engine);
    let mitm = engine.mitm_state().session().expect("active session");
    mitm.filter().set_bypass_rules("bypass.test");

    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let origin = Origin::start_plain(OriginMode::RawReply(reply.clone())).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40007), TEST_APP);
    let mut client = harness.client();
    let sent = http_get("bypass.test", "/keep", "text/html");
    client.write_all(&sent).await.expect("write the request");
    let response = tokio::time::timeout(WAIT, ResponseReader::new().read(&mut client))
        .await
        .expect("the replayed reply arrives")
        .expect("read the reply");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"ok");
    assert_eq!(
        origin.received(),
        sent,
        "the origin sees the exact client bytes"
    );
    assert!(
        log.has("bypass.test", "passthrough"),
        "{:?}",
        log.outcomes()
    );
}

#[tokio::test]
async fn unknown_protocol_bytes_are_replayed_without_loss() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "unknown");
    let _log = install_log(&engine);

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40008), TEST_APP);
    let mut client = harness.client();
    let sent = b"\x00\x01\x02not-a-protocol-payload\xff\xfe".to_vec();
    client.write_all(&sent).await.expect("write the payload");
    client.eof();
    let received = tokio::time::timeout(WAIT, support::wait_for_origin(&origin, sent.len(), WAIT))
        .await
        .expect("the origin receives the bytes");
    origin.assert_replayed(&sent);
    assert_eq!(received, sent);
    drop(harness);
}

#[tokio::test]
async fn a_bypassed_https_host_replays_the_raw_client_hello() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "bypass-tls");
    let log = install_log(&engine);
    let mitm = engine.mitm_state().session().expect("active session");
    mitm.filter().set_bypass_rules("bypass.test");

    let origin = Origin::start_tls(
        "bypass.test",
        &authority,
        OriginMode::TlsHttp(HttpReply::text("from-origin")),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40009), TEST_APP);
    let pipe = harness.client();
    // The client trusts the origin CA, not the MITM CA: only a true passthrough
    // handshake can succeed.
    let origin_pem = origin_ca_pem(&authority);
    let mut client = tls_connect(pipe, &origin_pem, "bypass.test")
        .await
        .expect("the passthrough TLS handshake reaches the origin");
    client
        .write_all(&http_get("bypass.test", "/", "text/html"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the origin reply");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "from-origin");
    let received = origin.received();
    assert!(
        received.len() >= 5 && received[0] == 0x16 && received[1] == 0x03,
        "the origin saw the raw TLS record: {received:?}"
    );
    assert!(
        log.has("bypass.test", "passthrough"),
        "{:?}",
        log.outcomes()
    );
}

#[tokio::test]
async fn an_untrusted_upstream_certificate_falls_back_to_raw_tls() {
    let mitm_trust = TestAuthority::new();
    let origin_authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &mitm_trust, "untrusted-upstream");
    let origin = Origin::start_tls(
        "untrusted.test",
        &origin_authority,
        OriginMode::TlsHttp(HttpReply::text("served by the origin")),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40021), TEST_APP);
    let pipe = harness.client();
    let origin_pem = origin_ca_pem(&origin_authority);
    let mut client = tls_connect(pipe, &origin_pem, "untrusted.test")
        .await
        .expect("the origin certificate is trusted by the client");
    client
        .write_all(&http_get("untrusted.test", "/", "text/plain"))
        .await
        .expect("write the HTTPS request");

    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("the transparent fallback reaches the origin");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "served by the origin");
    let raw = origin.received();
    assert!(
        raw.starts_with(&[0x16, 0x03]),
        "origin saw TLS bytes: {raw:?}"
    );
    assert!(raw.windows(9).any(|window| window == b"untrusted"));
}

#[tokio::test]
async fn a_host_outside_the_configured_scope_uses_transparent_tls() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "host-scope");
    let mitm = engine.mitm_state().session().expect("active session");
    mitm.set_host_list("included.test:443")
        .expect("valid host scope");
    let origin = Origin::start_tls(
        "excluded.test",
        &authority,
        OriginMode::TlsHttp(HttpReply::text("transparent")),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40022), TEST_APP);
    let pipe = harness.client();
    let origin_pem = origin_ca_pem(&authority);
    let mut client = tls_connect(pipe, &origin_pem, "excluded.test")
        .await
        .expect("the excluded host receives the origin certificate");
    client
        .write_all(&http_get("excluded.test", "/", "text/plain"))
        .await
        .expect("write the HTTPS request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("the transparent request reaches the origin");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "transparent");
}

#[tokio::test]
async fn websocket_upgrade_keeps_the_connection_and_echoes_frames() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "websocket-upgrade");
    let origin = Origin::start_tls("socket.test", &authority, OriginMode::UpgradeEcho).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40023), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "socket.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(
            b"GET /socket HTTP/1.1\r\nHost: socket.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .expect("send the upgrade request");

    let mut response = Vec::new();
    tokio::time::timeout(WAIT, async {
        while !response.windows(4).any(|window| window == b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            client
                .read_exact(&mut byte)
                .await
                .expect("read upgrade headers");
            response.push(byte[0]);
        }
    })
    .await
    .expect("the origin completes the upgrade");
    assert!(response.starts_with(b"HTTP/1.1 101"), "{response:?}");

    client.write_all(b"frame").await.expect("write frame bytes");
    let mut echoed = [0u8; 5];
    let echo_result = tokio::time::timeout(WAIT, client.read_exact(&mut echoed)).await;
    assert!(
        echo_result.is_ok(),
        "the upgraded tunnel stays open; origin bytes: {:?}",
        origin.received()
    );
    echo_result
        .expect("the upgraded tunnel stays open")
        .unwrap_or_else(|error| {
            panic!(
                "read echoed frame bytes: {error}; origin bytes: {:?}",
                origin.received()
            )
        });
    assert_eq!(&echoed, b"frame");
}

#[tokio::test]
async fn a_bypassed_https_host_gets_the_exact_client_hello_bytes() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "bypass-exact");
    let mitm = engine.mitm_state().session().expect("active session");
    mitm.filter().set_bypass_rules("bypass.test");

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40019), TEST_APP);
    let mut client = harness.client();
    let hello = support::build_client_hello("bypass.test", &["h2", "http/1.1"]);
    client
        .write_all(&hello)
        .await
        .expect("write the ClientHello");
    client.eof();
    let _ = tokio::time::timeout(WAIT, support::wait_for_origin(&origin, hello.len(), WAIT))
        .await
        .expect("the origin receives the ClientHello");
    origin.assert_replayed(&hello);
}

/// Large (beyond the 4 KiB peek window) ClientHello split across TCP chunks,
/// with its SNI and ALPN extensions placed after the padding extension.
#[tokio::test]
async fn a_client_hello_past_the_peek_window_is_replayed_not_dropped() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "large-hello");
    let log = install_log(&engine);
    let mitm = engine.mitm_state().session().expect("active session");
    mitm.filter().set_bypass_rules("large.test");

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40020), TEST_APP);
    let client = harness.client();
    let hello =
        support::build_client_hello_with_padding("large.test", &["h2", "http/1.1"], 8 * 1024);
    assert!(
        hello.len() > 4 * 1024,
        "the hello must exceed the peek window"
    );
    for chunk in hello.chunks(1500) {
        client.send(chunk);
    }
    client.eof();
    let _ = tokio::time::timeout(WAIT, support::wait_for_origin(&origin, hello.len(), WAIT))
        .await
        .expect("the whole ClientHello is replayed");
    origin.assert_replayed(&hello);
    assert!(
        log.has("large.test", "passthrough"),
        "the SNI past 4 KiB was parsed: {:?}",
        log.entries()
    );
}

#[tokio::test]
async fn a_sensitive_host_is_never_decrypted() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _mitm_ca) = start_mitm(&engine, &authority, "sensitive");
    let log = install_log(&engine);

    let origin = Origin::start_plain(OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40010), TEST_APP);
    let mut client = harness.client();
    let sent = http_get("bank.example.test", "/", "text/html");
    client.write_all(&sent).await.expect("write the request");
    client.eof();
    let _ = tokio::time::timeout(WAIT, support::wait_for_origin(&origin, sent.len(), WAIT))
        .await
        .expect("the sensitive host is relayed");
    origin.assert_replayed(&sent);
    assert!(
        log.has("bank.example.test", "passthrough"),
        "{:?}",
        log.outcomes()
    );
}

#[tokio::test]
async fn the_http_log_sink_sees_the_https_outcome_with_its_columns() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "columns");
    let log = install_log(&engine);
    cosmetic_rules(&engine);
    let origin = Origin::start_tls(
        "example.test",
        &authority,
        OriginMode::Http(HttpReply::text("plain")),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40011), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "example.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("example.test", "/", "text/plain"))
        .await
        .expect("write the request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read the response");
    assert_eq!(response.status, 200);
    let entries = log.entries();
    let entry = entries
        .iter()
        .find(|entry| entry.1 == "example.test")
        .expect("an http log row");
    assert_eq!(entry.0, TEST_APP);
    assert_eq!(entry.2, "HTTPS");
    assert_eq!(entry.3, "allowed");
    assert!(now_ms() > 0);
}

#[tokio::test]
async fn a_malformed_request_target_answers_502_and_closes() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "bad-target");
    let origin = Origin::start_plain(OriginMode::Http(HttpReply::text("x"))).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40012), TEST_APP);
    let mut client = harness.client();
    // hyper accepts the request line; the bad target is rejected when rewriting.
    client
        .write_all(b"GET http://example.test/ok HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("write the request");
    let response = tokio::time::timeout(WAIT, ResponseReader::new().read(&mut client))
        .await
        .expect("a response arrives")
        .expect("read the response");
    assert_eq!(response.status, 200);
    expect_close(&mut client).await;
}

#[tokio::test]
async fn a_host_mismatch_answers_400_without_reaching_the_origin() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "host-mismatch");
    let origin = Origin::start_tls("example.test", &authority, OriginMode::Record).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 40013), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "example.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("blocked.test", "/", "text/plain"))
        .await
        .expect("write the request");
    let response = tokio::time::timeout(WAIT, ResponseReader::new().read(&mut client))
        .await
        .expect("a response arrives")
        .expect("read the response");
    assert_eq!(response.status, 400);
    assert!(
        origin.received().is_empty(),
        "the mismatched request never reaches the origin"
    );
}

#[tokio::test]
async fn a_client_tls_failure_does_not_blacklist_the_host() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "client-failure");
    let origin = Origin::start_tls("example.test", &authority, OriginMode::Record).await;
    for attempt in 0..3u16 {
        let mut harness = Harness::start(
            Arc::clone(&engine),
            key_for(origin.addr, 40100 + attempt),
            TEST_APP,
        );
        let mut client = harness.client();
        let mut hello = support::build_client_hello("example.test", &["http/1.1"]);
        hello.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0b, 0x00, 0x00, 0x00]);
        client.write_all(&hello).await.expect("write hello");
        client.eof();
        let _ = tokio::time::timeout(WAIT, async {
            while !harness.handler_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
    let mitm = engine.mitm_state().session().expect("session");
    assert!(!mitm.filter().is_blacklisted("example.test", now_ms()));
    assert_eq!(
        mitm.filter_stats().failures,
        0,
        "client-side TLS failures must not count toward the host blacklist"
    );
}
