//! Phase 1 protocol matrix: ALPN, HTTP/2, pool reuse, upgrade, HTTP
//! semantics, host scope and certificate refusal fallbacks.

#[path = "support/mitm.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use diting_runtime::mitm::now_ms;
use diting_runtime::Engine;
use http_body_util::BodyExt;
use support::{
    h2_get, h2_get_request, h2_send, h2_sender, http_get, key_for, scratch_cert_dir, tls_connect,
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

fn html_reply(body: &str) -> OriginMode {
    OriginMode::Hyper(HyperReply::Fixed(HttpReply::text(body)))
}

#[tokio::test]
async fn an_unsupported_alpn_is_relayed_without_inspection() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, _ca_pem) = start_mitm(&engine, &authority, "alpn-unsupported");
    let log = install_log(&engine);
    let origin = Origin::start_tls_alpn(
        "alpn.test",
        &authority,
        OriginMode::TlsHttp(HttpReply::text("raw-origin")),
        &["acme/1"],
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 42001), TEST_APP);
    let pipe = harness.client();
    let origin_pem = origin_ca_pem(&authority);
    let mut client = tls_connect_alpn(pipe, &origin_pem, "alpn.test", &["acme/1"])
        .await
        .expect("the unsupported protocol is transparently relayed");
    client
        .write_all(&http_get("alpn.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read raw origin reply");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "raw-origin");
    let entries = log.entries();
    assert!(
        entries
            .iter()
            .any(|entry| entry.3 == "passthrough" && entry.4 == "unsupported_alpn"),
        "{entries:?}"
    );
}

#[tokio::test]
async fn configured_alpn_can_disable_h2_for_clients() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "alpn-config");
    engine
        .mitm_state()
        .settings()
        .set_alpn_protocols("http/1.1")
        .expect("valid ALPN setting");
    let origin = Origin::start_tls_alpn(
        "downgrade.test",
        &authority,
        html_reply("over h1"),
        &["http/1.1"],
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 42002), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect_alpn(pipe, &ca_pem, "downgrade.test", &["h2", "http/1.1"])
        .await
        .expect("trust the MITM certificate");
    assert_eq!(
        client.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );
    client
        .write_all(&http_get("downgrade.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "over h1");
}

#[tokio::test]
async fn http2_client_works_with_h1_and_h2_origins_and_multiplexes_h2() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "http2");
    let log = install_log(&engine);

    let h1_origin = Origin::start_tls(
        "h2.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("via h1"))),
    )
    .await;
    let mut harness = Harness::start(
        Arc::clone(&engine),
        key_for(h1_origin.addr, 42003),
        TEST_APP,
    );
    let pipe = harness.client();
    let tls = tls_connect_alpn(pipe, &ca_pem, "h2.test", &["h2", "http/1.1"])
        .await
        .expect("h2 client handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let mut sender = h2_sender(tls).await.expect("h2 connection");
    let response = h2_get(&mut sender, "h2.test", "/a")
        .await
        .expect("h2 -> h1");
    assert_eq!(
        response.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&response.body)
    );
    assert_eq!(response.body, b"via h1");
    let mut second = sender.clone();
    let response = h2_get(&mut second, "h2.test", "/b")
        .await
        .expect("h2 -> h1 again");
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"via h1");
    assert!(log.has("h2.test", "allowed"), "{:?}", log.entries());

    let h2_origin = Origin::start_tls_alpn(
        "h2origin.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("via h2"))),
        &["h2"],
    )
    .await;
    let mut harness = Harness::start(
        Arc::clone(&engine),
        key_for(h2_origin.addr, 42004),
        TEST_APP,
    );
    let pipe = harness.client();
    let tls = tls_connect_alpn(pipe, &ca_pem, "h2origin.test", &["h2"])
        .await
        .expect("h2 client handshake");
    let sender = h2_sender(tls).await.expect("h2 connection");
    let mut senders = (0..4).map(|_| sender.clone()).collect::<Vec<_>>();
    let results = futures_util::future::join_all(
        senders
            .iter_mut()
            .map(|sender| h2_get(sender, "h2origin.test", "/multi")),
    )
    .await;
    for result in results {
        let response = result.expect("multiplexed stream");
        assert_eq!(
            response.status,
            200,
            "body: {}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(response.body, b"via h2");
    }
    assert_eq!(
        h2_origin.connections(),
        1,
        "HTTP/2 streams share one upstream connection"
    );
}

#[tokio::test]
async fn h1_upstreams_are_reused_and_closed_pooled_connections_are_replaced() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "reuse");
    let keep = Origin::start_tls(
        "reuse.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("keep"))),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(keep.addr, 42005), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "reuse.test")
        .await
        .expect("trust the MITM certificate");
    for _ in 0..2 {
        client
            .write_all(&http_get("reuse.test", "/", "text/plain"))
            .await
            .expect("write request");
        let response = ResponseReader::new()
            .read(&mut client)
            .await
            .expect("read response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body_text(), "keep");
    }
    assert_eq!(keep.connections(), 1, "keep-alive upstream is reused");

    let closing = Origin::start_tls(
        "reuse.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(
            HttpReply::text("once").header("Connection", "close"),
        )),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(closing.addr, 42006), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "reuse.test")
        .await
        .expect("trust the MITM certificate");
    for _ in 0..2 {
        client
            .write_all(&http_get("reuse.test", "/", "text/plain"))
            .await
            .expect("write request");
        let response = ResponseReader::new()
            .read(&mut client)
            .await
            .expect("a closed pooled connection is replaced");
        assert_eq!(response.status, 200);
        assert_eq!(response.body_text(), "once");
    }
    assert!(
        closing.connections() >= 2,
        "the origin closed each connection and the MITM reconnected"
    );
}

#[tokio::test]
async fn mtls_and_ev_origins_fall_back_to_raw_tls_and_blacklist() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (dir, _ca_pem) = start_mitm(&engine, &authority, "refusals");
    let log = install_log(&engine);
    let mitm = engine.mitm_state().session().expect("active session");

    let mtls = Origin::start_tls_mtls(
        "mtls.test",
        &authority,
        OriginMode::TlsHttp(HttpReply::text("mtls-raw")),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(mtls.addr, 42007), TEST_APP);
    let pipe = harness.client();
    let origin_pem = origin_ca_pem(&authority);
    let mut client = tls_connect(pipe, &origin_pem, "mtls.test")
        .await
        .expect("mTLS host is transparently relayed");
    client
        .write_all(&http_get("mtls.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read raw origin reply");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "mtls-raw");
    assert_eq!(
        mitm.filter()
            .blacklist_reason("mtls.test", now_ms())
            .as_deref(),
        Some("client-certificate (mTLS) request")
    );

    let ev = Origin::start_tls_ev(
        "ev.test",
        &authority,
        OriginMode::TlsHttp(HttpReply::text("ev-raw")),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(ev.addr, 42008), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &origin_pem, "ev.test")
        .await
        .expect("EV host is transparently relayed");
    client
        .write_all(&http_get("ev.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read raw origin reply");
    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "ev-raw");
    assert_eq!(
        mitm.filter()
            .blacklist_reason("ev.test", now_ms())
            .as_deref(),
        Some("EV certificate")
    );
    let entries = log.entries();
    assert!(
        entries.iter().any(|entry| {
            entry.1 == "mtls.test"
                && entry.3 == "handshake_failed"
                && entry.4 == "client-certificate (mTLS) request"
        }),
        "{entries:?}"
    );
    assert!(
        entries.iter().any(|entry| {
            entry.1 == "ev.test" && entry.3 == "handshake_failed" && entry.4 == "EV certificate"
        }),
        "{entries:?}"
    );

    let diagnostics = mitm.diagnostics();
    assert_eq!(
        diagnostics
            .failure_reasons
            .get("client-certificate (mtls) request"),
        Some(&1)
    );
    assert_eq!(diagnostics.failure_reasons.get("ev certificate"), Some(&1));
    assert_eq!(
        diagnostics.blacklist_reasons.get("ev certificate"),
        Some(&1)
    );
    assert_eq!(
        diagnostics
            .blacklist_reasons
            .get("client-certificate (mtls) request"),
        Some(&1)
    );
    assert!(diagnostics
        .outcomes
        .keys()
        .any(|key| key.starts_with("handshake_failed:")));

    let before = mitm.filter().stats().blacklist_hits;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(ev.addr, 42009), TEST_APP);
    let pipe = harness.client();
    let _ = tls_connect(pipe, &origin_pem, "ev.test")
        .await
        .expect("blacklisted host relays directly");
    assert!(mitm.filter().stats().blacklist_hits > before);

    let restarted = Engine::new();
    let (_pem, _messages) = restarted.mitm_state().start(&dir, &authority.trust());
    let reloaded = restarted.mitm_state().session().expect("restarted session");
    assert_eq!(
        reloaded
            .filter()
            .blacklist_reason("ev.test", now_ms())
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("ev certificate")
    );
}

#[tokio::test]
async fn host_scope_checks_ports_and_rule_order() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "scope");
    let mitm = engine.mitm_state().session().expect("active session");
    let origin = Origin::start_tls(
        "a.scope.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("scope-body"))),
    )
    .await;
    let origin_pem = origin_ca_pem(&authority);
    let port = origin.addr.port();
    let skip_origin = Origin::start_tls(
        "skip.scope.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("scope-body"))),
    )
    .await;
    let skip_port = skip_origin.addr.port();

    mitm.set_host_list(&format!("a.scope.test:{port}"))
        .expect("valid host list");
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 42010), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "a.scope.test")
        .await
        .expect("matching host is decrypted");
    client
        .write_all(&http_get("a.scope.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.body_text(), "scope-body");

    mitm.set_host_list(&format!("a.scope.test:{}", port.wrapping_add(1)))
        .expect("valid host list");
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 42011), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &origin_pem, "a.scope.test")
        .await
        .expect("wrong port is transparent");
    client
        .write_all(&http_get("a.scope.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.body_text(), "scope-body");

    mitm.set_host_list(&format!(
        "-skip.scope.test:{skip_port},*.scope.test:{skip_port}"
    ))
    .expect("valid host list");
    let mut harness = Harness::start(
        Arc::clone(&engine),
        key_for(skip_origin.addr, 42012),
        TEST_APP,
    );
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &origin_pem, "skip.scope.test")
        .await
        .expect("an earlier exclusion wins");
    assert_eq!(
        engine
            .mitm_state()
            .session()
            .expect("session")
            .filter()
            .stats()
            .intercepted,
        1
    );
    client
        .write_all(&http_get("skip.scope.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.body_text(), "scope-body");

    mitm.set_host_list(&format!(
        "*.scope.test:{skip_port},-skip.scope.test:{skip_port}"
    ))
    .expect("valid host list");
    let mut harness = Harness::start(
        Arc::clone(&engine),
        key_for(skip_origin.addr, 42013),
        TEST_APP,
    );
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "skip.scope.test")
        .await
        .expect("a wider earlier include wins");
    client
        .write_all(&http_get("skip.scope.test", "/", "text/plain"))
        .await
        .expect("write request");
    let response = ResponseReader::new()
        .read(&mut client)
        .await
        .expect("read response");
    assert_eq!(response.body_text(), "scope-body");

    let parsed = mitm
        .filter()
        .set_host_list_detailed("good.test\nbad host.test\n<all>");
    assert_eq!(parsed.accepted, 1);
    assert_eq!(parsed.errors.len(), 2);
}

#[tokio::test]
async fn streaming_responses_flush_before_the_origin_finishes() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "streaming");
    let stream_reply = || HyperReply::Stream {
        content_type: "text/event-stream".to_string(),
        headers: Vec::new(),
        chunks: vec![b"data: one\n\n".to_vec(), b"data: two\n\n".to_vec()],
        delay: Duration::from_millis(400),
        trailers: vec![("x-stream".to_string(), "done".to_string())],
    };

    let h1 = Origin::start_tls("stream.test", &authority, OriginMode::Hyper(stream_reply())).await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(h1.addr, 42014), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "stream.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(&http_get("stream.test", "/events", "text/event-stream"))
        .await
        .expect("write request");
    let mut seen = Vec::new();
    let first_seen = tokio::time::timeout(Duration::from_millis(250), async {
        loop {
            let mut chunk = [0u8; 1024];
            let read = client.read(&mut chunk).await.expect("read stream");
            assert!(read > 0, "the stream ended early");
            seen.extend_from_slice(&chunk[..read]);
            if seen.windows(9).any(|window| window == b"data: one") {
                return;
            }
        }
    })
    .await;
    assert!(first_seen.is_ok(), "the first chunk was buffered: {seen:?}");
    if tokio::time::timeout(WAIT, async {
        while !seen.windows(9).any(|window| window == b"data: two")
            || !String::from_utf8_lossy(&seen).contains("x-stream")
        {
            let mut chunk = [0u8; 1024];
            let read = client.read(&mut chunk).await.expect("read rest");
            if read == 0 {
                break;
            }
            seen.extend_from_slice(&chunk[..read]);
        }
    })
    .await
    .is_err()
    {
        panic!(
            "the rest and trailers arrive; seen={:?}",
            String::from_utf8_lossy(&seen)
        );
    }
    let text = String::from_utf8_lossy(&seen);
    assert!(text.contains("data: two"), "{text:?}");
    assert!(text.contains("x-stream"), "{text:?}");

    let h2 = Origin::start_tls_alpn(
        "h2stream.test",
        &authority,
        OriginMode::Hyper(stream_reply()),
        &["h2"],
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(h2.addr, 42015), TEST_APP);
    let pipe = harness.client();
    let tls = tls_connect_alpn(pipe, &ca_pem, "h2stream.test", &["h2"])
        .await
        .expect("h2 client handshake");
    let mut sender = h2_sender(tls).await.expect("h2 connection");
    let response = sender
        .send_request(h2_get_request("h2stream.test", "/events"))
        .await
        .expect("h2 response head");
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let first = tokio::time::timeout(Duration::from_millis(250), body.frame())
        .await
        .expect("the first h2 frame is streamed")
        .expect("a frame")
        .expect("frame ok");
    let first_bytes = first.into_data().expect("data frame");
    assert_eq!(first_bytes.as_ref(), b"data: one\n\n");
    let rest = body.collect().await.expect("rest of body");
    let trailers = rest.trailers().cloned().unwrap_or_default();
    assert_eq!(rest.to_bytes().as_ref(), b"data: two\n\n");
    assert_eq!(trailers.get("x-stream").unwrap(), "done");
}

#[tokio::test]
async fn head_204_and_304_responses_have_no_body() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "statuses");
    let origin = Origin::start_tls(
        "status.test",
        &authority,
        OriginMode::Hyper(HyperReply::Route(vec![
            ("/head".to_string(), HttpReply::text("head-body")),
            (
                "/empty".to_string(),
                HttpReply::with_type(204, "No Content", "text/plain", b""),
            ),
            (
                "/cached".to_string(),
                HttpReply::with_type(304, "Not Modified", "text/plain", b""),
            ),
        ])),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 42016), TEST_APP);
    let pipe = harness.client();
    let tls = tls_connect_alpn(pipe, &ca_pem, "status.test", &["h2"])
        .await
        .expect("h2 client handshake");
    let mut sender = h2_sender(tls).await.expect("h2 connection");

    let head = http::Request::builder()
        .method(http::Method::HEAD)
        .uri("/head")
        .header(http::header::HOST, "status.test")
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .expect("head request");
    let response = h2_send(&mut sender, head).await.expect("head response");
    assert_eq!(response.status, 200);
    assert!(response.body.is_empty(), "{:?}", response.body);
    assert_eq!(response.header("content-length"), Some("9"));

    let response = h2_get(&mut sender, "status.test", "/empty")
        .await
        .expect("204 response");
    assert_eq!(response.status, 204);
    assert!(response.body.is_empty());

    let response = h2_get(&mut sender, "status.test", "/cached")
        .await
        .expect("304 response");
    assert_eq!(response.status, 304);
    assert!(response.body.is_empty());
}

#[tokio::test]
async fn invalid_request_framing_answers_400_and_closes() {
    let authority = TestAuthority::new();
    let engine = Arc::new(Engine::new());
    let (_dir, ca_pem) = start_mitm(&engine, &authority, "bad-framing");
    let origin = Origin::start_tls(
        "bad.test",
        &authority,
        OriginMode::Hyper(HyperReply::Fixed(HttpReply::text("never"))),
    )
    .await;
    let mut harness = Harness::start(Arc::clone(&engine), key_for(origin.addr, 42017), TEST_APP);
    let pipe = harness.client();
    let mut client = tls_connect(pipe, &ca_pem, "bad.test")
        .await
        .expect("trust the MITM certificate");
    client
        .write_all(
            b"GET / HTTP/1.1\r\nHost: bad.test\r\nContent-Length: nope\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write malformed request");
    let mut seen = Vec::new();
    tokio::time::timeout(WAIT, client.read_to_end(&mut seen))
        .await
        .expect("the server closes after 400")
        .expect("read the error response");
    let text = String::from_utf8_lossy(&seen);
    assert!(text.starts_with("HTTP/1.1 400"), "{text:?}");
}
