use super::*;

#[test]
fn response_hop_by_hop_is_stripped_but_other_headers_survive() {
    let mut headers = http::HeaderMap::new();
    headers.insert("connection", "close, x-hop".parse().unwrap());
    headers.insert("x-hop", "secret".parse().unwrap());
    headers.insert("transfer-encoding", "chunked".parse().unwrap());
    headers.insert("te", "trailers".parse().unwrap());
    headers.insert("content-type", "text/html".parse().unwrap());
    strip_response_hop_by_hop(&mut headers);
    assert!(headers.get("connection").is_none());
    assert!(headers.get("x-hop").is_none());
    assert!(headers.get("transfer-encoding").is_none());
    assert!(headers.get("te").is_none());
    assert_eq!(headers.get("content-type").unwrap(), "text/html");
}

#[tokio::test(start_paused = true)]
async fn idle_watch_waits_for_inflight_requests_and_expires_after_timeout() {
    let activity = Arc::new(Activity::default());
    let guard = ActivityGuard(Arc::clone(&activity));
    activity.inflight.store(1, Ordering::Relaxed);
    let watch = tokio::spawn(idle_watch(Arc::clone(&activity), SESSION_IDLE_TIMEOUT));
    tokio::time::advance(SESSION_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    assert!(
        !watch.is_finished(),
        "inflight work keeps the session alive"
    );
    drop(guard);
    tokio::time::advance(SESSION_IDLE_TIMEOUT - Duration::from_secs(1)).await;
    assert!(!watch.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    watch.await.expect("idle watch ends");
}

#[tokio::test(start_paused = true)]
async fn serving_session_stops_and_releases_its_pool_after_the_idle_timeout() {
    let engine = Arc::new(Engine::new());
    let session = Session::new(SessionConfig {
        engine,
        host: "idle.test".to_string(),
        package: "idle.app".to_string(),
        protocol: Protocol::Https,
        port: 443,
        route: Route::Direct,
        dialer: None,
    });
    let (_client_peer, client) = tokio::io::duplex(1024);
    let (upstream, _upstream_peer) = tokio::io::duplex(1024);
    let serving = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.serve(client, upstream, false, false).await }
    });
    tokio::task::yield_now().await;
    assert!(!serving.is_finished());
    tokio::time::advance(SESSION_IDLE_TIMEOUT - Duration::from_millis(100)).await;
    tokio::task::yield_now().await;
    assert!(
        !serving.is_finished(),
        "the session stays alive until the idle deadline"
    );
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::time::timeout(Duration::from_secs(1), serving)
        .await
        .expect("the idle session finishes")
        .expect("session task")
        .expect("session result");
    assert!(session
        .pool
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_empty());
    assert!(session
        .ready
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_none());
}

#[tokio::test(start_paused = true)]
async fn idle_watch_expires_a_session_without_requests() {
    let activity = Arc::new(Activity::default());
    let watch = tokio::spawn(idle_watch(activity, SESSION_IDLE_TIMEOUT));
    tokio::time::advance(SESSION_IDLE_TIMEOUT - Duration::from_secs(1)).await;
    assert!(!watch.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    watch.await.expect("idle watch ends");
}

#[tokio::test(start_paused = true)]
async fn configured_idle_timeout_is_used_by_the_session() {
    let engine = Arc::new(Engine::new());
    engine
        .mitm_state()
        .settings()
        .set_limits_json(r#"{"sessionIdleTimeoutMs":150}"#)
        .expect("valid limits");
    let session = Session::new(SessionConfig {
        engine,
        host: "idle.test".to_string(),
        package: "idle.app".to_string(),
        protocol: Protocol::Https,
        port: 443,
        route: Route::Direct,
        dialer: None,
    });
    let (_client_peer, client) = tokio::io::duplex(1024);
    let (upstream, _upstream_peer) = tokio::io::duplex(1024);
    let serving = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.serve(client, upstream, false, false).await }
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(130)).await;
    tokio::task::yield_now().await;
    assert!(!serving.is_finished());
    tokio::time::advance(Duration::from_millis(40)).await;
    tokio::time::timeout(Duration::from_secs(1), serving)
        .await
        .expect("short idle timeout ends the session")
        .expect("session task")
        .expect("session result");
}

#[tokio::test]
async fn cancelling_a_serving_session_joins_drivers_and_clears_its_pool() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let engine = Arc::new(Engine::new());
    let session = Session::new(SessionConfig {
        engine,
        host: "pool.test".to_string(),
        package: "pool.app".to_string(),
        protocol: Protocol::Http,
        port: 80,
        route: Route::Direct,
        dialer: None,
    });
    let (mut client_peer, client) = tokio::io::duplex(4096);
    let (upstream, mut upstream_peer) = tokio::io::duplex(4096);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let serving = tokio::spawn({
        let session = Arc::clone(&session);
        async move {
            session
                .serve_cancellable(client, upstream, false, false, Cancel::from_flow(cancel_rx))
                .await
        }
    });
    client_peer
        .write_all(b"GET / HTTP/1.1\r\nHost: pool.test\r\n\r\n")
        .await
        .expect("write request");
    let mut request = [0u8; 1024];
    let read = upstream_peer.read(&mut request).await.expect("origin read");
    assert!(read > 0, "the upstream driver forwarded the request");
    upstream_peer
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .expect("write response");
    let mut response = [0u8; 1024];
    let read = client_peer.read(&mut response).await.expect("client read");
    assert!(
        String::from_utf8_lossy(&response[..read]).contains("ok"),
        "the response reached the client"
    );
    assert!(
        !session
            .tasks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_empty(),
        "the upstream driver task is tracked by the session"
    );

    let _ = cancel_tx.send(true);
    tokio::time::timeout(Duration::from_secs(1), serving)
        .await
        .expect("cancelled session finishes")
        .expect("session task")
        .expect("session result");
    assert!(session
        .tasks
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_empty());
    assert!(session
        .pool
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_empty());
    assert!(session
        .ready
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .is_none());
}

#[tokio::test]
async fn completed_driver_tasks_are_reaped_before_new_spawns() {
    let engine = Arc::new(Engine::new());
    let session = Session::new(SessionConfig {
        engine,
        host: "reap.test".to_string(),
        package: "reap.app".to_string(),
        protocol: Protocol::Https,
        port: 443,
        route: Route::Direct,
        dialer: None,
    });
    let finished = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&finished);
    session.spawn_driver(async move {
        flag.store(true, Ordering::Release);
    });
    while !finished.load(Ordering::Acquire) {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;

    session.spawn_driver(std::future::pending::<()>());
    let tasks = session
        .tasks
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    assert_eq!(
        tasks.len(),
        1,
        "the finished driver is reaped before spawning"
    );
}
