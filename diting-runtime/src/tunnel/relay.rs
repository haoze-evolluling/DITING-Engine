use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Semaphore};

use crate::buffer_pool::BufferPool;
use crate::engine::{now_ms, Engine};
use crate::netstack::{self, TcpKey};
use crate::outbound::{Outbound, Route, Target};
use crate::tunnel::dnsflow::Inbound;
use crate::tunnel::queue::{Event, Events, FlowKey};
use crate::tunnel::stats::TunnelCounters;
use diting_telemetry_core::LogItem;

pub const TCP_BUFFER: usize = crate::buffer_pool::RELAY_BUFFER;
pub const UDP_BUFFER: usize = 16 * 1024;
pub const UDP_IDLE: Duration = Duration::from_secs(30);

pub const UPLOAD_WINDOW: usize = 256 * 1024;

/// Probe cap for a split ClientHello / HTTP head. At this many bytes
/// the candidates collected so far are judged instead of waiting for
/// a hello that may exceed the window (PQ/ECH hellos are multi-KB).
const HOST_PEEK_SIZE: usize = diting_sniffer_core::PROBE_MAX_BYTES;
const HOST_PEEK_TIMEOUT: Duration = Duration::from_secs(3);

const UPSTREAM_WRITE_STALL: Duration = Duration::from_secs(20);
const UPSTREAM_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
async fn write_before_stall<W>(
    writer: &mut W,
    mut data: &[u8],
    stall: Duration,
) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    while !data.is_empty() {
        match tokio::time::timeout(stall, writer.write(data)).await {
            Ok(Ok(0)) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(Ok(written)) => data = &data[written..],
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream write stalled",
                ))
            }
        }
    }
    Ok(())
}

enum WriteStep {
    Wrote(std::io::Result<usize>),
    Shutdown(std::io::Result<()>),
}

fn release_pending(
    pool: &BufferPool,
    up_pending: &mut Option<(Vec<u8>, usize)>,
    down_pending: &mut Option<Vec<u8>>,
    read_buf: &mut Option<Vec<u8>>,
) {
    if let Some((buffer, _)) = up_pending.take() {
        pool.release_initialized(buffer);
    }
    if let Some(buffer) = down_pending.take() {
        pool.release_initialized(buffer);
    }
    if let Some(buffer) = read_buf.take() {
        pool.release_initialized(buffer);
    }
}

/// Port table shared with the sniffer core: TLS and plain-HTTP ports
/// whose first bytes are judged against the ad blocklist. DoT/DoQ
/// ports are excluded there because their policy is an endpoint table,
/// not the blocklist.
fn is_sniffable_port(port: u16) -> bool {
    diting_sniffer_core::is_sniff_port(port)
}

/// Whether `peek_client` should wait for the completing bytes. A
/// ClientHello or HTTP request split across segments must be judged
/// as one: waiting beats judging a fragment (or none) and letting the
/// real name through unjudged. Non-HTTP/TLS payloads never wait.
fn peek_needs_more(peeked: &[u8], eof: bool) -> bool {
    if eof || peeked.len() >= HOST_PEEK_SIZE {
        return false;
    }
    // A TLS record header split after its content type has not reached
    // the three bytes `classify` needs yet; wait for the rest.
    if peeked.first() == Some(&0x16) && peeked.len() < 3 {
        return true;
    }
    diting_sniffer_core::classify(peeked).incomplete
}

fn extend_peeked(peeked: &mut Vec<u8>, data: &[u8]) {
    let capacity = peeked.capacity();
    peeked.extend_from_slice(data);
    if peeked.capacity() != capacity {
        let mut compact = Vec::with_capacity(peeked.len());
        compact.extend_from_slice(peeked);
        *peeked = compact;
    }
}

async fn peek_client(inbound: &mut mpsc::Receiver<Inbound>, timeout: Duration) -> (Vec<u8>, bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut peeked = match tokio::time::timeout(timeout, inbound.recv()).await {
        Ok(Some(Inbound::Data(data))) => data,
        Ok(Some(Inbound::Eof)) | Ok(None) => return (Vec::new(), true),
        Err(_) => return (Vec::new(), false),
    };
    let mut eof = false;
    loop {
        while peeked.len() < HOST_PEEK_SIZE {
            match inbound.try_recv() {
                Ok(Inbound::Data(data)) => extend_peeked(&mut peeked, &data),
                Ok(Inbound::Eof) => {
                    eof = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if !peek_needs_more(&peeked, eof) {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, inbound.recv()).await {
            Ok(Some(Inbound::Data(data))) => extend_peeked(&mut peeked, &data),
            Ok(Some(Inbound::Eof)) | Ok(None) => {
                eof = true;
                break;
            }
            Err(_) => break,
        }
    }
    (peeked, eof)
}

/// Every normalized hostname candidate for the peeked bytes. Duplicate
/// server_name entries are illegal, but stacks disagree on which one
/// they route by, so every candidate is returned for judging.
fn sniff_hosts(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let sniffed = diting_sniffer_core::classify(bytes);
    let mut hosts: Vec<String> = Vec::new();
    for name in &sniffed.candidates {
        let host = name.trim().trim_end_matches('.').to_ascii_lowercase();
        // With ECH only the outer public name is visible; it is shared by
        // many sites and must not decide a block by itself.
        if sniffed.ech && diting_sniffer_core::is_ech_public_name(&host) {
            continue;
        }
        if !host.is_empty() && !hosts.iter().any(|existing| existing == &host) {
            hosts.push(host);
        }
    }
    if hosts.is_empty() && !sniffed.ech && !sniffed.host.is_empty() {
        let host = String::from_utf8_lossy(&sniffed.host)
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !host.is_empty() {
            hosts.push(host);
        }
    }
    hosts
}

pub(crate) fn dial_target_for(route: Route, address: SocketAddr, host: Option<&str>) -> Target {
    if route == Route::Proxy {
        host.and_then(|host| Target::domain(host, address.port()))
            .unwrap_or(Target::Ip(address))
    } else {
        Target::Ip(address)
    }
}

fn policy_blocks(engine: &Engine, key: &TcpKey, uid: i32, hosts: &[String]) -> bool {
    let app = engine.app_name(uid);
    for host in hosts {
        let Some(verdict) = engine.policy().evaluate(host, &app, 0) else {
            continue;
        };
        let Some(reason) = crate::pause::effective_block(
            verdict.blocked,
            &verdict.reason,
            engine.block_paused(),
            engine.allowlist_only(),
        ) else {
            continue;
        };
        log_conn_block(engine, key, uid, host, &reason);
        return true;
    }
    false
}

fn log_conn_block(engine: &Engine, key: &TcpKey, uid: i32, host: &str, reason: &str) {
    let dest = netstack::socket_addr(key.local);
    engine.logs().push(LogItem {
        domain: host.to_string(),
        blocked: true,
        query_type: 0,
        response_time_ms: 0,
        app_name: engine.display_name(uid),
        resolved_ips: dest.to_string(),
        blocked_by: format!("conn:host:{reason}"),
        error_message: String::new(),
        cached: false,
        timestamp_ms: now_ms(),
        ttl: 0,
        ..LogItem::default()
    });
}

#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp(
    engine: Arc<Engine>,
    events: Arc<Events>,
    counters: Arc<TunnelCounters>,
    flow: FlowKey,
    uid: i32,
    mut inbound: mpsc::Receiver<Inbound>,
    credit: Arc<Semaphore>,
    upload: Option<Arc<Semaphore>>,
    cancel: watch::Receiver<bool>,
) {
    let key = flow.key;
    let target = netstack::socket_addr(key.local);
    let outbound = engine.outbound();
    let route = outbound.route_for(uid);
    let filtering = engine.policy().filtering_active()
        || (engine.allowlist_only() && engine.policy().is_active() && engine.policy().has_rules());
    let sniffable = is_sniffable_port(key.local.port) && (filtering || route == Route::Proxy);
    let mut peeked = Vec::new();
    let mut saw_eof = false;
    let mut dialed: Option<Result<TcpStream, String>> = None;
    let mut sniffed_host = None;
    if sniffable {
        if route == Route::Proxy {
            let (bytes, eof) = peek_client(&mut inbound, HOST_PEEK_TIMEOUT).await;
            peeked = bytes;
            saw_eof = eof;
            let hosts = sniff_hosts(&peeked);
            if filtering && policy_blocks(&engine, &key, uid, &hosts) {
                events.push_command(Event::Abort(flow));
                return;
            }
            sniffed_host = hosts.into_iter().next();
        } else {
            let mut dial = Box::pin(outbound.dial_tcp(route, target));
            let mut peek = Box::pin(peek_client(&mut inbound, HOST_PEEK_TIMEOUT));
            loop {
                tokio::select! {
                    (bytes, eof) = peek.as_mut() => {
                        peeked = bytes;
                        saw_eof = eof;
                        break;
                    }
                    result = dial.as_mut(), if dialed.is_none() => {
                        dialed = Some(result);
                    }
                }
            }
            let hosts = sniff_hosts(&peeked);
            if filtering && policy_blocks(&engine, &key, uid, &hosts) {
                events.push_command(Event::Abort(flow));
                return;
            }
            if dialed.is_none() {
                dialed = Some(dial.await);
            }
        }
    }
    let dial_target = dial_target_for(route, target, sniffed_host.as_deref());
    let stream = match dialed {
        Some(result) => result,
        None => outbound.dial_tcp(route, dial_target).await,
    };
    let stream = match stream {
        Ok(stream) => stream,
        Err(error) => {
            counters
                .relay_unavailable
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            engine.log_error(&format!(
                "[TcpStack] upstream dial {target} failed: {error}"
            ));
            events.push_command(Event::Abort(flow));
            return;
        }
    };

    let pool = engine.buffer_pool();
    let (mut upstream_read, mut upstream_write) = stream.into_split();

    let mut up_pending: Option<(Vec<u8>, usize)> = if peeked.is_empty() {
        None
    } else {
        Some((peeked, 0))
    };
    let mut upload_done = saw_eof;
    let mut upload_waiting = !upload_done && up_pending.is_none();
    let mut up_shutdown_done = false;
    let mut down_pending: Option<Vec<u8>> = None;
    let mut down_eof = false;
    let mut close_sent = false;
    let mut read_buf: Option<Vec<u8>> = Some(pool.acquire_relay());
    let mut cancelled = false;
    let mut failed = false;

    let stall_timer = tokio::time::sleep(Duration::from_secs(0));
    tokio::pin!(stall_timer);
    let mut stall_armed = false;
    if up_pending.is_some() {
        stall_timer
            .as_mut()
            .reset(tokio::time::Instant::now() + UPSTREAM_WRITE_STALL);
        stall_armed = true;
    }
    let shutdown_timer = tokio::time::sleep(Duration::from_secs(0));
    tokio::pin!(shutdown_timer);
    let mut shutdown_armed = false;

    let mut cancel = cancel;
    loop {
        if down_eof && down_pending.is_none() && !close_sent {
            events.push_command(Event::CloseWrite(flow));
            close_sent = true;
        }
        let upload_finished = upload_done && up_pending.is_none() && up_shutdown_done;
        let down_finished = down_eof && down_pending.is_none() && close_sent;
        if upload_finished && down_finished {
            break;
        }

        let can_write = up_pending.is_some() || (upload_done && !up_shutdown_done);
        if upload_done && up_pending.is_none() && !up_shutdown_done && !shutdown_armed {
            shutdown_timer
                .as_mut()
                .reset(tokio::time::Instant::now() + UPSTREAM_SHUTDOWN_TIMEOUT);
            shutdown_armed = true;
        }

        let write_step = async {
            if let Some((data, offset)) = up_pending.as_mut() {
                WriteStep::Wrote(upstream_write.write(&data[*offset..]).await)
            } else {
                WriteStep::Shutdown(upstream_write.shutdown().await)
            }
        };
        tokio::select! {
            _ = cancel.changed() => {
                cancelled = true;
                break;
            }
            step = write_step, if can_write => match step {
                WriteStep::Wrote(Ok(0)) => {
                    failed = true;
                    break;
                }
                WriteStep::Wrote(Ok(written)) => {
                    let finished = if let Some((data, offset)) = up_pending.as_mut() {
                        *offset += written;
                        *offset >= data.len()
                    } else {
                        false
                    };
                    if finished {
                        if let Some((data, _)) = up_pending.take() {
                            let len = data.len();
                            if let Some(upload) = &upload {
                                upload.add_permits(len);
                            }
                            pool.release_initialized(data);
                        }
                        stall_armed = false;
                        upload_waiting = !upload_done;
                    } else {
                        stall_timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + UPSTREAM_WRITE_STALL);
                        stall_armed = true;
                    }
                }
                WriteStep::Shutdown(Ok(())) | WriteStep::Shutdown(Err(_)) => {
                    up_shutdown_done = true;
                    shutdown_armed = false;
                }
                WriteStep::Wrote(Err(_)) => {
                    failed = true;
                    break;
                }
            },
            _ = stall_timer.as_mut(), if stall_armed => {
                failed = true;
                break;
            }
            _ = shutdown_timer.as_mut(), if shutdown_armed => {
                up_shutdown_done = true;
                shutdown_armed = false;
            }
            item = inbound.recv(), if upload_waiting => match item {
                Some(Inbound::Data(data)) => {
                    if data.is_empty() {
                        pool.release_initialized(data);
                    } else {
                        upload_waiting = false;
                        up_pending = Some((data, 0));
                        stall_timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + UPSTREAM_WRITE_STALL);
                        stall_armed = true;
                    }
                }
                _ => {
                    upload_done = true;
                    upload_waiting = false;
                }
            },
            permit = credit.acquire_many(down_pending.as_ref().map_or(0, Vec::len) as u32),
                if down_pending.is_some() =>
            {
                match permit {
                    Ok(permit) => {
                        permit.forget();
                        let data = down_pending.take().expect("pending downstream buffer");
                        if !events.try_push_command(Event::Write(
                            flow,
                            data,
                            Some(Arc::clone(&credit)),
                        )) {
                            credit.close();
                            failed = true;
                            break;
                        }
                        if !down_eof {
                            read_buf = Some(pool.acquire_relay());
                        }
                    }
                    Err(_) => {
                        if let Some(data) = down_pending.take() {
                            pool.release_initialized(data);
                        }
                        down_eof = true;
                    }
                }
            }
            read = async {
                match read_buf.as_mut() {
                    Some(buffer) => upstream_read.read(buffer.as_mut_slice()).await,
                    None => std::future::pending().await,
                }
            }, if !down_eof && down_pending.is_none() =>
            {
                match read {
                    Ok(0) => {
                        down_eof = true;
                        if let Some(buffer) = read_buf.take() {
                            pool.release_initialized(buffer);
                        }
                    }
                    Ok(read) => {
                        engine.traffic().record(uid, 0, read as i64);
                        let mut buffer = read_buf.take().expect("read buffer");
                        buffer.truncate(read);
                        down_pending = Some(buffer);
                    }
                    Err(_) => {
                        down_eof = true;
                        if let Some(buffer) = read_buf.take() {
                            pool.release_initialized(buffer);
                        }
                    }
                }
            }
        }
    }
    release_pending(&pool, &mut up_pending, &mut down_pending, &mut read_buf);
    if failed && !cancelled {
        events.push_command(Event::Abort(flow));
    }
}

pub async fn relay_udp(
    engine: Arc<Engine>,
    events: Arc<Events>,
    counters: Arc<TunnelCounters>,
    key: TcpKey,
    uid: i32,
    generation: u64,
    mut inbound: mpsc::Receiver<Vec<u8>>,
) {
    let target = netstack::socket_addr(key.local);
    let outbound: Outbound = engine.outbound();
    let route: Route = outbound.route_for(uid);
    if route == Route::Proxy && !outbound.supports_udp() {
        counters
            .relay_unavailable
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        engine.log_error(&format!(
            "[FullTunnel] UDP {target}: outbound proxy does not support UDP"
        ));
        events.push_command(Event::UdpExpire { key, generation });
        return;
    }
    let dial_target = dial_target_for(route, target, None);
    let transport = match outbound.dial_udp(route, dial_target).await {
        Ok(transport) => transport,
        Err(error) => {
            counters
                .relay_unavailable
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            engine.log_error(&format!("[FullTunnel] UDP dial {target}: {error}"));
            events.push_command(Event::UdpExpire { key, generation });
            return;
        }
    };

    let mut buffer = vec![0u8; UDP_BUFFER];
    loop {
        tokio::select! {
            outgoing = inbound.recv() => {
                match outgoing {
                    Some(payload) => {
                        if let Err(error) = transport.send(&payload).await {
                            engine.log_error(&format!("[FullTunnel] UDP {target}: {error}"));
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = transport.recv(&mut buffer) => {
                match incoming {
                    Ok(0) => {}
                    Ok(read) => {
                        engine.traffic().record(uid, 0, read as i64);
                        events.push_command(Event::Datagram {
                            local: key.local,
                            peer: key.remote,
                            payload: buffer[..read].to_vec(),
                        });
                    }
                    Err(error) => {
                        engine.log_error(&format!("[FullTunnel] UDP {target}: {error}"));
                        break;
                    }
                }
            }
            _ = tokio::time::sleep(UDP_IDLE) => break,
        }
    }
    events.push_command(Event::UdpExpire { key, generation });
}

#[cfg(test)]
#[path = "relay_peek_tests.rs"]
mod peek_tests;

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use super::{
        dial_target_for, is_sniffable_port, peek_needs_more, policy_blocks, sniff_hosts,
        write_before_stall,
    };
    use crate::outbound::{Route, Target};

    struct OneByte;

    impl tokio::io::AsyncWrite for OneByte {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(if buf.is_empty() { 0 } else { 1 }))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct Stalled;

    impl tokio::io::AsyncWrite for Stalled {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_slow_but_progressing_write_is_not_called_stalled() {
        let mut writer = OneByte;
        write_before_stall(&mut writer, b"hello", Duration::from_secs(1))
            .await
            .expect("every chunk makes progress");
    }

    #[tokio::test]
    async fn a_write_without_progress_times_out_instead_of_hanging() {
        let mut writer = Stalled;
        let error = write_before_stall(&mut writer, b"hello", Duration::from_millis(10))
            .await
            .expect_err("a stuck socket must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn tls_and_http_ports_are_sniffed_but_dns_and_dot_are_not() {
        for port in [80, 443, 8080, 8443, 8888, 9443, 3128] {
            assert!(is_sniffable_port(port), "port {port}");
        }
        for port in [53, 784, 853, 22] {
            assert!(!is_sniffable_port(port), "port {port}");
        }
    }

    #[test]
    fn http_host_is_extracted_and_lowercased() {
        let request = b"GET /ad.js HTTP/1.1\r\nHost: Ads.Example\r\n\r\n";
        assert_eq!(sniff_hosts(request), vec!["ads.example"]);
    }

    #[test]
    fn every_http_host_candidate_is_judged() {
        let absolute =
            b"GET http://ads.tracker.net/x HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n";
        assert_eq!(
            sniff_hosts(absolute),
            vec!["ads.tracker.net", "allowed.example.com"]
        );
        let duplicate = b"GET /x HTTP/1.1\r\nHost: a.example\r\nHost: ads.tracker.net\r\n\r\n";
        assert_eq!(sniff_hosts(duplicate), vec!["a.example", "ads.tracker.net"]);
        let connect = b"CONNECT ads.tracker.net:443 HTTP/1.1\r\nHost: a.example\r\n\r\n";
        assert_eq!(sniff_hosts(connect), vec!["ads.tracker.net", "a.example"]);
    }

    #[test]
    fn a_split_http_request_is_waited_for() {
        // Request line in the first segment, Host in the second.
        assert!(peek_needs_more(b"GET /ad.js HTTP/1.1\r\nHost: ad", false));
        assert!(!peek_needs_more(
            b"GET /ad.js HTTP/1.1\r\nHost: ads.example\r\n\r\n",
            false
        ));
        assert!(!peek_needs_more(b"GET /ad.js HTTP/1.1\r\n", true));
        assert!(!peek_needs_more(b"\x00\x01\x02", false));
    }

    #[test]
    fn unknown_and_empty_have_no_host() {
        assert!(sniff_hosts(b"").is_empty());
        assert!(sniff_hosts(b"\x00\x01\x02not-a-handshake").is_empty());
    }

    #[test]
    fn proxy_dial_target_uses_a_known_host_and_falls_back_to_the_ip() {
        let address: std::net::SocketAddr = "203.0.113.10:443".parse().expect("address");
        assert_eq!(
            dial_target_for(Route::Proxy, address, Some("Example.COM.")),
            Target::Domain {
                host: "example.com".to_string(),
                port: 443,
            }
        );
        assert_eq!(
            dial_target_for(Route::Proxy, address, None),
            Target::Ip(address)
        );
        assert_eq!(
            dial_target_for(Route::Proxy, address, Some("203.0.113.10")),
            Target::Ip(address)
        );
        assert_eq!(
            dial_target_for(Route::Proxy, address, Some("bad host")),
            Target::Ip(address)
        );
        assert_eq!(
            dial_target_for(Route::Direct, address, Some("example.com")),
            Target::Ip(address)
        );
    }

    #[test]
    fn connection_policy_blocks_respect_pause_and_allowlist_only() {
        use std::sync::Arc;
        let engine = Arc::new(crate::engine::Engine::new());
        let error = engine.apply_rule_snapshot(
            r#"{"filterEnabled":true,"globalAllow":["allowed.example"],"globalBlock":["blocked.example"]}"#,
        );
        assert!(error.is_empty(), "{error}");
        let key = crate::netstack::TcpKey::new(
            "10.0.0.1:443".parse().expect("local"),
            "10.0.0.2:1234".parse().expect("remote"),
        );
        let blocked = vec!["blocked.example".to_string()];
        assert!(policy_blocks(&engine, &key, 0, &blocked));
        engine.set_block_pause_until(crate::engine::now_ms() + 60_000);
        assert!(!policy_blocks(&engine, &key, 0, &blocked));
        engine.set_block_pause_until(0);
        engine.set_allowlist_only(true);
        assert!(policy_blocks(
            &engine,
            &key,
            0,
            &["other.example".to_string()]
        ));
        assert!(!policy_blocks(
            &engine,
            &key,
            0,
            &["allowed.example".to_string()]
        ));
    }
    #[tokio::test]
    async fn relay_forwards_both_directions_and_preserves_half_close() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::{mpsc, watch, Semaphore};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = vec![0u8; 64];
            let mut received = Vec::new();
            while received.len() < 5 {
                let read = stream.read(&mut buffer).await.expect("read");
                assert!(read > 0, "client half-close must deliver the request");
                received.extend_from_slice(&buffer[..read]);
            }
            assert_eq!(received, b"hello");
            stream.write_all(b"world").await.expect("write response");
            stream.shutdown().await.expect("shutdown server write");
        });

        let engine = Arc::new(crate::engine::Engine::new());
        let events = Arc::new(crate::tunnel::queue::Events::new(64));
        let counters = Arc::new(crate::tunnel::stats::TunnelCounters::default());
        let key = crate::netstack::TcpKey::new(
            format!("{addr}").parse().expect("local endpoint"),
            "10.0.0.2:40000".parse().expect("remote endpoint"),
        );
        let (tx, rx) = mpsc::channel(8);
        tx.send(crate::tunnel::dnsflow::Inbound::Data(b"hello".to_vec()))
            .await
            .expect("send request");
        tx.send(crate::tunnel::dnsflow::Inbound::Eof)
            .await
            .expect("send eof");
        let flow = crate::tunnel::queue::FlowKey::new(key, 0);
        let credit = Arc::new(Semaphore::new(1 << 20));
        let upload = Arc::new(Semaphore::new(0));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let relay = tokio::spawn({
            let engine = Arc::clone(&engine);
            let events = Arc::clone(&events);
            let credit = Arc::clone(&credit);
            let upload = Arc::clone(&upload);
            async move {
                super::relay_tcp(
                    engine,
                    events,
                    counters,
                    flow,
                    1000,
                    rx,
                    credit,
                    Some(upload),
                    cancel_rx,
                )
                .await;
            }
        });
        tokio::time::timeout(Duration::from_secs(3), relay)
            .await
            .expect("relay finishes")
            .expect("relay task");
        server.await.expect("server task");
        assert_eq!(upload.available_permits(), 5, "upload credit is released");
        let mut writes = Vec::new();
        let mut closed_write = false;
        while let Some(event) = events.pop(Duration::ZERO) {
            match event {
                crate::tunnel::queue::Event::Write(_, data, _) => writes.extend_from_slice(&data),
                crate::tunnel::queue::Event::CloseWrite(event_key) => {
                    assert_eq!(event_key, flow);
                    closed_write = true;
                }
                crate::tunnel::queue::Event::Abort(_) => panic!("unexpected abort"),
                _ => {}
            }
        }
        assert_eq!(writes, b"world");
        assert!(closed_write, "upstream EOF closes the client write side");
        drop(cancel_tx);
    }

    #[tokio::test]
    async fn cancelling_the_flow_stops_the_relay_without_events() {
        use std::sync::Arc;
        use tokio::io::AsyncReadExt;
        use tokio::sync::{mpsc, oneshot, watch, Semaphore};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local address");
        let (seen_tx, seen_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = vec![0u8; 16];
            let read = stream.read(&mut buffer).await.expect("read");
            assert_eq!(&buffer[..read], b"ping");
            let _ = seen_tx.send(());
            let _ = stream.read(&mut buffer).await;
        });

        let engine = Arc::new(crate::engine::Engine::new());
        let events = Arc::new(crate::tunnel::queue::Events::new(64));
        let counters = Arc::new(crate::tunnel::stats::TunnelCounters::default());
        let key = crate::netstack::TcpKey::new(
            format!("{addr}").parse().expect("local endpoint"),
            "10.0.0.2:40001".parse().expect("remote endpoint"),
        );
        let (tx, rx) = mpsc::channel(8);
        tx.send(crate::tunnel::dnsflow::Inbound::Data(b"ping".to_vec()))
            .await
            .expect("send request");
        let flow = crate::tunnel::queue::FlowKey::new(key, 0);
        let credit = Arc::new(Semaphore::new(1 << 20));
        let upload = Arc::new(Semaphore::new(0));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let relay = tokio::spawn({
            let engine = Arc::clone(&engine);
            let events = Arc::clone(&events);
            let credit = Arc::clone(&credit);
            let upload = Arc::clone(&upload);
            async move {
                super::relay_tcp(
                    engine,
                    events,
                    counters,
                    flow,
                    1000,
                    rx,
                    credit,
                    Some(upload),
                    cancel_rx,
                )
                .await;
            }
        });
        seen_rx.await.expect("server saw the upload");
        cancel_tx.send(true).expect("cancel the flow");
        tokio::time::timeout(Duration::from_secs(3), relay)
            .await
            .expect("relay cancels promptly")
            .expect("relay task");
        assert!(
            events.pop(Duration::ZERO).is_none(),
            "cancellation does not synthesize close or abort events"
        );
        drop(tx);
        server.abort();
    }
}
