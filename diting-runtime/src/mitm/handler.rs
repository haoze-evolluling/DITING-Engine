use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Semaphore};

use crate::engine::Engine;
use crate::mitm::cancel::{wait_cancelled, Cancel};
use crate::mitm::filter;
use crate::mitm::http::{Protocol, Relay};
use crate::mitm::limits::{MitmLimits, SessionPermit};
use crate::mitm::local::{self, LocalMode};
use crate::mitm::session::{DialError, Dialed, UpstreamDialer};
use crate::mitm::settings::{ALPN_H2, ALPN_HTTP1};
use crate::mitm::stream::ClientStream;
use crate::mitm::{now_ms, Mitm};
use crate::netstack::{self, TcpKey};
use crate::outbound::Route;
use crate::tunnel::dnsflow::Inbound;
use crate::tunnel::gate::FlowContext;
use crate::tunnel::queue::{Event, Events};
use crate::tunnel::stats::TunnelCounters;
use crate::tunnel::writeback::MAX_PENDING_WRITE;
use diting_sniffer_core::Kind;

pub const PORT_HTTP: u16 = 80;
pub const PORT_HTTPS: u16 = 443;

pub async fn handle_tcp(
    engine: Arc<Engine>,
    events: Arc<Events>,
    counters: Arc<TunnelCounters>,
    key: TcpKey,
    context: FlowContext,
    rx: mpsc::Receiver<Inbound>,
) {
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    handle_tcp_cancellable(engine, events, counters, key, context, rx, cancel_rx).await;
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_tcp_cancellable(
    engine: Arc<Engine>,
    events: Arc<Events>,
    counters: Arc<TunnelCounters>,
    key: TcpKey,
    context: FlowContext,
    rx: mpsc::Receiver<Inbound>,
    cancel_rx: watch::Receiver<bool>,
) {
    let Some(mitm) = engine.mitm_state().session() else {
        let credit = Arc::new(Semaphore::new(MAX_PENDING_WRITE));
        crate::tunnel::relay::relay_tcp(
            Arc::clone(&engine),
            events,
            counters,
            key,
            context.uid,
            rx,
            credit,
            None,
            cancel_rx,
        )
        .await;
        return;
    };

    let settings = engine.mitm_state().settings().snapshot();
    let limits = settings.limits.clone();
    let enabled_alpn = Arc::clone(&settings.enabled_alpn);
    let cancel = Cancel::from_flow(cancel_rx).with_mitm(mitm.subscribe_close());
    let mut stream = ClientStream::new(
        Arc::clone(&engine),
        Arc::clone(&events),
        key,
        context.uid,
        rx,
    );
    let peeked = tokio::select! {
        _ = wait_cancelled(&cancel) => {
            stream.abort();
            return;
        }
        peeked = stream.peek(limits.first_byte_timeout()) => peeked,
    };
    if peeked.is_empty() {
        stream.close_write();
        return;
    }

    let peeked = if peeked.first() == Some(&0x16) {
        tokio::select! {
            _ = wait_cancelled(&cancel) => {
                stream.abort();
                return;
            }
            peeked = stream.peek_client_hello(limits.client_hello_timeout()) => peeked,
        }
    } else {
        peeked
    };
    let sniffed = diting_sniffer_core::classify(&peeked);
    let protocol = match sniffed.kind {
        Kind::Tls => Protocol::Https,
        Kind::Http => Protocol::Http,
        Kind::Unknown => {
            relay_peeked(
                &engine, &events, &counters, key, &context, stream, &cancel, &limits,
            )
            .await;
            return;
        }
    };

    let client_alpn = if protocol.is_https() {
        let (protocols, rule) = match client_alpn_protocols(&peeked, &enabled_alpn) {
            ClientAlpn::Supported(protocols) => (protocols, None),
            ClientAlpn::Unsupported => (Vec::new(), Some("unsupported_alpn")),
            ClientAlpn::Incomplete => (Vec::new(), Some("incomplete_client_hello")),
            ClientAlpn::Invalid => (Vec::new(), Some("invalid_client_hello")),
        };
        if let Some(rule) = rule {
            log_http(
                &engine,
                &mitm,
                &context.app,
                "unknown",
                protocol.name(),
                "passthrough",
                rule,
            );
            relay_peeked(
                &engine, &events, &counters, key, &context, stream, &cancel, &limits,
            )
            .await;
            return;
        }
        protocols
    } else {
        Vec::new()
    };

    let hostname = hostname_for(&sniffed.host, key);
    if hostname.is_empty() {
        relay_peeked(
            &engine, &events, &counters, key, &context, stream, &cancel, &limits,
        )
        .await;
        return;
    }

    // A ClientHello may carry several names (duplicate server_name
    // entries / multiple host_name labels are illegal, but stacks
    // disagree on which one they route by). Every candidate is judged;
    // with ECH only outer public names are visible, so those never trip
    // a block rule (they are shared by many sites).
    let mut candidate_names: Vec<String> = sniffed
        .candidates
        .iter()
        .map(|name| hostname_for(name.as_bytes(), key))
        .filter(|name| !name.is_empty())
        .collect();
    if candidate_names.is_empty() {
        candidate_names.push(hostname.clone());
    }
    let judge_names: Vec<&String> = if sniffed.ech {
        candidate_names
            .iter()
            .filter(|name| !diting_sniffer_core::is_ech_public_name(name))
            .collect()
    } else {
        candidate_names.iter().collect()
    };

    let target_port = netstack::socket_addr(key.local).port();
    let allowed = if protocol.is_https() {
        candidate_names.iter().all(|name| {
            mitm.filter()
                .allows_interception_sniffed_at(name, target_port, now_ms())
        })
    } else {
        mitm.filter()
            .allows_interception_at(&hostname, target_port, now_ms())
    };
    if !allowed {
        log_http(
            &engine,
            &mitm,
            &context.app,
            &hostname,
            protocol.name(),
            "passthrough",
            "passthrough",
        );
        relay_peeked(
            &engine, &events, &counters, key, &context, stream, &cancel, &limits,
        )
        .await;
        return;
    }

    if local::is_asset_host(&hostname) {
        let mode = LocalMode::Assets {
            engine: Arc::clone(&engine),
        };
        serve_local(
            &mitm,
            stream,
            &hostname,
            protocol,
            mode,
            &client_alpn,
            &cancel,
            &limits,
        )
        .await;
        if cancel.is_cancelled() {
            events.push_command(Event::Abort(key));
        }
        return;
    }

    if let Some(target) = rewrite_target(&engine, &hostname) {
        let mode = LocalMode::Redirect {
            target,
            engine: Arc::clone(&engine),
            package: context.app.clone(),
            protocol,
        };
        serve_local(
            &mitm,
            stream,
            &hostname,
            protocol,
            mode,
            &client_alpn,
            &cancel,
            &limits,
        )
        .await;
        if cancel.is_cancelled() {
            events.push_command(Event::Abort(key));
        }
        return;
    }

    if protocol.is_https() {
        // Judge every name the client advertised, not only the first:
        // duplicate server_name entries are illegal, but a stack that
        // routes by the second one must still hit the block rule.
        let blocked = judge_names.iter().find_map(|name| {
            blocked_reason(&engine, name, &context.app).map(|reason| (name, reason))
        });
        if let Some((name, reason)) = blocked {
            log_http(
                &engine,
                &mitm,
                &context.app,
                name,
                protocol.name(),
                "blocked",
                &reason,
            );
            stream.close_write();
            return;
        }
    }

    let Some(session_permit) = mitm.try_enter_session(limits.max_sessions) else {
        log_http(
            &engine,
            &mitm,
            &context.app,
            &hostname,
            protocol.name(),
            "passthrough",
            "max_sessions",
        );
        relay_peeked(
            &engine, &events, &counters, key, &context, stream, &cancel, &limits,
        )
        .await;
        return;
    };

    let route = engine.outbound().route_for(context.uid);
    let upstream = tokio::select! {
        _ = wait_cancelled(&cancel) => {
            stream.abort();
            return;
        }
        upstream = dial_upstream(
            &engine,
            &counters,
            key,
            context.uid,
            route,
            limits.upstream_connect_timeout(),
        ) => upstream,
    };
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(_) => {
            log_http(
                &engine,
                &mitm,
                &context.app,
                &hostname,
                protocol.name(),
                "upstream_failed",
                if protocol.is_https() {
                    "upstream_tls"
                } else {
                    "upstream_dial"
                },
            );
            if protocol.is_https() {
                drop(session_permit);
                relay_peeked(
                    &engine, &events, &counters, key, &context, stream, &cancel, &limits,
                )
                .await;
            } else {
                stream.abort();
            }
            return;
        }
    };

    if protocol.is_https() {
        intercept_tls(
            engine,
            events,
            counters,
            key,
            context,
            stream,
            mitm,
            upstream,
            hostname,
            route,
            target_port,
            client_alpn,
            session_permit,
            &cancel,
            &limits,
        )
        .await;
    } else {
        let dialer = plain_dialer(
            Arc::clone(&engine),
            Arc::clone(&counters),
            key,
            context.uid,
            route,
            limits.upstream_connect_timeout(),
        );
        Relay::new(
            Arc::clone(&engine),
            hostname.clone(),
            Protocol::Http,
            context.app.clone(),
        )
        .serve_with_pool_cancellable(
            stream,
            upstream,
            false,
            false,
            target_port,
            route,
            Some(dialer),
            cancel.clone(),
        )
        .await
        .ok();
        events.push_command(if cancel.is_cancelled() {
            Event::Abort(key)
        } else {
            Event::CloseWrite(key)
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ClientAlpn {
    Supported(Vec<Vec<u8>>),
    Unsupported,
    Incomplete,
    Invalid,
}

fn client_alpn_protocols(client_hello: &[u8], enabled: &[Vec<u8>]) -> ClientAlpn {
    match diting_sniffer_core::parse_client_hello(client_hello) {
        diting_sniffer_core::ClientHelloParse::Complete(info) => {
            if info.alpn_protocols.is_empty() {
                return if enabled
                    .iter()
                    .any(|protocol| protocol.as_slice() == ALPN_HTTP1)
                {
                    ClientAlpn::Supported(vec![ALPN_HTTP1.to_vec()])
                } else {
                    ClientAlpn::Unsupported
                };
            }
            let serviceable = enabled
                .iter()
                .filter(|protocol| {
                    info.alpn_protocols
                        .iter()
                        .any(|offered| offered == *protocol)
                })
                .cloned()
                .collect::<Vec<_>>();
            if serviceable.is_empty() {
                ClientAlpn::Unsupported
            } else {
                ClientAlpn::Supported(serviceable)
            }
        }
        diting_sniffer_core::ClientHelloParse::NeedAtLeast(_) => ClientAlpn::Incomplete,
        diting_sniffer_core::ClientHelloParse::Invalid => ClientAlpn::Invalid,
    }
}

fn plain_dialer(
    engine: Arc<Engine>,
    counters: Arc<TunnelCounters>,
    key: TcpKey,
    uid: i32,
    route: Route,
    connect_timeout: std::time::Duration,
) -> UpstreamDialer {
    Arc::new(move |_force_h1| {
        let engine = Arc::clone(&engine);
        let counters = Arc::clone(&counters);
        Box::pin(async move {
            let stream = dial_upstream(&engine, &counters, key, uid, route, connect_timeout)
                .await
                .map_err(DialError::Other)?;
            Ok(Dialed {
                stream: Box::new(stream),
                h2: false,
            })
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn tls_dialer(
    engine: Arc<Engine>,
    counters: Arc<TunnelCounters>,
    key: TcpKey,
    uid: i32,
    route: Route,
    hostname: String,
    mitm: Arc<Mitm>,
    base_alpn: Vec<Vec<u8>>,
    connect_timeout: std::time::Duration,
    tls_timeout: std::time::Duration,
) -> UpstreamDialer {
    Arc::new(move |force_h1| {
        let engine = Arc::clone(&engine);
        let counters = Arc::clone(&counters);
        let hostname = hostname.clone();
        let mitm = Arc::clone(&mitm);
        let alpn = if force_h1 {
            vec![ALPN_HTTP1.to_vec()]
        } else {
            base_alpn.clone()
        };
        Box::pin(async move {
            let upstream = dial_upstream(&engine, &counters, key, uid, route, connect_timeout)
                .await
                .map_err(DialError::Other)?;
            let facts = tokio::time::timeout(
                tls_timeout,
                mitm.upstream()
                    .connect_with_alpn(&hostname, upstream, &alpn),
            )
            .await
            .map_err(|_| DialError::Other("upstream TLS timeout".to_string()))?
            .map_err(|error| DialError::Other(error.to_string()))?;
            if let Some(reason) =
                refusal_reason(facts.client_cert_requested, facts.extended_validation)
            {
                return Err(DialError::Refused(reason));
            }
            let h2 = facts.negotiated_alpn.as_deref() == Some(ALPN_H2);
            Ok(Dialed {
                stream: Box::new(facts.stream),
                h2,
            })
        })
    })
}

#[allow(clippy::too_many_arguments)]
async fn intercept_tls(
    engine: Arc<Engine>,
    events: Arc<Events>,
    counters: Arc<TunnelCounters>,
    key: TcpKey,
    context: FlowContext,
    stream: ClientStream,
    mitm: Arc<Mitm>,
    upstream: TcpStream,
    hostname: String,
    route: Route,
    target_port: u16,
    client_alpn: Vec<Vec<u8>>,
    session_permit: SessionPermit,
    cancel: &Cancel,
    limits: &MitmLimits,
) {
    let client_offers_h2 = client_alpn.iter().any(|protocol| protocol == ALPN_H2);
    let upstream_alpn = if client_offers_h2 {
        vec![ALPN_H2.to_vec(), ALPN_HTTP1.to_vec()]
    } else {
        vec![ALPN_HTTP1.to_vec()]
    };
    let tls_timeout = limits.tls_handshake_timeout();
    let handshake = tokio::time::timeout(
        tls_timeout,
        mitm.upstream()
            .connect_with_alpn(&hostname, upstream, &upstream_alpn),
    );
    let facts = tokio::select! {
        _ = wait_cancelled(cancel) => {
            stream.abort();
            return;
        }
        result = handshake => result,
    };
    let facts = match facts {
        Ok(Ok(facts)) => facts,
        Ok(Err(error)) => {
            engine.log_error(&format!("MITM: upstream TLS to {hostname} failed: {error}"));
            if error.contains("client-certificate (mTLS) request") {
                let reason = "client-certificate (mTLS) request";
                mitm.filter().record_rejection_reason(reason);
                blacklist(&engine, &mitm, &hostname, reason);
                log_http(
                    &engine,
                    &mitm,
                    &context.app,
                    &hostname,
                    Protocol::Https.name(),
                    "handshake_failed",
                    reason,
                );
            } else {
                record_failure(&engine, &mitm, &hostname, &error);
                log_http(
                    &engine,
                    &mitm,
                    &context.app,
                    &hostname,
                    Protocol::Https.name(),
                    "upstream_failed",
                    "upstream_tls",
                );
            }
            drop(session_permit);
            relay_peeked(
                &engine, &events, &counters, key, &context, stream, cancel, limits,
            )
            .await;
            return;
        }
        Err(_) => {
            record_failure(&engine, &mitm, &hostname, "upstream TLS timeout");
            log_http(
                &engine,
                &mitm,
                &context.app,
                &hostname,
                Protocol::Https.name(),
                "upstream_failed",
                "upstream_timeout",
            );
            drop(session_permit);
            relay_peeked(
                &engine, &events, &counters, key, &context, stream, cancel, limits,
            )
            .await;
            return;
        }
    };

    let negotiated_alpn = facts.negotiated_alpn.clone();
    if let Some(reason) = refusal_reason(facts.client_cert_requested, facts.extended_validation) {
        drop(facts);
        engine.log_error(&format!(
            "MITM: not filtering '{hostname}' — {reason}; recorded for future passthrough"
        ));
        mitm.filter().record_rejection_reason(reason);
        blacklist(&engine, &mitm, &hostname, reason);
        log_http(
            &engine,
            &mitm,
            &context.app,
            &hostname,
            Protocol::Https.name(),
            "handshake_failed",
            reason,
        );
        drop(session_permit);
        relay_peeked(
            &engine, &events, &counters, key, &context, stream, cancel, limits,
        )
        .await;
        return;
    }
    let upstream_stream = facts.stream;

    let leaf = tokio::select! {
        _ = wait_cancelled(cancel) => {
            drop(upstream_stream);
            stream.abort();
            return;
        }
        leaf = mitm.certs().prepare_leaf(hostname.clone()) => leaf,
    };
    if let Err(error) = leaf {
        drop(upstream_stream);
        engine.log_error(&format!(
            "MITM: cannot prepare certificate for {hostname}: {error}"
        ));
        log_http(
            &engine,
            &mitm,
            &context.app,
            &hostname,
            Protocol::Https.name(),
            "upstream_failed",
            "certificate_issue",
        );
        drop(session_permit);
        relay_peeked(
            &engine, &events, &counters, key, &context, stream, cancel, limits,
        )
        .await;
        return;
    }
    let config = mitm
        .certs()
        .server_config_for_alpn(Some(&hostname), &client_alpn);
    let abort_handle = stream.abort_handle();
    let accepted = tokio::select! {
        _ = wait_cancelled(cancel) => {
            drop(upstream_stream);
            abort_handle.abort();
            return;
        }
        result = tokio::time::timeout(
            tls_timeout,
            tokio_rustls::TlsAcceptor::from(config).accept(stream),
        ) => result,
    };
    let client = match accepted {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => {
            drop(upstream_stream);
            record_failure(&engine, &mitm, &hostname, &error.to_string());
            log_http(
                &engine,
                &mitm,
                &context.app,
                &hostname,
                Protocol::Https.name(),
                "handshake_failed",
                "client_tls",
            );
            return;
        }
        Err(_) => {
            drop(upstream_stream);
            log_http(
                &engine,
                &mitm,
                &context.app,
                &hostname,
                Protocol::Https.name(),
                "handshake_failed",
                "client_tls_timeout",
            );
            return;
        }
    };

    let client_h2 = client
        .get_ref()
        .1
        .alpn_protocol()
        .is_some_and(|protocol| protocol == ALPN_H2);
    let upstream_h2 = negotiated_alpn.as_deref() == Some(ALPN_H2);
    let dialer = tls_dialer(
        Arc::clone(&engine),
        Arc::clone(&counters),
        key,
        context.uid,
        route,
        hostname.clone(),
        Arc::clone(&mitm),
        upstream_alpn,
        limits.upstream_connect_timeout(),
        tls_timeout,
    );
    Relay::new(
        Arc::clone(&engine),
        hostname.clone(),
        Protocol::Https,
        context.app.clone(),
    )
    .serve_with_pool_cancellable(
        client,
        upstream_stream,
        client_h2,
        upstream_h2,
        target_port,
        route,
        Some(dialer),
        cancel.clone(),
    )
    .await
    .ok();
    events.push_command(if cancel.is_cancelled() {
        Event::Abort(key)
    } else {
        Event::CloseWrite(key)
    });
}

fn refusal_reason(client_cert_requested: bool, extended_validation: bool) -> Option<&'static str> {
    if client_cert_requested {
        return Some("client-certificate (mTLS) request");
    }
    if extended_validation {
        return Some("EV certificate");
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn serve_local(
    mitm: &Arc<Mitm>,
    stream: ClientStream,
    hostname: &str,
    protocol: Protocol,
    mode: LocalMode,
    client_alpn: &[Vec<u8>],
    cancel: &Cancel,
    limits: &MitmLimits,
) {
    if protocol.is_https() {
        let leaf = tokio::select! {
            _ = wait_cancelled(cancel) => {
                stream.abort();
                return;
            }
            leaf = mitm.certs().prepare_leaf(hostname.to_string()) => leaf,
        };
        if leaf.is_err() {
            stream.abort();
            return;
        }
        let config = mitm
            .certs()
            .server_config_for_alpn(Some(hostname), client_alpn);
        let abort_handle = stream.abort_handle();
        let accepted = tokio::select! {
            _ = wait_cancelled(cancel) => {
                abort_handle.abort();
                return;
            }
            result = tokio::time::timeout(
                limits.tls_handshake_timeout(),
                tokio_rustls::TlsAcceptor::from(config).accept(stream),
            ) => result,
        };
        if let Ok(Ok(client)) = accepted {
            let client_h2 = client
                .get_ref()
                .1
                .alpn_protocol()
                .is_some_and(|protocol| protocol == ALPN_H2);
            tokio::select! {
                _ = wait_cancelled(cancel) => {}
                _ = local::serve_local_with_protocol(client, mode, client_h2) => {}
            }
        }
        return;
    }
    tokio::select! {
        _ = wait_cancelled(cancel) => {}
        _ = local::serve_local(stream, mode) => {}
    }
}

async fn dial_upstream(
    engine: &Arc<Engine>,
    counters: &Arc<TunnelCounters>,
    key: TcpKey,
    _uid: i32,
    route: Route,
    connect_timeout: std::time::Duration,
) -> Result<TcpStream, String> {
    let target = netstack::socket_addr(key.local);
    let outbound = engine.outbound();
    match tokio::time::timeout(connect_timeout, outbound.dial_tcp(route, target)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => {
            counters
                .relay_unavailable
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            engine.log_error(&format!(
                "[TcpStack] upstream dial {target} failed: {error}"
            ));
            Err(error)
        }
        Err(_) => {
            counters
                .relay_unavailable
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let error = format!("upstream dial {target} timed out");
            engine.log_error(&format!("[TcpStack] {error}"));
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_peeked(
    engine: &Arc<Engine>,
    events: &Arc<Events>,
    counters: &Arc<TunnelCounters>,
    key: TcpKey,
    context: &FlowContext,
    stream: ClientStream,
    cancel: &Cancel,
    limits: &MitmLimits,
) {
    let route = engine.outbound().route_for(context.uid);
    let upstream = tokio::select! {
        _ = wait_cancelled(cancel) => {
            stream.abort();
            return;
        }
        upstream = dial_upstream(
            engine,
            counters,
            key,
            context.uid,
            route,
            limits.upstream_connect_timeout(),
        ) => upstream,
    };
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(_) => {
            stream.abort();
            return;
        }
    };
    let (mut upstream_read, mut upstream_write) = upstream.into_split();
    let (mut client_read, mut client_write) = tokio::io::split(stream);
    let upstream_leg = async {
        let copied = tokio::io::copy(&mut client_read, &mut upstream_write).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut upstream_write).await;
        copied.is_ok()
    };
    let client_leg = async {
        let copied = tokio::io::copy(&mut upstream_read, &mut client_write).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut client_write).await;
        copied.is_ok()
    };
    let forwarded = tokio::select! {
        _ = wait_cancelled(cancel) => {
            events.push_command(Event::Abort(key));
            return;
        }
        (forwarded, _) = async { tokio::join!(upstream_leg, client_leg) } => forwarded,
    };
    let _ = forwarded;
    events.push_command(Event::CloseWrite(key));
}

#[allow(clippy::too_many_arguments)]
fn log_http(
    engine: &Arc<Engine>,
    mitm: &Arc<Mitm>,
    package: &str,
    authority: &str,
    protocol: &str,
    outcome: &str,
    rule: &str,
) {
    engine
        .mitm_state()
        .settings()
        .log_http(package, authority, protocol, outcome, rule);
    mitm.filter().record_outcome(outcome, rule);
}

fn record_failure(engine: &Arc<Engine>, mitm: &Arc<Mitm>, host: &str, error: &str) {
    let report = mitm.filter().record_failure(host, error, now_ms());
    for line in filter::failure_lines(&report, error) {
        engine.log_error(&line);
    }
}

fn blacklist(engine: &Arc<Engine>, mitm: &Arc<Mitm>, host: &str, reason: &str) {
    if let Some(report) = mitm.filter().blacklist(host, reason, now_ms()) {
        for line in filter::blacklist_lines(&report) {
            engine.log_error(&line);
        }
    }
}

fn hostname_for(sniffed_host: &[u8], key: TcpKey) -> String {
    let text = String::from_utf8_lossy(sniffed_host).to_string();
    let text = diting_go_compat::text::go_lower(diting_go_compat::text::go_trim_space(&text));
    if !text.is_empty() {
        return text.into_owned();
    }
    diting_go_compat::text::go_lower(&netstack::address_text(key.local.addr)).into_owned()
}

fn rewrite_target(engine: &Engine, host: &str) -> Option<String> {
    let entry = engine.rewrites().lookup(host)?;
    (!entry.cname.is_empty()).then_some(entry.cname)
}

fn blocked_reason(engine: &Engine, host: &str, package: &str) -> Option<String> {
    let reason = crate::mitm::http::domain_blocked(engine, host, package)?;
    Some(if reason.is_empty() {
        "https_domain_rule".to_string()
    } else {
        reason
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_reasons_are_the_go_strings() {
        assert_eq!(
            refusal_reason(true, false),
            Some("client-certificate (mTLS) request")
        );
        assert_eq!(refusal_reason(false, true), Some("EV certificate"));
        assert_eq!(
            refusal_reason(true, true),
            Some("client-certificate (mTLS) request")
        );
        assert_eq!(refusal_reason(false, false), None);
    }

    #[test]
    fn the_intercepted_ports_are_80_and_443() {
        assert_eq!(PORT_HTTP, 80);
        assert_eq!(PORT_HTTPS, 443);
    }

    #[test]
    fn supported_alpn_is_claimed_by_the_http_session() {
        let enabled = vec![ALPN_H2.to_vec(), ALPN_HTTP1.to_vec()];
        assert_eq!(
            client_alpn_protocols(&hello_with_alpn(&[b"h2"]), &enabled),
            ClientAlpn::Supported(vec![ALPN_H2.to_vec()])
        );
        assert_eq!(
            client_alpn_protocols(&hello_with_alpn(&[b"h2", b"http/1.1"]), &enabled),
            ClientAlpn::Supported(enabled.clone())
        );
        assert_eq!(
            client_alpn_protocols(&hello_with_alpn(&[]), &enabled),
            ClientAlpn::Supported(vec![ALPN_HTTP1.to_vec()])
        );
        assert_eq!(
            client_alpn_protocols(&hello_with_alpn(&[b"acme/1"]), &enabled),
            ClientAlpn::Unsupported
        );
        let http1_only = vec![ALPN_HTTP1.to_vec()];
        assert_eq!(
            client_alpn_protocols(&hello_with_alpn(&[b"h2"]), &http1_only),
            ClientAlpn::Unsupported
        );
        assert_eq!(
            client_alpn_protocols(&hello_with_alpn(&[]), &http1_only),
            ClientAlpn::Supported(vec![ALPN_HTTP1.to_vec()])
        );
        let h2_only = vec![ALPN_H2.to_vec()];
        assert_eq!(
            client_alpn_protocols(&hello_with_alpn(&[]), &h2_only),
            ClientAlpn::Unsupported
        );
        assert_eq!(
            client_alpn_protocols(&[0x16, 3, 1, 0, 10], &enabled),
            ClientAlpn::Incomplete
        );
        assert_eq!(
            client_alpn_protocols(&[0x16, 3, 1, 0, 4, 0x02, 0, 0, 0], &enabled),
            ClientAlpn::Invalid
        );
    }

    fn hello_with_alpn(protocols: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for protocol in protocols {
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol);
        }
        let mut extension = Vec::new();
        if !protocols.is_empty() {
            extension.extend_from_slice(&[0, 16]);
            extension.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
            extension.extend_from_slice(&(list.len() as u16).to_be_bytes());
            extension.extend_from_slice(&list);
        }
        let mut body = vec![1, 0, 0, 0, 3, 3];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
        body.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        body.extend_from_slice(&extension);
        let length = body.len() - 4;
        body[1] = (length >> 16) as u8;
        body[2] = (length >> 8) as u8;
        body[3] = length as u8;
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(&body);
        record
    }
}
