pub mod dns64;
pub mod flight;
pub mod forward;
pub mod negative;

use std::sync::Arc;
use std::time::Instant;

use diting_dns_core::message::{query_infos, TYPE_A, TYPE_AAAA};
use diting_dns_core::{reply, ReplyPlan};
use diting_telemetry_core::LogItem;

use crate::engine::Engine;

pub const LOCAL_ASSET_HOST: &str = "local.pwhs.app";
pub const APP_NAME: &str = "RootProxy";
const DDR_HOST: &str = "_dns.resolver.arpa";
const DDR_SUFFIX: &str = ".dns.resolver.arpa";
const UDP_MIN_PAYLOAD: usize = 512;
const UDP_MAX_PAYLOAD: usize = 4096;
const FLAG_TC: u16 = 0x0200;

/// Maximum UDP payload accepted for a query: the client's EDNS UDP
/// payload size when advertised, otherwise 512, clamped to the range
/// every UDP socket in the engine can carry.
pub fn udp_response_limit(query: &[u8]) -> usize {
    let advertised = diting_dns_wire::build::parse_opt(query)
        .map(|opt| usize::from(opt.udp_size))
        .unwrap_or(UDP_MIN_PAYLOAD);
    advertised.clamp(UDP_MIN_PAYLOAD, UDP_MAX_PAYLOAD)
}

/// Fits a response into the client's UDP payload budget, setting TC
/// and dropping sections when it is too large.
pub fn fit_udp_response(query: &[u8], mut response: Vec<u8>) -> Vec<u8> {
    let max = udp_response_limit(query);
    if response.len() <= max {
        return response;
    }
    if diting_dns_wire::build::truncate_udp(&mut response, max) && response.len() <= max {
        return response;
    }
    if response.len() < 12 {
        return response;
    }
    let mut header = response[..12].to_vec();
    let flags = u16::from_be_bytes([header[2], header[3]]) | FLAG_TC;
    header[2..4].copy_from_slice(&flags.to_be_bytes());
    header[4..12].fill(0);
    header
}

#[derive(Debug, Clone, Default)]
pub struct ClientMeta {
    pub ip: String,
    pub protocol: String,
}

pub fn remember_answers(engine: &Engine, query: &[u8], response: &[u8]) {
    let infos = query_infos(query);
    if infos.len() != 1 {
        return;
    }
    let info = &infos[0];
    if info.name.is_empty() {
        return;
    }
    let Some(extracted) = diting_dns_core::message::extract(response) else {
        return;
    };
    if extracted.rcode != 0 {
        return;
    }
    for record in extracted.addresses {
        let ip = match record.address.as_slice() {
            [a, b, c, d] => std::net::Ipv4Addr::new(*a, *b, *c, *d).into(),
            bytes if bytes.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                std::net::Ipv6Addr::from(octets).into()
            }
            _ => continue,
        };
        engine.domains().remember(ip, &info.name, record.ttl);
    }
}

pub async fn serve(engine: &Arc<Engine>, query: &[u8], client: &ClientMeta) -> Option<Vec<u8>> {
    serve_for_client(engine, query, APP_NAME, client).await
}

pub async fn serve_for_app(engine: &Arc<Engine>, query: &[u8], app_name: &str) -> Option<Vec<u8>> {
    serve_for_client(engine, query, app_name, &ClientMeta::default()).await
}

pub async fn serve_for_client(
    engine: &Arc<Engine>,
    query: &[u8],
    app_name: &str,
    client: &ClientMeta,
) -> Option<Vec<u8>> {
    let started = Instant::now();
    let infos = query_infos(query);
    let info = infos.first()?;
    let domain = info.name.clone();
    let qtype = info.qtype;

    // A multi-question query is judged question by question: a
    // QDCOUNT=2 query could otherwise hide a blocked name behind a
    // clean first question and still reach the resolver. The
    // single-question paths below (local asset, rewrite, DDR) only
    // apply to the first question, so multi-question queries go
    // straight to forwarding after the per-question checks.
    if infos.len() > 1 {
        for info in &infos {
            if info.name.is_empty() {
                continue;
            }
            if let Some(reply) = blocked_question(
                engine, query, &info.name, info.qtype, started, app_name, client,
            ) {
                return Some(reply);
            }
        }
        return forward::forward(engine, query, &domain, qtype, started, app_name, client).await;
    }

    if domain == LOCAL_ASSET_HOST {
        let plan = reply::local_asset(query)?;
        engine.note_query(false);
        return reply::render(query, &plan);
    }

    if domain == DDR_HOST || domain.ends_with(DDR_SUFFIX) {
        let plan = reply::ddr(query)?;
        engine.note_query(true);
        engine.log_row(|| {
            row(&domain, true, qtype, started, app_name, client).blocked_by("ddr_blocked")
        });
        return reply::render(query, &plan);
    }

    if let Some(entry) = engine.rewrites().lookup(&domain) {
        if qtype == TYPE_A || qtype == TYPE_AAAA {
            let ip = if qtype == TYPE_A {
                entry.ip4.clone()
            } else {
                entry.ip6.clone()
            };
            if !ip.is_empty() {
                if let Some(plan) = reply::rewrite_ip(query, &ip) {
                    engine.note_query(false);
                    engine.log_row(|| {
                        row(&domain, false, qtype, started, app_name, client)
                            .resolved_ips(ip.clone())
                            .blocked_by(format!("rewrite={ip}"))
                    });
                    return reply::render(query, &plan);
                }
            }
        }
        if !entry.cname.is_empty() {
            if let Some(response) = standalone_rewrite(
                engine,
                query,
                &domain,
                &entry.cname,
                qtype,
                started,
                app_name,
                client,
            )
            .await
            {
                return Some(response);
            }
        }
    }

    if engine.block_ipv6() && qtype == TYPE_AAAA {
        let plan = reply::block(query, reply::RESPONSE_NO_DATA)?;
        engine.note_query(false);
        engine.log_row(|| {
            row(&domain, false, qtype, started, app_name, client)
                .blocked_by("ipv6_disabled".to_string())
        });
        return reply::render(query, &plan);
    }

    if engine.records_blocked(qtype) {
        let plan = reply::block(query, reply::RESPONSE_NO_DATA)?;
        engine.note_query(true);
        engine.log_row(|| {
            row(&domain, true, qtype, started, app_name, client)
                .blocked_by("record_type_blocked".to_string())
        });
        return reply::render(query, &plan);
    }

    if !engine.filter_dns() {
        return forward::forward(engine, query, &domain, qtype, started, app_name, client).await;
    }

    if engine.policy().is_active() && engine.policy().has_rules() {
        if let Some(verdict) = engine.policy().evaluate(&domain, app_name, qtype) {
            if let Some(reason) = crate::pause::effective_block(
                verdict.blocked,
                &verdict.reason,
                engine.block_paused(),
                engine.allowlist_only(),
            ) {
                return block(
                    engine, query, &domain, qtype, &reason, started, app_name, client,
                );
            }
        }
    }

    forward::forward(engine, query, &domain, qtype, started, app_name, client).await
}

/// Applies the per-question checks that do not depend on rewrites or
/// local hosts: a blocked record type and a policy block. Returns the
/// rendered block reply when one applies.
#[allow(clippy::too_many_arguments)]
fn blocked_question(
    engine: &Arc<Engine>,
    query: &[u8],
    name: &str,
    qtype: u16,
    started: Instant,
    app_name: &str,
    client: &ClientMeta,
) -> Option<Vec<u8>> {
    if engine.block_ipv6() && qtype == TYPE_AAAA {
        let plan = reply::block(query, reply::RESPONSE_NO_DATA)?;
        engine.note_query(false);
        engine.log_row(|| {
            row(name, false, qtype, started, app_name, client)
                .blocked_by("ipv6_disabled".to_string())
        });
        return reply::render(query, &plan);
    }
    if engine.records_blocked(qtype) {
        let plan = reply::block(query, reply::RESPONSE_NO_DATA)?;
        engine.note_query(true);
        engine.log_row(|| {
            row(name, true, qtype, started, app_name, client)
                .blocked_by("record_type_blocked".to_string())
        });
        return reply::render(query, &plan);
    }
    if engine.filter_dns() && engine.policy().is_active() && engine.policy().has_rules() {
        if let Some(verdict) = engine.policy().evaluate(name, app_name, qtype) {
            if let Some(reason) = crate::pause::effective_block(
                verdict.blocked,
                &verdict.reason,
                engine.block_paused(),
                engine.allowlist_only(),
            ) {
                return block(
                    engine, query, name, qtype, &reason, started, app_name, client,
                );
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn standalone_rewrite(
    engine: &Arc<Engine>,
    query: &[u8],
    domain: &str,
    target: &str,
    qtype: u16,
    started: Instant,
    app_name: &str,
    client: &ClientMeta,
) -> Option<Vec<u8>> {
    if qtype != TYPE_A && qtype != TYPE_AAAA {
        return None;
    }
    let resolver = engine.resolver();
    if resolver.is_empty() {
        return None;
    }

    let target_query = match crate::resolver::build_query(target, qtype) {
        Ok(query) => query,
        Err(error) => {
            engine.log_error(&format!(
                "Rewrite target {target} is not a valid domain: {error}"
            ));
            return None;
        }
    };
    let response = match resolver.resolve(&target_query).await.0 {
        Ok(response) => response,
        Err(error) => {
            engine.log_error(&format!(
                "Rewrite target resolve failed for {target}: {error}"
            ));
            return None;
        }
    };

    let plan = reply::rewrite_cname(query, target, &response)?;
    if plan.is_not_applicable() {
        return None;
    }
    let wire = reply::render(query, &plan)?;
    engine.note_query(false);
    let resolved = first_address_text(&plan, qtype);
    engine.log_row(|| {
        row(domain, false, qtype, started, app_name, client)
            .resolved_ips(resolved)
            .blocked_by(format!("rewrite={target}"))
    });
    Some(wire)
}

#[allow(clippy::too_many_arguments)]
pub fn block(
    engine: &Arc<Engine>,
    query: &[u8],
    domain: &str,
    qtype: u16,
    blocked_by: &str,
    started: Instant,
    app_name: &str,
    client: &ClientMeta,
) -> Option<Vec<u8>> {
    let mode = engine.effective_block_response(domain);
    let plan = reply::block(query, mode as u8)?;
    let wire = reply::render(query, &plan)?;
    engine.note_query(true);
    engine.log_row(|| {
        row(domain, true, qtype, started, app_name, client)
            .blocked_by(blocked_by.to_string())
            .rcode(rcode_of_block(mode as u8))
    });
    Some(wire)
}

#[allow(clippy::too_many_arguments)]
pub fn servfail(
    engine: &Arc<Engine>,
    query: &[u8],
    domain: &str,
    qtype: u16,
    started: Instant,
    error: &str,
    app_name: &str,
    client: &ClientMeta,
) -> Option<Vec<u8>> {
    let plan = reply::servfail(query)?;
    let wire = reply::render(query, &plan)?;
    engine.note_query(false);
    engine.log_row(|| {
        row(domain, false, qtype, started, app_name, client)
            .error_message(error.to_string())
            .rcode("SERVFAIL")
    });
    Some(wire)
}

pub fn rcode_text(code: u16) -> String {
    match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "RCODE",
    }
    .to_string()
}

pub fn rcode_of_block(mode: u8) -> String {
    match mode {
        1 => "NXDOMAIN",
        2 => "REFUSED",
        _ => "NOERROR",
    }
    .to_string()
}

fn row(
    domain: &str,
    blocked: bool,
    qtype: u16,
    started: Instant,
    app_name: &str,
    client: &ClientMeta,
) -> LogRow {
    LogRow {
        domain: domain.to_string(),
        blocked,
        query_type: qtype,
        response_time_ms: started.elapsed().as_millis() as i64,
        app_name: app_name.to_string(),
        resolved_ips: String::new(),
        blocked_by: String::new(),
        error_message: String::new(),
        cached: false,
        ttl: 0,
        client_ip: client.ip.clone(),
        client_name: String::new(),
        protocol: client.protocol.clone(),
        upstream_provider: String::new(),
        rcode: String::new(),
        cache_hit: String::new(),
    }
}

pub struct LogRow {
    domain: String,
    blocked: bool,
    query_type: u16,
    response_time_ms: i64,
    app_name: String,
    resolved_ips: String,
    blocked_by: String,
    error_message: String,
    cached: bool,
    ttl: i64,
    client_ip: String,
    client_name: String,
    protocol: String,
    upstream_provider: String,
    rcode: String,
    cache_hit: String,
}

impl LogRow {
    pub fn resolved_ips(mut self, ips: impl Into<String>) -> Self {
        self.resolved_ips = ips.into();
        self
    }

    pub fn blocked_by(mut self, reason: impl Into<String>) -> Self {
        self.blocked_by = reason.into();
        self
    }

    pub fn error_message(mut self, message: impl Into<String>) -> Self {
        self.error_message = message.into();
        self
    }

    pub fn cached(mut self, cached: bool) -> Self {
        self.cached = cached;
        self
    }

    pub fn ttl(mut self, ttl: i64) -> Self {
        self.ttl = ttl;
        self
    }

    pub fn upstream(mut self, provider: impl Into<String>) -> Self {
        self.upstream_provider = provider.into();
        self
    }

    pub fn rcode(mut self, rcode: impl Into<String>) -> Self {
        self.rcode = rcode.into();
        self
    }

    pub fn cache_hit(mut self, hit: impl Into<String>) -> Self {
        self.cache_hit = hit.into();
        self
    }

    pub fn error_row(message: &str, timestamp_ms: i64) -> LogItem {
        LogItem {
            domain: String::new(),
            blocked: false,
            query_type: 0,
            response_time_ms: 0,
            app_name: String::new(),
            resolved_ips: String::new(),
            blocked_by: String::new(),
            error_message: message.to_string(),
            cached: false,
            timestamp_ms,
            ttl: 0,
            client_ip: String::new(),
            client_name: String::new(),
            protocol: String::new(),
            upstream_provider: String::new(),
            rcode: String::new(),
            cache_hit: String::new(),
        }
    }

    pub fn build(self, timestamp_ms: i64) -> LogItem {
        LogItem {
            domain: self.domain,
            blocked: self.blocked,
            query_type: self.query_type as i32,
            response_time_ms: self.response_time_ms,
            app_name: self.app_name,
            resolved_ips: self.resolved_ips,
            blocked_by: self.blocked_by,
            error_message: self.error_message,
            cached: self.cached,
            timestamp_ms,
            ttl: self.ttl,
            client_ip: self.client_ip,
            client_name: self.client_name,
            protocol: self.protocol,
            upstream_provider: self.upstream_provider,
            rcode: self.rcode,
            cache_hit: self.cache_hit,
        }
    }
}

fn first_address_text(plan: &ReplyPlan, qtype: u16) -> String {
    for record in &plan.answers {
        if record.rrtype != qtype {
            continue;
        }
        match record.rdata.len() {
            4 => return diting_dns_wire::format_ipv4(&record.rdata),
            16 => return diting_dns_wire::format_ipv6(&record.rdata),
            _ => {}
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aaaa_is_nodata_when_ipv6_is_blocked() {
        let engine = Arc::new(Engine::new());
        engine.set_block_ipv6(true);
        let query = crate::resolver::build_query("example.com", TYPE_AAAA).expect("valid name");

        let response = engine
            .runtime()
            .block_on(serve_for_app(&engine, &query, "test"))
            .expect("an AAAA query must still get a reply");

        assert_eq!(response[3] & 0x0f, 0, "rcode must be NOERROR");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            0,
            "NODATA carries no answer records"
        );
    }

    #[test]
    fn prefer_ipv6_can_be_toggled_independently_of_blocking() {
        let engine = Engine::new();
        assert!(!engine.prefer_ipv6());
        engine.set_prefer_ipv6(true);
        assert!(engine.prefer_ipv6());
        assert!(!engine.block_ipv6());
    }

    #[test]
    fn https_is_nodata_when_record_type_blocked() {
        let engine = Arc::new(Engine::new());
        let payload = r#"{"mode":"single","providers":[{"id":"p1","protocol":"PLAIN","server":"8.8.8.8:53","url":"","weight":1}],"blockResponse":"NXDOMAIN","privacy":{"blockRecordTypes":["HTTPS","SVCB"]}}"#;
        engine.apply_dns_config(payload).expect("config");
        let query = crate::resolver::build_query("example.com", 65).expect("valid name");

        let response = engine
            .runtime()
            .block_on(serve_for_app(&engine, &query, "test"))
            .expect("a blocked record type still gets a reply");
        assert_eq!(response[3] & 0x0f, 0, "rcode must be NOERROR");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            0,
            "NODATA carries no answer records"
        );
        assert_eq!(engine.blocked_queries(), 1);
    }

    fn two_question_query(first: &str, second: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(0x1234u16.to_be_bytes());
        out.extend(0x0100u16.to_be_bytes());
        out.extend(2u16.to_be_bytes());
        out.extend([0u8; 6]);
        for name in [first, second] {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out.extend_from_slice(&TYPE_A.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
        }
        out
    }

    #[test]
    fn a_blocked_second_question_is_judged_too() {
        let engine = Arc::new(Engine::new());
        engine.set_filter_dns(true);
        let error =
            engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["blocked.test"]}"#);
        assert!(error.is_empty(), "{error}");
        let query = two_question_query("clean.test", "blocked.test");

        let response = engine
            .runtime()
            .block_on(serve_for_app(&engine, &query, "test"))
            .expect("a blocked question still gets a reply");
        assert_eq!(engine.blocked_queries(), 1, "the second name is judged");
        assert_eq!(
            u16::from_be_bytes([response[4], response[5]]),
            2,
            "the reply echoes both questions"
        );
    }

    #[test]
    fn multi_question_queries_skip_local_asset_ddr_and_rewrite_paths() {
        let engine = Arc::new(Engine::new());
        engine.set_rewrite_rules(r#"{"rewritten.test":"1.2.3.4"}"#);

        for first in ["local.pwhs.app", "_dns.resolver.arpa", "rewritten.test"] {
            let query = two_question_query(first, "other.test");
            let response = engine
                .runtime()
                .block_on(serve_for_app(&engine, &query, "test"))
                .expect("a forwarded multi-question query still gets a reply");
            assert_eq!(
                response[3] & 0x0f,
                2,
                "{first}: must not take a single-question local path"
            );
            assert_eq!(
                u16::from_be_bytes([response[6], response[7]]),
                0,
                "{first}: no local answer is synthesized"
            );
        }

        let single = crate::resolver::build_query("local.pwhs.app", TYPE_A).expect("valid name");
        let response = engine
            .runtime()
            .block_on(serve_for_app(&engine, &single, "test"))
            .expect("a single-question local asset still answers");
        assert_eq!(response[3] & 0x0f, 0, "NOERROR");
        assert_eq!(
            u16::from_be_bytes([response[6], response[7]]),
            1,
            "the local asset answer is kept"
        );
    }

    fn two_question_response(first: &str, second: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(0x1234u16.to_be_bytes());
        out.extend(0x8180u16.to_be_bytes());
        out.extend(2u16.to_be_bytes());
        out.extend(2u16.to_be_bytes());
        out.extend([0u8; 4]);
        for name in [first, second] {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out.extend_from_slice(&TYPE_A.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
        }
        for (name, ip) in [(first, [1, 1, 1, 1]), (second, [2, 2, 2, 2])] {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
            out.push(0);
            out.extend_from_slice(&TYPE_A.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip);
        }
        out
    }

    #[test]
    fn multi_question_responses_are_not_remembered_in_the_domain_map() {
        let engine = Engine::new();
        let query = two_question_query("first.test", "second.test");
        let response = two_question_response("first.test", "second.test");
        remember_answers(&engine, &query, &response);
        assert!(
            engine.domains().is_empty(),
            "a multi-question response must not attribute addresses to the first QNAME"
        );

        let single_query = crate::resolver::build_query("single.test", TYPE_A).expect("valid name");
        let single_response = {
            use diting_dns_wire::build::{MessageBuilder, RData, ResourceRecord};
            use diting_dns_wire::CLASS_IN;
            MessageBuilder::reply_to(&single_query)
                .expect("reply")
                .push_answer(ResourceRecord::new(
                    "single.test",
                    TYPE_A,
                    CLASS_IN,
                    60,
                    RData::A(std::net::Ipv4Addr::new(3, 3, 3, 3)),
                ))
                .finish()
                .expect("response")
        };
        remember_answers(&engine, &single_query, &single_response);
        assert_eq!(
            engine
                .domains()
                .lookup("3.3.3.3".parse().expect("ip"))
                .as_deref(),
            Some("single.test")
        );
    }

    #[test]
    fn app_scoped_block_uses_the_flow_app_name() {
        let engine = Arc::new(Engine::new());
        engine.set_filter_dns(true);
        let error = engine.apply_rule_snapshot(
            r#"{"filterEnabled":true,"globalBlock":[],"appRules":{"com.example.app":{"block":["blocked.test"]}}}"#,
        );
        assert!(error.is_empty(), "{error}");
        let query = crate::resolver::build_query("blocked.test", TYPE_A).expect("valid name");

        engine
            .runtime()
            .block_on(serve_for_app(&engine, &query, "com.example.app"))
            .expect("a blocked query answers without an upstream");
        assert_eq!(engine.blocked_queries(), 1, "the rule applies to its app");

        engine
            .runtime()
            .block_on(serve_for_app(&engine, &query, "com.other"))
            .expect("a forwarded query still answers");
        assert_eq!(engine.blocked_queries(), 1, "the rule is app-scoped");
    }

    #[test]
    fn udp_response_limit_follows_edns_with_bounds() {
        use diting_dns_wire::build::{MessageBuilder, OptBuilder};
        use diting_dns_wire::CLASS_IN;

        let plain = crate::resolver::build_query("example.com", TYPE_A).expect("query");
        assert_eq!(udp_response_limit(&plain), 512);

        let edns = |size: u16| {
            MessageBuilder::query("example.com", TYPE_A, CLASS_IN)
                .with_opt(OptBuilder::new(size))
                .finish()
                .expect("edns query")
        };
        assert_eq!(udp_response_limit(&edns(1232)), 1232);
        assert_eq!(udp_response_limit(&edns(256)), 512);
        assert_eq!(udp_response_limit(&edns(8192)), 4096);
    }

    fn large_response(query: &[u8], with_opt: bool) -> Vec<u8> {
        use diting_dns_wire::build::{MessageBuilder, OptBuilder, RData, ResourceRecord};
        use diting_dns_wire::CLASS_IN;
        use std::net::Ipv4Addr;

        let mut builder = MessageBuilder::reply_to(query).expect("reply");
        if with_opt {
            builder = builder.with_opt(OptBuilder::new(1232));
        }
        for index in 0..80u8 {
            builder = builder.push_answer(ResourceRecord::new(
                "example.com",
                TYPE_A,
                CLASS_IN,
                60,
                RData::A(Ipv4Addr::new(10, 0, 0, index)),
            ));
        }
        builder.finish().expect("response")
    }

    #[test]
    fn oversized_udp_responses_are_truncated_and_set_tc() {
        use diting_dns_wire::build::{MessageBuilder, OptBuilder};
        use diting_dns_wire::CLASS_IN;

        let query = crate::resolver::build_query("example.com", TYPE_A).expect("query");
        let small = MessageBuilder::reply_to(&query)
            .expect("reply")
            .finish()
            .expect("response");
        assert_eq!(fit_udp_response(&query, small.clone()), small);

        let response = large_response(&query, false);
        assert!(response.len() > 512);
        let fitted = fit_udp_response(&query, response);
        assert!(fitted.len() <= 512);
        assert_eq!(
            u16::from_be_bytes([fitted[2], fitted[3]]) & FLAG_TC,
            FLAG_TC
        );
        assert_eq!(
            u16::from_be_bytes([fitted[4], fitted[5]]),
            1,
            "question kept"
        );
        assert_eq!(
            u16::from_be_bytes([fitted[6], fitted[7]]),
            0,
            "answers dropped"
        );

        let edns = MessageBuilder::query("example.com", TYPE_A, CLASS_IN)
            .with_opt(OptBuilder::new(1232))
            .finish()
            .expect("edns query");
        let response = large_response(&edns, true);
        assert!(response.len() > 1232);
        let fitted = fit_udp_response(&edns, response);
        assert!(fitted.len() <= 1232);
        assert_eq!(
            u16::from_be_bytes([fitted[2], fitted[3]]) & FLAG_TC,
            FLAG_TC
        );
        assert!(
            diting_dns_wire::build::parse_opt(&fitted).is_some(),
            "OPT kept"
        );
    }

    #[test]
    fn unparsable_oversized_udp_response_falls_back_to_tc_header() {
        let query = crate::resolver::build_query("example.com", TYPE_A).expect("query");
        let mut malformed = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        malformed.resize(600, 0xff);
        let fitted = fit_udp_response(&query, malformed);
        assert_eq!(fitted.len(), 12);
        assert_eq!(&fitted[..2], &[0x12, 0x34]);
        assert_eq!(
            u16::from_be_bytes([fitted[2], fitted[3]]) & FLAG_TC,
            FLAG_TC
        );
        assert_eq!(&fitted[4..12], &[0u8; 8]);
    }
}
