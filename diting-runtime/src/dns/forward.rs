use std::sync::Arc;
use std::time::Instant;

use diting_dns_core::message::{extract, query_infos, Extracted, TYPE_AAAA};
use diting_dns_wire::build::ParsedMessage;
use diting_dns_wire::{response_chain, ChainTarget};

use super::{block, rcode_text, row, servfail, ClientMeta};
use crate::engine::Engine;

pub async fn forward(
    engine: &Arc<Engine>,
    query: &[u8],
    domain: &str,
    qtype: u16,
    started: Instant,
    app_name: &str,
    client: &ClientMeta,
) -> Option<Vec<u8>> {
    let cache = engine.cache();
    // Every question is a QNAME for reachability and allow checks; a
    // QDCOUNT=2 query must not sneak its second name past either.
    let qnames: Vec<String> = query_infos(query)
        .into_iter()
        .map(|info| info.name)
        .collect();

    let dns64 = if qtype == TYPE_AAAA {
        engine.dns64().filter(|kernel| kernel.is_enabled())
    } else {
        None
    };
    let dns64_active = dns64.is_some();

    if cache.is_enabled() {
        if let Some(hit) = cache.get(query) {
            let needs_synthesis = dns64_active
                && !hit.synthesized
                && !hit.blocked
                && !dns64
                    .as_deref()
                    .is_some_and(|kernel| super::dns64::has_valid_aaaa(kernel, &hit.ip_list));
            if !hit.stale {
                let rcode = hit.rcode;
                let upstream_blocked = hit.blocked;
                if !upstream_blocked {
                    if let Some(reason) =
                        engine.ip_rules_blocked(hit.resolved_ips.split(',').map(str::trim))
                    {
                        return block(
                            engine, query, domain, qtype, &reason, started, app_name, client,
                        );
                    }
                    if let Some(reason) =
                        blocked_chain(engine, &qnames, &hit.chain_targets, qtype, app_name)
                    {
                        return block(
                            engine, query, domain, qtype, &reason, started, app_name, client,
                        );
                    }
                    if rebinding_blocked(engine, hit.resolved_ips.split(',').map(str::trim)) {
                        return block(
                            engine,
                            query,
                            domain,
                            qtype,
                            "rebinding_protected",
                            started,
                            app_name,
                            client,
                        );
                    }
                }
                if needs_synthesis {
                    match super::dns64::maybe_synthesize(
                        engine,
                        query,
                        domain,
                        qtype,
                        &hit.ip_list,
                        app_name,
                    )
                    .await
                    {
                        Err(reason) => {
                            return block(
                                engine, query, domain, qtype, &reason, started, app_name, client,
                            )
                        }
                        Ok(Some((wire, synthesized))) => {
                            cache.put_synthesized(query, &wire);
                            engine.note_query(false);
                            engine.log_row(|| {
                                row(domain, false, qtype, started, app_name, client)
                                    .resolved_ips(synthesized)
                                    .cached(true)
                                    .cache_hit("HIT")
                                    .upstream("cache")
                                    .rcode(rcode_text(rcode))
                            });
                            return Some(with_client_id(wire, query));
                        }
                        Ok(None) => {}
                    }
                }
                let resolved_ips = hit.resolved_ips;
                let Some(response) =
                    strip_cached_ipv6_hints(engine, qtype, hit.wire, hit.has_ipv6_hints)
                else {
                    return servfail(
                        engine,
                        query,
                        domain,
                        qtype,
                        started,
                        "DNS answer parse failed",
                        app_name,
                        client,
                    );
                };
                if upstream_blocked {
                    engine.note_query(true);
                    engine.log_row(|| {
                        row(domain, true, qtype, started, app_name, client)
                            .cached(true)
                            .cache_hit("HIT")
                            .upstream("cache")
                            .blocked_by("upstream_dns".to_string())
                            .rcode(rcode_text(rcode))
                    });
                } else {
                    engine.note_query(false);
                    engine.log_row(|| {
                        row(domain, false, qtype, started, app_name, client)
                            .resolved_ips(resolved_ips)
                            .cached(true)
                            .cache_hit("HIT")
                            .upstream("cache")
                            .rcode(rcode_text(rcode))
                    });
                }
                return Some(with_client_id(response, query));
            }

            if cache.stale_fallback_enabled() && !needs_synthesis {
                let rcode = hit.rcode;
                let upstream_blocked = hit.blocked;
                if !upstream_blocked {
                    if let Some(reason) =
                        engine.ip_rules_blocked(hit.resolved_ips.split(',').map(str::trim))
                    {
                        return block(
                            engine, query, domain, qtype, &reason, started, app_name, client,
                        );
                    }
                    if let Some(reason) =
                        blocked_chain(engine, &qnames, &hit.chain_targets, qtype, app_name)
                    {
                        return block(
                            engine, query, domain, qtype, &reason, started, app_name, client,
                        );
                    }
                    if rebinding_blocked(engine, hit.resolved_ips.split(',').map(str::trim)) {
                        return block(
                            engine,
                            query,
                            domain,
                            qtype,
                            "rebinding_protected",
                            started,
                            app_name,
                            client,
                        );
                    }
                }
                let resolved_ips = hit.resolved_ips;
                let Some(response) =
                    strip_cached_ipv6_hints(engine, qtype, hit.wire, hit.has_ipv6_hints)
                else {
                    return servfail(
                        engine,
                        query,
                        domain,
                        qtype,
                        started,
                        "DNS answer parse failed",
                        app_name,
                        client,
                    );
                };
                if upstream_blocked {
                    engine.note_query(true);
                    engine.log_row(|| {
                        row(domain, true, qtype, started, app_name, client)
                            .cached(true)
                            .cache_hit("STALE")
                            .upstream("cache")
                            .blocked_by("upstream_dns".to_string())
                            .rcode(rcode_text(rcode))
                    });
                } else {
                    engine.note_query(false);
                    engine.log_row(|| {
                        row(domain, false, qtype, started, app_name, client)
                            .resolved_ips(resolved_ips)
                            .cached(true)
                            .cache_hit("STALE")
                            .upstream("cache")
                            .rcode(rcode_text(rcode))
                    });
                }
                if cache.begin_stale_refresh(query) {
                    let shared = Arc::clone(engine);
                    let query = query.to_vec();
                    let runtime = shared.runtime().handle().clone();
                    runtime.spawn(async move {
                        refresh(shared, query).await;
                    });
                }
                return Some(with_client_id(response, query));
            }
        }
    }

    if let Some(error) = engine
        .negative_cache()
        .get(query, crate::resolver::now_ns())
    {
        return servfail(
            engine, query, domain, qtype, started, &error, app_name, client,
        );
    }

    let resolved = super::flight::resolve(engine, query).await;
    match resolved {
        Ok((response, shared, provider)) => {
            engine.negative_cache().remove(query);
            let extracted = match extract(&response) {
                Some(extracted) => extracted,
                None => {
                    return servfail(
                        engine,
                        query,
                        domain,
                        qtype,
                        started,
                        "DNS answer extract failed",
                        app_name,
                        client,
                    )
                }
            };
            let Some(response) = strip_ipv6_hints(engine, qtype, response) else {
                return servfail(
                    engine,
                    query,
                    domain,
                    qtype,
                    started,
                    "DNS answer parse failed",
                    app_name,
                    client,
                );
            };

            if extracted.blocked {
                engine.note_query(true);
                engine.log_row(|| {
                    row(domain, true, qtype, started, app_name, client)
                        .blocked_by("upstream_dns".to_string())
                        .cached(shared)
                        .upstream(provider.clone())
                        .rcode(rcode_text(extracted.rcode))
                });
            } else {
                if let Some(reason) =
                    engine.ip_rules_blocked(extracted.ips.iter().map(String::as_str))
                {
                    return block(
                        engine, query, domain, qtype, &reason, started, app_name, client,
                    );
                }
                // Chain targets come from the lenient,
                // reachability-filtered parser: only records reachable
                // from a QNAME count, and a malformed record no longer
                // discards the rest of the answer.
                if let Some(reason) = blocked_response_reason(
                    engine,
                    &qnames,
                    &response,
                    &extracted.ips,
                    qtype,
                    app_name,
                ) {
                    return block(
                        engine, query, domain, qtype, &reason, started, app_name, client,
                    );
                }
                match super::dns64::maybe_synthesize(
                    engine,
                    query,
                    domain,
                    qtype,
                    &extracted.ips,
                    app_name,
                )
                .await
                {
                    Err(reason) => {
                        return block(
                            engine, query, domain, qtype, &reason, started, app_name, client,
                        )
                    }
                    Ok(Some((wire, synthesized))) => {
                        cache.put_synthesized(query, &wire);
                        engine.note_query(false);
                        engine.log_row(|| {
                            row(domain, false, qtype, started, app_name, client)
                                .resolved_ips(synthesized)
                                .cached(shared)
                                .upstream(provider.clone())
                                .rcode(rcode_text(extracted.rcode))
                        });
                        return Some(with_client_id(wire, query));
                    }
                    Ok(None) => {}
                }
                engine.note_query(false);
                engine.log_row(|| {
                    row(domain, false, qtype, started, app_name, client)
                        .resolved_ips(extracted.resolved_ips.clone())
                        .cached(shared)
                        .cache_hit(if shared { "SHARED" } else { "MISS" })
                        .upstream(provider)
                        .rcode(rcode_text(extracted.rcode))
                });
            }

            Some(with_client_id(response, query))
        }
        Err(error) => {
            engine.log_error(&format!("DNS resolve failed standalone {domain}: {error}"));
            engine
                .negative_cache()
                .put(query, &error, crate::resolver::now_ns());
            servfail(
                engine, query, domain, qtype, started, &error, app_name, client,
            )
        }
    }
}

/// Judges chain targets after the QNAME itself passed. An explicit
/// allow on every QNAME wins over any target: a name the user
/// allowlisted that CNAMEs into a blocked domain still resolves, and a
/// non-empty allowlist-only mode only lets explicitly allowed QNAMEs
/// through. A mixed multi-question query still checks chain targets so
/// one allowed QNAME cannot exempt another question's chain.
/// `__ALLOW__` is the reason `Policy::evaluate` gives for an allow rule.
fn blocked_chain(
    engine: &Engine,
    qnames: &[String],
    targets: &[ChainTarget],
    qtype: u16,
    app_name: &str,
) -> Option<String> {
    if !engine.filter_dns() || targets.is_empty() {
        return None;
    }
    if !engine.policy().is_active() || !engine.policy().has_rules() {
        return None;
    }
    if !qnames.is_empty()
        && qnames.iter().all(|qname| {
            engine
                .policy()
                .evaluate(qname, app_name, qtype)
                .is_some_and(|verdict| verdict.reason == "__ALLOW__")
        })
    {
        return None;
    }
    let plan = diting_response_core::plan_strs(
        targets.iter().map(|target| target.domain.as_str()),
        diting_response_core::DEFAULT_MAX_DEPTH,
    );
    for domain in &plan.targets {
        if let Some(verdict) = engine.policy().evaluate(domain, app_name, qtype) {
            if verdict.blocked {
                return Some(verdict.reason);
            }
        }
    }
    None
}

pub(crate) fn blocked_response_reason(
    engine: &Engine,
    qnames: &[String],
    response: &[u8],
    ips: &[String],
    qtype: u16,
    app_name: &str,
) -> Option<String> {
    let chain = response_chain(response);
    evaluate_cached(
        engine,
        qnames,
        false,
        chain.as_ref().map_or(&[][..], |chain| &chain.targets),
        ips,
        qtype,
        app_name,
    )
}

pub(crate) fn evaluate_response(
    engine: &Engine,
    qnames: &[String],
    response: &[u8],
    extracted: &Extracted,
    qtype: u16,
    app_name: &str,
) -> Option<String> {
    let chain = response_chain(response);
    evaluate_cached(
        engine,
        qnames,
        extracted.blocked,
        chain.as_ref().map_or(&[][..], |chain| &chain.targets),
        &extracted.ips,
        qtype,
        app_name,
    )
}

pub(crate) fn evaluate_cached(
    engine: &Engine,
    qnames: &[String],
    blocked: bool,
    chain_targets: &[ChainTarget],
    ips: &[String],
    qtype: u16,
    app_name: &str,
) -> Option<String> {
    if blocked {
        return Some("upstream_dns".to_string());
    }
    if let Some(reason) = engine.ip_rules_blocked(ips.iter().map(String::as_str)) {
        return Some(reason);
    }
    if let Some(reason) = blocked_chain(engine, qnames, chain_targets, qtype, app_name) {
        return Some(reason);
    }
    rebinding_blocked(engine, ips.iter().map(String::as_str))
        .then(|| "rebinding_protected".to_string())
}

fn rebinding_blocked<'a>(engine: &Engine, ips: impl Iterator<Item = &'a str>) -> bool {
    engine.rebinding_protection() && crate::privacy::any_private(ips)
}

fn strip_ipv6_hints(engine: &Engine, qtype: u16, response: Vec<u8>) -> Option<Vec<u8>> {
    const TYPE_HTTPS: u16 = 65;
    const TYPE_SVCB: u16 = 64;
    const TYPE_ANY: u16 = 255;
    if !engine.block_ipv6() || !matches!(qtype, TYPE_HTTPS | TYPE_SVCB | TYPE_ANY) {
        return Some(response);
    }
    let mut message = ParsedMessage::parse(&response)?;
    if !message.strip_ipv6_hints() {
        return Some(response);
    }
    message.to_wire()
}

fn strip_cached_ipv6_hints(
    engine: &Engine,
    qtype: u16,
    response: Vec<u8>,
    has_hints: bool,
) -> Option<Vec<u8>> {
    if !has_hints {
        return Some(response);
    }
    strip_ipv6_hints(engine, qtype, response)
}

fn with_client_id(mut response: Vec<u8>, query: &[u8]) -> Vec<u8> {
    if response.len() >= 2 && query.len() >= 2 {
        response[0] = query[0];
        response[1] = query[1];
    }
    response
}

pub async fn refresh(engine: Arc<Engine>, query: Vec<u8>) {
    let _claim = RefreshClaim {
        engine: Arc::clone(&engine),
        query: query.clone(),
    };
    let cache = engine.cache();
    let resolver = engine.resolver();
    if let Ok(response) = resolver.resolve(&query).await.0 {
        cache.put(&query, &response);
    }
}

struct RefreshClaim {
    engine: Arc<Engine>,
    query: Vec<u8>,
}

impl Drop for RefreshClaim {
    fn drop(&mut self) {
        self.engine.cache().end_stale_refresh(&self.query);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diting_dns_wire::build::{MessageBuilder, RData, ResourceRecord, SvcParam, SvcbRData};
    use diting_dns_wire::{CLASS_IN, TYPE_A, TYPE_HTTPS};

    fn https_response() -> Vec<u8> {
        let query = MessageBuilder::query("example.com", TYPE_HTTPS, CLASS_IN)
            .finish()
            .expect("query");
        let svcb = SvcbRData::new(1, ".").push(SvcParam::ipv6hint(&["2001:db8::1"
            .parse()
            .expect("address")]));
        MessageBuilder::reply_to(&query)
            .expect("reply")
            .push_answer(ResourceRecord::new(
                "example.com",
                TYPE_HTTPS,
                CLASS_IN,
                60,
                RData::Https(svcb),
            ))
            .finish()
            .expect("wire")
    }

    #[test]
    fn an_explicitly_allowed_qname_survives_a_blocked_cname_target() {
        let engine = Arc::new(Engine::new());
        engine.set_filter_dns(true);
        let error = engine.apply_rule_snapshot(
        r#"{"filterEnabled":true,"globalAllow":["keep.example"],"globalBlock":["tracker.example"]}"#,
    );
        assert!(error.is_empty(), "{error}");
        let targets = [ChainTarget {
            domain: "tracker.example".to_string(),
            kind: diting_dns_wire::ChainKind::Cname,
        }];
        assert_eq!(
            blocked_chain(&engine, &["keep.example".to_string()], &targets, 1, "app"),
            None,
            "the allow rule on the QNAME wins"
        );
        assert_eq!(
            blocked_chain(&engine, &["other.example".to_string()], &targets, 1, "app").as_deref(),
            Some("tracker.example"),
            "a QNAME without an allow rule does not rescue the chain"
        );
    }

    #[test]
    fn a_mixed_multi_question_query_still_checks_chain_targets() {
        let engine = Arc::new(Engine::new());
        engine.set_filter_dns(true);
        let error = engine.apply_rule_snapshot(
            r#"{"filterEnabled":true,"globalAllow":["keep.example","also.example"],"globalBlock":["tracker.example"]}"#,
        );
        assert!(error.is_empty(), "{error}");
        let targets = [ChainTarget {
            domain: "tracker.example".to_string(),
            kind: diting_dns_wire::ChainKind::Cname,
        }];
        assert_eq!(
            blocked_chain(
                &engine,
                &["keep.example".to_string(), "other.example".to_string()],
                &targets,
                1,
                "app",
            )
            .as_deref(),
            Some("tracker.example"),
            "one allowed QNAME must not exempt another QNAME's chain"
        );
        assert_eq!(
            blocked_chain(
                &engine,
                &["keep.example".to_string(), "also.example".to_string()],
                &targets,
                1,
                "app",
            ),
            None,
            "every QNAME allowed exempts the chain"
        );
    }

    #[test]
    fn a_duplicate_chain_target_does_not_hide_a_blocked_target() {
        let engine = Arc::new(Engine::new());
        engine.set_filter_dns(true);
        let error = engine
            .apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["tracker.example"]}"#);
        assert!(error.is_empty(), "{error}");
        let targets = [
            ChainTarget {
                domain: "dup.example".to_string(),
                kind: diting_dns_wire::ChainKind::Cname,
            },
            ChainTarget {
                domain: "dup.example".to_string(),
                kind: diting_dns_wire::ChainKind::Cname,
            },
            ChainTarget {
                domain: "tracker.example".to_string(),
                kind: diting_dns_wire::ChainKind::Cname,
            },
        ];
        assert_eq!(
            blocked_chain(
                &engine,
                &["allowed.example".to_string()],
                &targets,
                1,
                "app",
            )
            .as_deref(),
            Some("tracker.example")
        );
        assert_eq!(
            evaluate_cached(
                &engine,
                &["allowed.example".to_string()],
                false,
                &targets,
                &[],
                1,
                "app",
            )
            .as_deref(),
            Some("tracker.example"),
            "the cache hit path must judge targets after duplicates too"
        );
    }

    #[test]
    fn a_duplicate_cname_in_a_response_does_not_hide_a_blocked_target() {
        let engine = Arc::new(Engine::new());
        engine.set_filter_dns(true);
        let error = engine
            .apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["tracker.example"]}"#);
        assert!(error.is_empty(), "{error}");
        let query = MessageBuilder::query("allowed.example", TYPE_A, CLASS_IN)
            .finish()
            .expect("query");
        let response = MessageBuilder::reply_to(&query)
            .expect("reply")
            .push_answer(ResourceRecord::new(
                "allowed.example",
                diting_dns_wire::TYPE_CNAME,
                CLASS_IN,
                60,
                RData::Cname("dup.example".to_string()),
            ))
            .push_answer(ResourceRecord::new(
                "allowed.example",
                diting_dns_wire::TYPE_CNAME,
                CLASS_IN,
                60,
                RData::Cname("dup.example".to_string()),
            ))
            .push_answer(ResourceRecord::new(
                "dup.example",
                diting_dns_wire::TYPE_CNAME,
                CLASS_IN,
                60,
                RData::Cname("tracker.example".to_string()),
            ))
            .finish()
            .expect("wire");
        assert_eq!(
            blocked_response_reason(
                &engine,
                &["allowed.example".to_string()],
                &response,
                &[],
                TYPE_A,
                "app",
            )
            .as_deref(),
            Some("tracker.example")
        );
    }

    #[test]
    fn an_https_target_blocked_by_policy_is_detected() {
        let engine = Arc::new(Engine::new());
        engine.set_filter_dns(true);
        let error = engine
            .apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["tracker.example"]}"#);
        assert!(error.is_empty(), "{error}");
        let query = MessageBuilder::query("allowed.example", TYPE_HTTPS, CLASS_IN)
            .finish()
            .expect("query");
        let response = MessageBuilder::reply_to(&query)
            .expect("reply")
            .push_answer(ResourceRecord::new(
                "allowed.example",
                TYPE_HTTPS,
                CLASS_IN,
                60,
                RData::Https(SvcbRData::new(1, "tracker.example")),
            ))
            .finish()
            .expect("wire");
        assert_eq!(
            blocked_response_reason(
                &engine,
                &["allowed.example".to_string()],
                &response,
                &[],
                TYPE_HTTPS,
                "app",
            )
            .as_deref(),
            Some("tracker.example")
        );
    }

    #[test]
    fn ipv6_hints_are_only_stripped_when_ipv6_is_blocked() {
        let engine = Engine::new();
        let response = https_response();

        let untouched = strip_ipv6_hints(&engine, TYPE_HTTPS, response.clone()).expect("untouched");
        assert_eq!(untouched, response);

        engine.set_block_ipv6(true);
        let stripped = strip_ipv6_hints(&engine, TYPE_HTTPS, response).expect("stripped");
        let parsed = ParsedMessage::parse(&stripped).expect("parse");
        let RData::Https(svcb) = &parsed.answers[0].rdata else {
            panic!("expected HTTPS");
        };
        assert!(svcb.params.is_empty());
    }

    #[test]
    fn malformed_https_response_fails_when_ipv6_must_be_stripped() {
        let mut response = https_response();
        response.truncate(response.len() - 1);

        let engine = Engine::new();
        assert_eq!(
            strip_ipv6_hints(&engine, TYPE_HTTPS, response.clone()),
            Some(response.clone()),
            "without ipv6 blocking the response is passed through"
        );

        engine.set_block_ipv6(true);
        assert!(
            strip_ipv6_hints(&engine, TYPE_HTTPS, response).is_none(),
            "a response that cannot be parsed must not leak ipv6hint"
        );
    }

    #[test]
    fn cached_upstream_sinkholes_keep_the_blocked_classification() {
        let engine = Arc::new(Engine::new());
        engine
            .cache()
            .apply_policy(diting_dns_cache_core::policy::Config {
                enabled: true,
                mode: diting_dns_cache_core::policy::TtlMode::FollowDnsTtl,
                ..Default::default()
            });
        let query = MessageBuilder::query("sinkhole.example", TYPE_A, CLASS_IN)
            .finish()
            .expect("query");
        let response = MessageBuilder::reply_to(&query)
            .expect("reply")
            .push_answer(ResourceRecord::new(
                "sinkhole.example",
                TYPE_A,
                CLASS_IN,
                60,
                RData::A(std::net::Ipv4Addr::new(0, 0, 0, 0)),
            ))
            .finish()
            .expect("response");
        assert!(engine.cache().put(&query, &response), "cache entry");

        let reply = engine
            .block_on(crate::dns::serve_for_app(&engine, &query, "test"))
            .expect("cache hit answers");
        assert_eq!(engine.total_queries(), 1);
        assert_eq!(
            engine.blocked_queries(),
            1,
            "the cached sinkhole stays blocked"
        );
        assert_eq!(reply[3] & 0x0f, 0, "NOERROR");
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1, "answer kept");
    }

    fn cache_engine(dns64_prefix: Option<&str>) -> Arc<Engine> {
        let engine = Arc::new(Engine::new());
        engine
            .cache()
            .apply_policy(diting_dns_cache_core::policy::Config {
                enabled: true,
                mode: diting_dns_cache_core::policy::TtlMode::FollowDnsTtl,
                ..Default::default()
            });
        let prefixes: Vec<String> = dns64_prefix
            .map(|prefix| vec![prefix.to_string()])
            .unwrap_or_default();
        engine.set_dns64(true, &prefixes).expect("dns64");
        engine
    }

    fn prime_dns64_cache(engine: &Engine, prefix: Option<&str>) -> (Vec<u8>, String) {
        let query = MessageBuilder::query("v4only.example", TYPE_AAAA, CLASS_IN)
            .finish()
            .expect("query");
        let nodata = MessageBuilder::reply_to(&query)
            .expect("reply")
            .finish()
            .expect("nodata");
        assert!(engine.cache().put(&query, &nodata), "nodata cached");
        let a_query = MessageBuilder::query("v4only.example", TYPE_A, CLASS_IN)
            .finish()
            .expect("a query");
        let a_response = MessageBuilder::reply_to(&a_query)
            .expect("reply")
            .push_answer(ResourceRecord::new(
                "v4only.example",
                TYPE_A,
                CLASS_IN,
                60,
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 33)),
            ))
            .finish()
            .expect("a response");
        assert!(engine.cache().put(&a_query, &a_response), "a cached");
        let prefixes: Vec<String> = prefix
            .map(|prefix| vec![prefix.to_string()])
            .unwrap_or_default();
        let kernel = diting_dns64_core::Engine::new(true, &prefixes).expect("kernel");
        let synthesized = std::net::Ipv6Addr::from(kernel.map([192, 0, 2, 33])).to_string();
        (query, synthesized)
    }

    #[test]
    fn dns64_synthesizes_cached_nodata_and_caches_the_answer() {
        for prefix in [None, Some("64:ff9b:1::/96")] {
            let engine = cache_engine(prefix);
            let (query, expected) = prime_dns64_cache(&engine, prefix);
            let first = engine
                .block_on(crate::dns::serve_for_app(&engine, &query, "test"))
                .expect("synthesized reply");
            let extracted = extract(&first).expect("extract");
            assert_eq!(extracted.ips, vec![expected.clone()]);
            let hit = engine.cache().get(&query).expect("synthesized cached");
            assert!(hit.synthesized, "prefix {prefix:?}");
            assert_eq!(hit.resolved_ips, expected);

            let hits_before = engine.cache().stats().total_hits;
            let second = engine
                .block_on(crate::dns::serve_for_app(&engine, &query, "test"))
                .expect("cached reply");
            assert_eq!(extract(&second).expect("extract").ips, vec![expected]);
            assert_eq!(
                engine.cache().stats().total_hits,
                hits_before + 1,
                "a synthesized cache hit must not query A again"
            );
        }
    }

    #[test]
    fn cached_https_answers_keep_ipv6_hint_stripping() {
        let engine = Arc::new(Engine::new());
        engine.set_block_ipv6(true);
        engine
            .cache()
            .apply_policy(diting_dns_cache_core::policy::Config {
                enabled: true,
                mode: diting_dns_cache_core::policy::TtlMode::FollowDnsTtl,
                ..Default::default()
            });
        let query = MessageBuilder::query("example.com", TYPE_HTTPS, CLASS_IN)
            .finish()
            .expect("query");
        let response = https_response();
        assert!(engine.cache().put(&query, &response), "cache entry");
        assert!(
            engine.cache().get(&query).expect("hit").has_ipv6_hints,
            "metadata marks hints"
        );

        let reply = engine
            .block_on(crate::dns::serve_for_app(&engine, &query, "test"))
            .expect("cached reply");
        let parsed = ParsedMessage::parse(&reply).expect("parse");
        let RData::Https(svcb) = &parsed.answers[0].rdata else {
            panic!("expected HTTPS");
        };
        assert!(svcb.params.is_empty());
    }
}

#[cfg(test)]
#[path = "forward_dns64_tests.rs"]
mod dns64_tests;
