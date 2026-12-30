use std::sync::Arc;

use diting_dns_core::message::{extract, TYPE_A, TYPE_AAAA};
use diting_dns_wire::build::{MessageBuilder, RData, ResourceRecord};
use diting_dns_wire::{CLASS_IN, TYPE_CNAME};

use super::evaluate_response;
use crate::engine::Engine;

fn dns64_engine(rebinding: bool) -> Arc<Engine> {
    let engine = Arc::new(Engine::new());
    let config = serde_json::json!({
        "mode": "single",
        "providers": [{"id": "local", "protocol": "PLAIN", "server": "127.0.0.1:53"}],
        "blockResponse": "NXDOMAIN",
        "cache": {"enabled": true, "mode": "follow_dns_ttl"},
        "bootstrap": {"enabled": false, "ips": []},
        "privacy": {"rebindingProtection": rebinding},
        "dns64": {"enabled": true},
    });
    engine
        .apply_dns_config(&config.to_string())
        .expect("dns config");
    engine.set_filter_dns(true);
    engine
}

fn prime_dns64_entries(
    engine: &Engine,
    name: &str,
    answer: impl FnOnce(&[u8]) -> MessageBuilder,
) -> Vec<u8> {
    let query = MessageBuilder::query(name, TYPE_AAAA, CLASS_IN)
        .finish()
        .expect("aaaa query");
    let nodata = MessageBuilder::reply_to(&query)
        .expect("reply")
        .finish()
        .expect("nodata");
    assert!(engine.cache().put(&query, &nodata), "aaaa nodata cached");
    let a_query = MessageBuilder::query(name, TYPE_A, CLASS_IN)
        .finish()
        .expect("a query");
    let a_response = answer(&a_query).finish().expect("a response");
    assert!(engine.cache().put(&a_query, &a_response), "a cached");
    query
}

fn a_record(name: &str, address: [u8; 4]) -> ResourceRecord {
    ResourceRecord::new(
        name,
        TYPE_A,
        CLASS_IN,
        60,
        RData::A(std::net::Ipv4Addr::from(address)),
    )
}

fn dns64_reply(engine: &Arc<Engine>, query: &[u8]) -> Vec<u8> {
    engine
        .block_on(crate::dns::serve_for_app(engine, query, "test"))
        .expect("dns reply")
}

#[test]
fn dns64_synthesis_blocks_an_a_answer_matching_ip_rules() {
    let engine = dns64_engine(false);
    engine
        .set_ip_rules(r#"[{"cidr":"1.2.3.0/24","isAllow":false}]"#)
        .expect("ip rules");
    let query = prime_dns64_entries(&engine, "v4only.example", |query| {
        MessageBuilder::reply_to(query)
            .expect("reply")
            .push_answer(a_record("v4only.example", [1, 2, 3, 4]))
    });
    let reply = dns64_reply(&engine, &query);
    assert!(extract(&reply).expect("extract").ips.is_empty());
    assert_eq!(engine.blocked_queries(), 1);
    assert!(engine
        .cache()
        .get(&query)
        .is_some_and(|hit| !hit.synthesized));
}

#[test]
fn dns64_synthesis_checks_the_synthesized_address_against_ip_rules() {
    let engine = dns64_engine(false);
    engine
        .set_ip_rules(r#"[{"cidr":"64:ff9b::/96","isAllow":false}]"#)
        .expect("ip rules");
    let query = prime_dns64_entries(&engine, "v4only.example", |query| {
        MessageBuilder::reply_to(query)
            .expect("reply")
            .push_answer(a_record("v4only.example", [192, 0, 2, 33]))
    });
    let reply = dns64_reply(&engine, &query);
    assert!(extract(&reply).expect("extract").ips.is_empty());
    assert_eq!(engine.blocked_queries(), 1);
}

#[test]
fn dns64_synthesis_blocks_an_a_chain_to_a_blocked_domain() {
    let engine = dns64_engine(false);
    let error =
        engine.apply_rule_snapshot(r#"{"filterEnabled":true,"globalBlock":["tracker.example"]}"#);
    assert!(error.is_empty(), "{error}");
    let query = prime_dns64_entries(&engine, "v4only.example", |query| {
        MessageBuilder::reply_to(query)
            .expect("reply")
            .push_answer(ResourceRecord::new(
                "v4only.example",
                TYPE_CNAME,
                CLASS_IN,
                60,
                RData::Cname("tracker.example".to_string()),
            ))
            .push_answer(a_record("tracker.example", [203, 0, 113, 7]))
    });
    let reply = dns64_reply(&engine, &query);
    assert!(extract(&reply).expect("extract").ips.is_empty());
    assert_eq!(engine.blocked_queries(), 1);
}

#[test]
fn dns64_synthesis_blocks_a_private_a_answer_with_rebinding_protection() {
    let engine = dns64_engine(true);
    let query = prime_dns64_entries(&engine, "v4only.example", |query| {
        MessageBuilder::reply_to(query)
            .expect("reply")
            .push_answer(a_record("v4only.example", [10, 0, 0, 5]))
    });
    let reply = dns64_reply(&engine, &query);
    assert!(extract(&reply).expect("extract").ips.is_empty());
    assert_eq!(engine.blocked_queries(), 1);
}

#[test]
fn dns64_synthesis_blocks_a_sinkholed_a_answer() {
    let engine = dns64_engine(false);
    let query = prime_dns64_entries(&engine, "v4only.example", |query| {
        MessageBuilder::reply_to(query)
            .expect("reply")
            .push_answer(a_record("v4only.example", [0, 0, 0, 0]))
    });
    let reply = dns64_reply(&engine, &query);
    assert!(extract(&reply).expect("extract").ips.is_empty());
    assert_eq!(engine.blocked_queries(), 1);
}

#[test]
fn dns64_synthesis_still_accepts_a_public_a_answer() {
    let engine = dns64_engine(false);
    let query = prime_dns64_entries(&engine, "v4only.example", |query| {
        MessageBuilder::reply_to(query)
            .expect("reply")
            .push_answer(a_record("v4only.example", [192, 0, 2, 33]))
    });
    let reply = dns64_reply(&engine, &query);
    let kernel = diting_dns64_core::Engine::new(true, &[]).expect("kernel");
    let expected = std::net::Ipv6Addr::from(kernel.map([192, 0, 2, 33])).to_string();
    assert_eq!(extract(&reply).expect("extract").ips, vec![expected]);
    assert_eq!(engine.blocked_queries(), 0);
}

#[test]
fn evaluate_response_applies_policy_checks_to_an_a_answer() {
    let engine = dns64_engine(false);
    engine
        .set_ip_rules(r#"[{"cidr":"1.2.3.0/24","isAllow":false}]"#)
        .expect("ip rules");
    let a_query = MessageBuilder::query("v4only.example", TYPE_A, CLASS_IN)
        .finish()
        .expect("a query");
    let a_response = MessageBuilder::reply_to(&a_query)
        .expect("reply")
        .push_answer(a_record("v4only.example", [1, 2, 3, 4]))
        .finish()
        .expect("a response");
    let extracted = extract(&a_response).expect("extract");
    assert_eq!(
        evaluate_response(
            &engine,
            &["v4only.example".to_string()],
            &a_response,
            &extracted,
            TYPE_A,
            "test",
        )
        .as_deref(),
        Some("ip_rule=1.2.3.0/24")
    );
}
