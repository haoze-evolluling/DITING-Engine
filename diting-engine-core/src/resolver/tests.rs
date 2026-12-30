use std::collections::HashSet;
use std::sync::Arc;

use super::{
    build_query, provider_stats_key, random_id, validate_domain, Bootstrap, Resolver, ResolverDeps,
    StatsStore, SystemDns, UpstreamTrust, MAX_STATS_KEYS,
};
use crate::config::DnsConfig;
use crate::logs::DiscardBootstrapSink;
use crate::protect::ProtectorHandle;

const HEADER_LEN: usize = 12;

#[test]
fn a_valid_query_keeps_the_existing_wire_layout() {
    let query = build_query("example.com", 1).expect("valid name");
    assert_eq!(query.len(), HEADER_LEN + 13 + 4);
    assert_eq!(
        &query[2..],
        b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    );

    let dotted = build_query("example.com.", 1).expect("a trailing dot is legal");
    assert_eq!(&dotted[2..], &query[2..]);
}

#[test]
fn invalid_names_are_rejected_before_a_query_is_built() {
    for domain in ["", ".", "..", "a..b", ".a", "a.b.."] {
        assert!(
            build_query(domain, 1).is_err(),
            "{domain:?} must be rejected"
        );
    }
    assert!(
        build_query("a.", 1).is_ok(),
        "a trailing dot alone is legal"
    );
}

#[test]
fn labels_are_limited_to_63_bytes() {
    assert!(build_query(&"a".repeat(63), 1).is_ok());
    assert!(build_query(&"a".repeat(64), 1).is_err());

    let nested = format!("{}.{}", "a".repeat(63), "b".repeat(64));
    assert!(build_query(&nested, 1).is_err());
}

#[test]
fn names_are_limited_to_255_wire_octets() {
    let at_limit = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let query = build_query(&at_limit, 1).expect("255 octets is legal");
    assert_eq!(query.len(), HEADER_LEN + 255 + 4);

    let over_limit = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    assert!(build_query(&over_limit, 1).is_err());
}

#[test]
fn transaction_ids_use_the_random_source_and_fit_the_wire_field() {
    let id = random_id().expect("os entropy");
    assert_eq!(id.to_be_bytes().len(), 2);
}

#[test]
fn illegal_hostname_characters_are_rejected() {
    for domain in [
        "bad host",
        "bad\thost",
        "bad\nhost",
        "bad\0host",
        "user@example.com",
        "exa/mple.com",
        "*.example.com",
    ] {
        assert!(
            build_query(domain, 1).is_err(),
            "{domain:?} must be rejected"
        );
        assert!(
            validate_domain(domain).is_err(),
            "{domain:?} must be rejected"
        );
    }
    assert!(validate_domain("example.com").is_ok());
    assert!(validate_domain("_dns.resolver.arpa").is_ok());
}

#[test]
fn ascii_case_is_folded_and_idn_names_use_punycode() {
    let upper = build_query("EXAMPLE.COM", 1).expect("valid name");
    let lower = build_query("example.com", 1).expect("valid name");
    assert_eq!(&upper[2..], &lower[2..]);

    let idn = build_query("bücher.example", 1).expect("valid IDN");
    let punycode = build_query("xn--bcher-kva.example", 1).expect("valid punycode");
    assert_eq!(&idn[2..], &punycode[2..]);
}

#[test]
fn stats_store_retains_only_active_provider_keys() {
    let store = StatsStore::default();
    store.get("old").record_success(1_000, 1);
    store.get("keep").record_success(1_000, 1);
    let active = HashSet::from(["keep".to_string()]);
    store.retain(&active);
    let map = store.lock();
    assert_eq!(map.len(), 1);
    assert!(map.contains_key("keep"));
}

#[test]
fn stats_store_bounds_distinct_keys() {
    let store = StatsStore::default();
    for index in 0..MAX_STATS_KEYS + 16 {
        let _ = store.get(&format!("provider-{index}"));
    }
    assert_eq!(store.lock().len(), MAX_STATS_KEYS);
}

#[test]
fn configured_resolver_prunes_stats_for_removed_providers() {
    let stats = Arc::new(StatsStore::default());
    let deps = || ResolverDeps {
        trust: Arc::new(UpstreamTrust::empty()),
        bootstrap: Arc::new(Bootstrap::new(Arc::new(DiscardBootstrapSink))),
        stats: Arc::clone(&stats),
        protector: ProtectorHandle::new(),
        outbound: None,
        system_dns: SystemDns::default(),
    };
    let first = DnsConfig::from_json(
        r#"{"mode":"single","providers":[{"id":"first","protocol":"PLAIN","server":"1.1.1.1:53"}]}"#,
    )
    .expect("first config");
    let resolver = Resolver::configured(&first, deps());
    assert_eq!(resolver.provider_count(), 1);
    stats.get("first").record_success(1_000, 1);
    let second = DnsConfig::from_json(
        r#"{"mode":"single","providers":[{"id":"second","protocol":"PLAIN","server":"8.8.8.8:53"}]}"#,
    )
    .expect("second config");
    let next = Resolver::configured(&second, deps());
    assert_eq!(next.provider_count(), 1);
    let map = stats.lock();
    assert_eq!(map.len(), 1);
    assert!(map.contains_key("second"));
    assert!(!map.contains_key("first"));
    assert_eq!(
        provider_stats_key(&second.providers[0]),
        "second".to_string()
    );
}
