use super::*;
use crate::build::{MessageBuilder, RData, ResourceRecord, SvcParam, SvcbRData};
use crate::{CLASS_IN, TYPE_A, TYPE_HTTPS, TYPE_SVCB};

fn cname(owner: &str, target: &str) -> ResourceRecord {
    ResourceRecord::new(
        owner,
        TYPE_CNAME,
        CLASS_IN,
        60,
        RData::Cname(target.to_string()),
    )
}

fn dname(owner: &str, target: &str) -> ResourceRecord {
    ResourceRecord::new(
        owner,
        TYPE_DNAME,
        CLASS_IN,
        60,
        RData::Raw({
            let mut wire = Vec::new();
            assert!(crate::pack_name(target, &mut wire));
            wire
        }),
    )
}

fn https(owner: &str, target: &str, params: Vec<SvcParam>) -> ResourceRecord {
    let mut svcb = SvcbRData::new(1, target);
    svcb.params = params;
    ResourceRecord::new(owner, TYPE_HTTPS, CLASS_IN, 60, RData::Https(svcb))
}

fn svcb(owner: &str, target: &str, params: Vec<SvcParam>) -> ResourceRecord {
    let mut svcb = SvcbRData::new(1, target);
    svcb.params = params;
    ResourceRecord::new(owner, TYPE_SVCB, CLASS_IN, 60, RData::Svcb(svcb))
}

fn a(owner: &str, address: [u8; 4]) -> ResourceRecord {
    ResourceRecord::new(
        owner,
        TYPE_A,
        CLASS_IN,
        60,
        RData::A(std::net::Ipv4Addr::from(address)),
    )
}

fn reply(question: &str, qtype: u16, records: Vec<ResourceRecord>) -> Vec<u8> {
    let query = MessageBuilder::query(question, qtype, CLASS_IN)
        .finish()
        .expect("query");
    let mut builder = MessageBuilder::reply_to(&query).expect("reply");
    for record in records {
        builder = builder.push_answer(record);
    }
    builder.finish().expect("wire")
}

fn targets(chain: &ResponseChain) -> Vec<(&str, ChainKind)> {
    chain
        .targets
        .iter()
        .map(|target| (target.domain.as_str(), target.kind))
        .collect()
}

/// ECHConfigList with one ECHConfig (version, public name). Layout:
/// list_len(2) + version(2) len(2) + config_id(1) kem_id(2)
/// public_key(len16) cipher_suites(len16) maximum_name_length(1)
/// public_name(len8).
fn ech_config(version: u16, public_name: &str) -> Vec<u8> {
    let mut config = vec![0x00];
    config.extend_from_slice(&0x0020u16.to_be_bytes());
    config.extend_from_slice(&3u16.to_be_bytes());
    config.extend_from_slice(&[1, 2, 3]);
    config.extend_from_slice(&8u16.to_be_bytes());
    config.extend_from_slice(&[0x13, 0x01, 0x00, 0x02, 0xab, 0xcd, 0xef, 0x01]);
    config.push(0);
    config.push(public_name.len() as u8);
    config.extend_from_slice(public_name.as_bytes());
    config.extend_from_slice(&0u16.to_be_bytes());

    let mut entry = version.to_be_bytes().to_vec();
    entry.extend_from_slice(&(config.len() as u16).to_be_bytes());
    entry.extend_from_slice(&config);
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    list
}

#[test]
fn reachable_cname_chains_are_judged_in_order() {
    let wire = reply(
        "www.example.com.",
        TYPE_A,
        vec![
            cname("www.example.com.", "edge.example.net."),
            cname("edge.example.net.", "cdn.example.org."),
            a("cdn.example.org.", [203, 0, 113, 7]),
        ],
    );
    let chain = response_chain(&wire).expect("chain");
    assert_eq!(
        targets(&chain),
        vec![
            ("edge.example.net", ChainKind::Cname),
            ("cdn.example.org", ChainKind::Cname),
        ]
    );
    assert_eq!(chain.addrs, vec!["203.0.113.7"]);
    assert_eq!(chain.qnames, vec!["www.example.com"]);
    assert!(chain.complete);
}

#[test]
fn records_under_an_unrelated_owner_neither_block_nor_are_learned() {
    let wire = reply(
        "www.example.com.",
        TYPE_A,
        vec![
            cname("unrelated.example.", "tracker.example."),
            a("unrelated.example.", [198, 51, 100, 9]),
            a("www.example.com.", [198, 51, 100, 1]),
        ],
    );
    let chain = response_chain(&wire).expect("chain");
    assert!(chain.targets.is_empty(), "{:?}", chain.targets);
    assert_eq!(chain.addrs, vec!["198.51.100.1"]);
}

#[test]
fn dname_rewrites_the_queried_suffix() {
    let wire = reply(
        "a.b.example.",
        TYPE_A,
        vec![
            dname("b.example.", "c.net."),
            a("a.c.net.", [192, 0, 2, 5]),
            a("other.c.net.", [192, 0, 2, 6]),
        ],
    );
    let chain = response_chain(&wire).expect("chain");
    assert_eq!(targets(&chain), vec![("c.net", ChainKind::Cname)]);
    assert_eq!(
        chain.addrs,
        vec!["192.0.2.5"],
        "only the rewritten name is reachable"
    );
}

#[test]
fn dname_rewrites_every_reachable_name_with_the_suffix() {
    let targets = vec![AliasTarget {
        owner: "b.example".to_string(),
        name: "c.net".to_string(),
        kind: ChainKind::Cname,
        dname: true,
    }];
    let reachable = reachable_set(
        &["a.b.example".to_string(), "d.b.example".to_string()],
        &targets,
    );
    assert!(reachable.contains("a.c.net"));
    assert!(reachable.contains("d.c.net"));
    assert!(reachable.contains("c.net"));
    assert!(!reachable.contains("other.c.net"));
}

#[test]
fn self_referential_dname_rewrites_are_bounded() {
    let targets = vec![AliasTarget {
        owner: "b.example".to_string(),
        name: "x.b.example".to_string(),
        kind: ChainKind::Cname,
        dname: true,
    }];
    let reachable = reachable_set(&["a.b.example".to_string()], &targets);
    assert!(reachable.len() <= MAX_REACHABLE);
    assert!(reachable.contains("a.b.example"));
    assert!(reachable.contains("x.b.example"));
}

#[test]
fn svcb_targetnames_and_hints_follow_reachability() {
    let hints = SvcParam::ipv4hint(&["192.0.2.44".parse().expect("address")]);
    let wire = reply(
        "service.example.",
        TYPE_HTTPS,
        vec![
            https("service.example.", "svc.example.", vec![hints.clone()]),
            https("other.example.", "evil.example.", vec![hints]),
        ],
    );
    let chain = response_chain(&wire).expect("chain");
    assert_eq!(targets(&chain), vec![("svc.example", ChainKind::Svcb)]);
    assert_eq!(chain.addrs, vec!["192.0.2.44"]);
}

#[test]
fn svcb_targetname_dot_means_the_owner() {
    let wire = reply(
        "service.example.",
        TYPE_SVCB,
        vec![svcb("service.example.", ".", Vec::new())],
    );
    let chain = response_chain(&wire).expect("chain");
    assert_eq!(targets(&chain), vec![("service.example", ChainKind::Svcb)]);
}

#[test]
fn ech_public_names_are_extracted_but_known_outer_names_are_dropped() {
    let real = ech_config(0xfe0d, "hidden.example");
    let outer = ech_config(0xfe0d, "cloudflare-ech.com");
    let wire = reply(
        "service.example.",
        TYPE_HTTPS,
        vec![
            https(
                "service.example.",
                ".",
                vec![SvcParam::new(SVCB_KEY_ECH, real)],
            ),
            https(
                "outer.example.",
                "outer.example.",
                vec![SvcParam::new(SVCB_KEY_ECH, outer)],
            ),
        ],
    );
    let chain = response_chain(&wire).expect("chain");
    assert_eq!(
        targets(&chain),
        vec![
            // TargetName "." is the owner itself, which is the name
            // already judged as the QNAME.
            ("service.example", ChainKind::Svcb),
            ("hidden.example", ChainKind::Svcb),
        ]
    );
}

#[test]
fn a_bad_record_is_skipped_and_the_rest_is_still_judged() {
    let wire = reply(
        "www.example.com.",
        TYPE_A,
        vec![
            cname("www.example.com.", "edge.example.net."),
            // A record parked under a name that is not a hostname;
            // the CNAME after it must still be judged.
            a("bad host.example.", [203, 0, 113, 9]),
            cname("edge.example.net.", "cdn.example.org."),
        ],
    );
    // `bad host.example.` carries a space inside a label, so its owner
    // is not a hostname; the record must be skipped, not fail the scan.
    let chain = response_chain(&wire).expect("chain");
    assert!(!chain.complete);
    assert_eq!(
        targets(&chain),
        vec![
            ("edge.example.net", ChainKind::Cname),
            ("cdn.example.org", ChainKind::Cname),
        ]
    );
}

#[test]
fn a_query_is_not_a_response_and_an_unlocatable_tail_keeps_collected_results() {
    let query = MessageBuilder::query("www.example.com.", TYPE_A, CLASS_IN)
        .finish()
        .expect("query");
    assert_eq!(response_chain(&query), None);

    let mut wire = reply(
        "www.example.com.",
        TYPE_A,
        vec![cname("www.example.com.", "edge.example.net.")],
    );
    // Announce a second answer that is not there: the scan stops but
    // the CNAME collected before it survives.
    wire[6..8].copy_from_slice(&2u16.to_be_bytes());
    let chain = response_chain(&wire).expect("partial chain");
    assert!(!chain.complete);
    assert_eq!(
        targets(&chain),
        vec![("edge.example.net", ChainKind::Cname)]
    );
}

#[test]
fn ech_public_names_tolerate_bad_entries_and_clamp_the_list() {
    assert!(ech_public_names(&[]).is_empty());
    assert!(ech_public_names(&[0, 2, 0xfe, 0x0d]).is_empty());

    let mut list = ech_config(0xfe0d, "hidden.example");
    list[0..2].copy_from_slice(&99u16.to_be_bytes()); // list_len overruns
    assert_eq!(ech_public_names(&list), vec!["hidden.example"]);

    let mut draft = ech_config(0xfe01, "old.example");
    draft[4..6].copy_from_slice(&0xfe01u16.to_be_bytes());
    assert_eq!(ech_public_names(&draft), vec!["old.example"]);
}
