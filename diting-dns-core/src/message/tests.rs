use super::*;

fn header(id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qd.to_be_bytes());
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&ns.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out
}

fn question(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn record(owner: &str, rrtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = question(owner, 0)[..question(owner, 0).len() - 4].to_vec();
    out.extend_from_slice(&rrtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = header(0x1234, 0x0100, 1, 0, 0, 0);
    out.extend_from_slice(&question(name, qtype));
    out
}

fn a_answer(name: &str, address: [u8; 4]) -> Vec<u8> {
    let mut out = header(0x1234, 0x8180, 1, 1, 0, 0);
    out.extend_from_slice(&question(name, TYPE_A));
    out.extend_from_slice(&record(name, TYPE_A, 60, &address));
    out
}

#[test]
fn query_info_lowercases_and_drops_the_trailing_dot() {
    let info = query_info(&query("Example.COM.", TYPE_A));
    assert_eq!(
        info,
        QueryInfo {
            name: "example.com".to_string(),
            qtype: TYPE_A,
            valid: true,
        }
    );
    let empty = header(1, 0, 0, 0, 0, 0);
    assert_eq!(query_info(&empty), QueryInfo::invalid());
    let mut response_bit = query("example.com.", TYPE_A);
    response_bit[2] |= 0x80;
    assert_eq!(query_info(&response_bit), QueryInfo::invalid());
}

#[test]
fn forged_section_counts_are_rejected_without_reserving_room() {
    let mut wire = header(0x1234, 0x0100, u16::MAX, u16::MAX, u16::MAX, u16::MAX);
    assert_eq!(query_info(&wire), QueryInfo::invalid());
    assert_eq!(
        validate(&wire, &wire).status,
        status::INVALID_QUERY_FLAGS,
        "a header-only message has no questions"
    );

    wire.push(0);
    assert_eq!(
        validate(&wire, &wire).status,
        status::INVALID_QUERY,
        "forged counts cannot be satisfied by a single root label"
    );
}

#[test]
fn validate_accepts_noerror_and_nxdomain_and_rejects_other_rcodes() {
    let q = query("example.com.", TYPE_A);
    assert_eq!(
        validate(&q, &a_answer("example.com.", [1, 2, 3, 4])),
        Validation {
            status: status::ACCEPTED,
            rcode: 0
        }
    );

    let mut nxdomain = a_answer("example.com.", [1, 2, 3, 4]);
    nxdomain[3] = 0x83;
    assert_eq!(
        validate(&q, &nxdomain),
        Validation {
            status: status::ACCEPTED,
            rcode: 0
        }
    );

    let mut servfail = a_answer("example.com.", [1, 2, 3, 4]);
    servfail[3] = 0x82;
    assert_eq!(
        validate(&q, &servfail),
        Validation {
            status: status::UPSTREAM_RCODE,
            rcode: 2
        }
    );

    let mut wrong_id = a_answer("example.com.", [1, 2, 3, 4]);
    wrong_id[0] = 0;
    assert_eq!(validate(&q, &wrong_id).status, status::TRANSACTION_MISMATCH);

    assert_eq!(
        validate(&q, &header(0x1234, 0x8183, 1, 0, 0, 0)).status,
        status::QUESTION_COUNT,
        "a header-only refusal has no question section"
    );
}

#[test]
fn validate_compares_the_question_section_case_insensitively() {
    let q = query("example.com.", TYPE_A);
    let mut reply = a_answer("EXAMPLE.COM.", [1, 2, 3, 4]);
    assert_eq!(validate(&q, &reply).status, status::ACCEPTED);
    reply = a_answer("other.example.", [1, 2, 3, 4]);
    assert_eq!(validate(&q, &reply).status, status::QUESTION_MISMATCH);
}

#[test]
fn extract_reports_addresses_ttls_and_the_null_block_verdict() {
    let mut wire = header(0x1234, 0x8180, 1, 2, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    wire.extend_from_slice(&record("example.com.", TYPE_A, 5, &[0, 0, 0, 0]));
    wire.extend_from_slice(&record("example.com.", TYPE_AAAA, 7, &[0u8; 16]));

    let extracted = extract(&wire).expect("valid answer");
    assert_eq!(extracted.rcode, 0);
    assert!(extracted.blocked);
    assert_eq!(extracted.resolved_ips, "0.0.0.0,::");
    assert_eq!(extracted.ips, vec!["0.0.0.0", "::"]);
    assert_eq!(extracted.question_name, "example.com.");
    assert_eq!(
        extracted.addresses,
        vec![
            AddressRecord {
                rrtype: TYPE_A_BYTE,
                ttl: 5,
                address: vec![0, 0, 0, 0],
            },
            AddressRecord {
                rrtype: TYPE_AAAA_BYTE,
                ttl: 7,
                address: vec![0u8; 16],
            },
        ]
    );
}

#[test]
fn extract_keeps_an_address_less_record_as_nil() {
    let mut wire = header(0x1234, 0x8180, 1, 1, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    wire.extend_from_slice(&record("example.com.", TYPE_A, 7, &[]));

    let extracted = extract(&wire).expect("noRdata is accepted");
    assert!(!extracted.blocked);
    assert_eq!(extracted.resolved_ips, "<nil>");
    assert_eq!(extracted.addresses[0].address, Vec::<u8>::new());
}

#[test]
fn extract_preserves_mixed_answer_order_and_skips_authority_and_additional() {
    let mut mapped = [0u8; 16];
    mapped[10..12].copy_from_slice(&[0xff, 0xff]);
    mapped[12..].copy_from_slice(&[1, 2, 3, 4]);
    let ipv6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let records: &[(u16, u32, &[u8])] = &[
        (TYPE_A, 11, &[1, 2, 3, 4]),
        (TYPE_AAAA, 12, &mapped),
        (TYPE_A, 13, &[]),
        (TYPE_AAAA, 14, &ipv6),
        (TYPE_AAAA, 15, &[]),
        (TYPE_A, 16, &[5, 6, 7, 8]),
    ];
    let mut wire = header(0x1234, 0x8180, 1, 5, 1, 1);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    for &(rrtype, ttl, address) in records {
        wire.extend_from_slice(&record("example.com.", rrtype, ttl, address));
    }
    wire.extend_from_slice(&record("example.com.", TYPE_A, 17, &[9, 9, 9, 9]));
    let extracted = extract(&wire).expect("valid mixed response");
    assert_eq!(extracted.question_name, "example.com.");
    assert_eq!(extracted.rcode, 0);
    assert!(!extracted.blocked);
    assert!(extracted.chain_targets.is_empty());
    assert_eq!(extracted.resolved_ips, "1.2.3.4,<nil>,2001:db8::1");
    assert_eq!(extracted.ips, ["1.2.3.4", "<nil>", "2001:db8::1"]);
    assert_eq!(
        extracted.addresses,
        records
            .iter()
            .take(5)
            .map(|&(rrtype, ttl, address)| {
                AddressRecord {
                    rrtype: rrtype as u8,
                    ttl,
                    address: address.to_vec(),
                }
            })
            .collect::<Vec<_>>()
    );
}

#[test]
fn extract_ignores_addresses_and_aliases_in_the_authority_section() {
    let mut wire = header(0x1234, 0x8180, 1, 1, 3, 1);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    wire.extend_from_slice(&record("example.com.", TYPE_A, 60, &[1, 2, 3, 4]));
    wire.extend_from_slice(&record("example.com.", TYPE_A, 30, &[0, 0, 0, 0]));
    wire.extend_from_slice(&record("example.com.", TYPE_AAAA, 30, &[0u8; 16]));
    wire.extend_from_slice(&record(
        "example.com.",
        TYPE_CNAME,
        30,
        &name_wire("blocked.example."),
    ));
    wire.extend_from_slice(&record("example.com.", TYPE_A, 30, &[5, 6, 7, 8]));

    let extracted = extract(&wire).expect("valid response");
    assert_eq!(extracted.resolved_ips, "1.2.3.4");
    assert_eq!(extracted.ips, ["1.2.3.4"]);
    assert!(!extracted.blocked);
    assert!(extracted.chain_targets.is_empty());
    assert_eq!(
        extracted.addresses,
        vec![AddressRecord {
            rrtype: TYPE_A_BYTE,
            ttl: 60,
            address: vec![1, 2, 3, 4],
        }]
    );
}

#[test]
fn extract_normalizes_chain_targets() {
    let mut cname = Vec::new();
    cname.extend_from_slice(
        &question("Tracker.Example.ORG.", 0)[..question("Tracker.Example.ORG.", 0).len() - 4],
    );
    let mut wire = header(0x1234, 0x8180, 1, 1, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    wire.extend_from_slice(&record("example.com.", TYPE_CNAME, 100, &cname));

    let extracted = extract(&wire).expect("valid answer");
    assert_eq!(
        extracted.chain_targets,
        vec![ChainTarget {
            domain: "tracker.example.org".to_string(),
            kind: ChainKind::Cname,
        }]
    );
}

fn name_wire(name: &str) -> Vec<u8> {
    let question = question(name, 0);
    question[..question.len() - 4].to_vec()
}

#[test]
fn extract_and_response_chain_normalize_chain_targets_identically() {
    let mut wire = header(0x1234, 0x8180, 1, 2, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    wire.extend_from_slice(&record(
        "example.com.",
        TYPE_CNAME,
        60,
        &name_wire("Bücher.Example."),
    ));
    wire.extend_from_slice(&record(
        "xn--bcher-kva.example.",
        TYPE_CNAME,
        60,
        &name_wire("Edge.Example."),
    ));

    let extracted = extract(&wire).expect("valid answer");
    assert_eq!(
        extracted.chain_targets,
        vec![
            ChainTarget {
                domain: "xn--bcher-kva.example".to_string(),
                kind: ChainKind::Cname,
            },
            ChainTarget {
                domain: "edge.example".to_string(),
                kind: ChainKind::Cname,
            },
        ]
    );
    let chain = diting_dns_wire::response_chain(&wire).expect("response chain");
    assert_eq!(extracted.chain_targets, chain.targets);
}

#[test]
fn extract_normalizes_svcb_targets() {
    let mut rdata = vec![0, 1];
    rdata.extend_from_slice(&name_wire("Svc.Example."));
    let mut wire = header(0x1234, 0x8180, 1, 1, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_HTTPS));
    wire.extend_from_slice(&record("example.com.", TYPE_HTTPS, 60, &rdata));

    let extracted = extract(&wire).expect("valid answer");
    assert_eq!(
        extracted.chain_targets,
        vec![ChainTarget {
            domain: "svc.example".to_string(),
            kind: ChainKind::Svcb,
        }]
    );
}

#[test]
fn extract_skips_non_hostname_chain_targets() {
    let mut wire = header(0x1234, 0x8180, 1, 1, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    wire.extend_from_slice(&record(
        "example.com.",
        TYPE_CNAME,
        60,
        &name_wire("a b.example."),
    ));

    let extracted = extract(&wire).expect("structurally valid answer");
    assert!(extracted.chain_targets.is_empty());
}

#[test]
fn extract_reads_the_edns_extended_rcode() {
    let mut opt = header(0, 0, 0, 0, 0, 0);
    opt.clear();
    opt.extend_from_slice(&[0u8]);
    opt.extend_from_slice(&TYPE_OPT.to_be_bytes());
    opt.extend_from_slice(&1232u16.to_be_bytes());
    opt.extend_from_slice(&0x0100_0000u32.to_be_bytes());
    opt.extend_from_slice(&0u16.to_be_bytes());

    let mut wire = header(0x1234, 0x8180, 1, 0, 0, 1);
    wire.extend_from_slice(&question("example.com.", TYPE_A));
    wire.extend_from_slice(&opt);

    assert_eq!(extract(&wire).expect("valid").rcode, 16);
    assert_eq!(validate(&query("example.com.", TYPE_A), &wire).rcode, 16);
}

#[test]
fn truncated_questions_are_rejected() {
    let mut truncated_query = header(0x1234, 0x0100, 1, 0, 0, 0);
    truncated_query.extend_from_slice(&question("example.com.", TYPE_A)[..14]);
    assert!(!query_info(&truncated_query).valid);
    assert!(query_infos(&truncated_query).is_empty());
    assert_eq!(
        validate(&truncated_query, &a_answer("example.com.", [1, 2, 3, 4])).status,
        status::INVALID_QUERY
    );

    let mut truncated_response = header(0x1234, 0x8180, 1, 0, 0, 0);
    truncated_response.extend_from_slice(&question("example.com.", TYPE_A)[..14]);
    assert!(extract(&truncated_response).is_none());
    assert_eq!(
        validate(&query("example.com.", TYPE_A), &truncated_response).status,
        status::INVALID_RESPONSE
    );
}

#[test]
fn trailing_bytes_after_the_declared_sections_are_rejected() {
    let mut trailing_query = query("example.com.", TYPE_A);
    trailing_query.extend_from_slice(&[0xde, 0xad]);
    assert!(!query_info(&trailing_query).valid);
    assert!(query_infos(&trailing_query).is_empty());
    assert_eq!(
        validate(&trailing_query, &a_answer("example.com.", [1, 2, 3, 4])).status,
        status::INVALID_QUERY
    );

    let mut trailing_response = a_answer("example.com.", [1, 2, 3, 4]);
    trailing_response.extend_from_slice(&[0xbe, 0xef]);
    assert_eq!(
        validate(&query("example.com.", TYPE_A), &trailing_response).status,
        status::INVALID_RESPONSE
    );
    assert!(extract(&trailing_response).is_none());
}

#[test]
fn declared_records_missing_from_the_wire_are_rejected() {
    let q = query("example.com.", TYPE_A);

    let mut missing_answer = header(0x1234, 0x8180, 1, 1, 0, 0);
    missing_answer.extend_from_slice(&question("example.com.", TYPE_A));
    assert_eq!(
        validate(&q, &missing_answer).status,
        status::INVALID_RESPONSE
    );
    assert!(extract(&missing_answer).is_none());

    let mut missing_authority = a_answer("example.com.", [1, 2, 3, 4]);
    missing_authority[8..10].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        validate(&q, &missing_authority).status,
        status::INVALID_RESPONSE
    );
    assert!(extract(&missing_authority).is_none());

    let mut missing_additional = a_answer("example.com.", [1, 2, 3, 4]);
    missing_additional[10..12].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        validate(&q, &missing_additional).status,
        status::INVALID_RESPONSE
    );
    assert!(extract(&missing_additional).is_none());

    let mut truncated_record = header(0x1234, 0x8180, 1, 1, 0, 0);
    truncated_record.extend_from_slice(&question("example.com.", TYPE_A));
    let full_record = record("example.com.", TYPE_A, 60, &[1, 2, 3, 4]);
    truncated_record.extend_from_slice(&full_record[..full_record.len() - 2]);
    assert_eq!(
        validate(&q, &truncated_record).status,
        status::INVALID_RESPONSE
    );
    assert!(extract(&truncated_record).is_none());

    let header_only_question = header(0x1234, 0x8180, 1, 0, 0, 0);
    assert_eq!(
        validate(&q, &header_only_question).status,
        status::QUESTION_COUNT
    );
    assert!(extract(&header_only_question).is_none());
}

#[test]
fn svcb_records_shorter_than_three_bytes_are_rejected() {
    let mut wire = header(0x1234, 0x8180, 1, 1, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_HTTPS));
    wire.extend_from_slice(&record("example.com.", TYPE_HTTPS, 60, &1u16.to_be_bytes()));
    assert!(extract(&wire).is_none());

    let mut wire = header(0x1234, 0x8180, 1, 1, 0, 0);
    wire.extend_from_slice(&question("example.com.", TYPE_HTTPS));
    wire.extend_from_slice(&record("example.com.", TYPE_HTTPS, 60, &[0, 1, 0]));
    let extracted = extract(&wire).expect("priority and root target");
    assert!(extracted.chain_targets.is_empty());
}
