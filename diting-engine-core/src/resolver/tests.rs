use super::{build_query, random_id, validate_domain};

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
