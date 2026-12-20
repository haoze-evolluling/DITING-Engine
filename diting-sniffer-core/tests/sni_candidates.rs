//! Corpus checks for the tolerant SNI parser: normalization, parser
//! differentials, ECH, and the JSONL fixture below.

use diting_sniffer_core::{is_ech_public_name, SniState};

fn extension(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = kind.to_be_bytes().to_vec();
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn sni_extension(host: &[u8]) -> Vec<u8> {
    let mut entry = vec![0x00];
    entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    entry.extend_from_slice(host);
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    extension(0x0000, &list)
}

fn hello(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![0x01, 0, 0, 0, 0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    let len = body.len() - 4;
    body[1] = (len >> 16) as u8;
    body[2] = (len >> 8) as u8;
    body[3] = len as u8;
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

fn candidates(record: &[u8]) -> Vec<String> {
    let (candidates, _) = diting_sniffer_core::parse_tls_server_names_state(record);
    candidates.iter().map(str::to_owned).collect()
}

#[test]
fn normalizes_mixed_case_wildcards_ports_and_idn() {
    let cases: &[(&[u8], &str)] = &[
        (b"Ads.Example.COM.", "ads.example.com"),
        (b"*.cdn.example.test", "cdn.example.test"),
        (b"cdn.example.test:443", "cdn.example.test"),
        ("例え.テスト".as_bytes(), "xn--r8jz45g.xn--zckzah"),
        ("bücher.example".as_bytes(), "xn--bcher-kva.example"),
        (b"under_score.example", "under_score.example"),
    ];
    for (raw, expected) in cases {
        let (name, state) =
            diting_sniffer_core::parse_tls_server_name_state(&hello(&sni_extension(raw)));
        assert_eq!(state, SniState::Found, "{raw:?}");
        assert_eq!(name, *expected, "{raw:?}");
    }
}

#[test]
fn duplicate_extensions_and_entries_are_all_candidates() {
    let mut extensions = sni_extension(b"allowed.example");
    extensions.extend_from_slice(&sni_extension(b"blocked.example"));
    assert_eq!(
        candidates(&hello(&extensions)),
        vec!["allowed.example", "blocked.example"]
    );

    let mut entries = Vec::new();
    for host in [&b"h0.example"[..], b"h1.example", b"h2.example"] {
        entries.push(0x00);
        entries.extend_from_slice(&(host.len() as u16).to_be_bytes());
        entries.extend_from_slice(host);
    }
    let mut list = (entries.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entries);
    assert_eq!(
        candidates(&hello(&extension(0x0000, &list))),
        vec!["h0.example", "h1.example", "h2.example"]
    );
}

#[test]
fn ech_is_reported_and_public_names_stay_recognizable() {
    let mut extensions = sni_extension(b"x.cloudflare-ech.com");
    extensions.extend_from_slice(&extension(
        diting_sniffer_core::ECH_EXTENSION_TYPE,
        &[0u8; 8],
    ));
    let (candidates, state) =
        diting_sniffer_core::parse_tls_server_names_state(&hello(&extensions));
    assert_eq!(state, SniState::Ech);
    let first = candidates.iter().next().unwrap_or_default();
    assert_eq!(first, "x.cloudflare-ech.com");
    assert!(diting_sniffer_core::is_ech_public_name(first));

    let legacy = extension(diting_sniffer_core::ECH_LEGACY_EXTENSION_TYPE, &[0u8; 4]);
    let mut extensions = sni_extension(b"real.example");
    extensions.extend_from_slice(&legacy);
    assert_eq!(
        diting_sniffer_core::parse_tls_server_names_state(&hello(&extensions)).1,
        SniState::Ech
    );
    assert!(!is_ech_public_name("real.example"));
}
