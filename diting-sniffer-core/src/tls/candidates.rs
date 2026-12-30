use crate::tls::{
    is_ech_public_name, parse_tls_server_name, parse_tls_server_name_state,
    parse_tls_server_names_state, SniState,
};

fn client_hello(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![0x01, 0, 0, 0, 0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    let handshake_len = body.len() - 4;
    body[1] = (handshake_len >> 16) as u8;
    body[2] = (handshake_len >> 8) as u8;
    body[3] = handshake_len as u8;
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

fn hello_body(extensions: &[u8]) -> Vec<u8> {
    let record = client_hello(extensions);
    record[5..].to_vec()
}

fn sni_extension(host: &[u8]) -> Vec<u8> {
    let mut entry = vec![0x00];
    entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    entry.extend_from_slice(host);
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    let mut extension = vec![0x00, 0x00];
    extension.extend_from_slice(&(list.len() as u16).to_be_bytes());
    extension.extend_from_slice(&list);
    extension
}

fn two_entry_sni(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut entries = Vec::new();
    for host in [first, second] {
        entries.push(0x00);
        entries.extend_from_slice(&(host.len() as u16).to_be_bytes());
        entries.extend_from_slice(host);
    }
    let mut list = (entries.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entries);
    let mut extension = vec![0x00, 0x00];
    extension.extend_from_slice(&(list.len() as u16).to_be_bytes());
    extension.extend_from_slice(&list);
    extension
}

fn opaque_extension(kind: u16, len: usize) -> Vec<u8> {
    let mut extension = kind.to_be_bytes().to_vec();
    extension.extend_from_slice(&(len as u16).to_be_bytes());
    extension.resize(extension.len() + len, 0x5a);
    extension
}

fn record(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x16, 0x03, 0x01];
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn candidates_all(data: &[u8]) -> Vec<String> {
    let (candidates, _) = parse_tls_server_names_state(data);
    candidates.iter().map(str::to_owned).collect()
}

#[test]
fn tri_state_distinguishes_incomplete_from_no_sni() {
    let complete = client_hello(&sni_extension(b"example.test"));
    assert_eq!(
        parse_tls_server_name_state(&complete[..12]).1,
        SniState::NeedMore
    );
    let (name, state) = parse_tls_server_name_state(&complete);
    assert_eq!(state, SniState::Found);
    assert_eq!(name, "example.test");

    let without_sni = client_hello(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    assert_eq!(
        parse_tls_server_name_state(&without_sni),
        (String::new(), SniState::None)
    );
    // A split record header is "wait", not "not TLS".
    assert_eq!(
        parse_tls_server_name_state(&[0x16, 0x03, 0x01]).1,
        SniState::NeedMore
    );
}

#[test]
fn a_partial_client_hello_still_exposes_a_complete_sni() {
    let mut extensions = sni_extension(b"blocked.example");
    extensions.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
    let hello = client_hello(&extensions);
    for cut in (hello.len() - 7)..hello.len() {
        let (candidates, state) = parse_tls_server_names_state(&hello[..cut]);
        assert_eq!(state, SniState::NeedMore, "cut {cut}");
        assert_eq!(candidates.first, "blocked.example", "cut {cut}");
    }
    // A truncated SNI extension itself stays unjudged.
    let (candidates, state) = parse_tls_server_names_state(&hello[..hello.len() - 16]);
    assert_eq!(state, SniState::NeedMore);
    assert!(candidates.is_empty());
}

#[test]
fn normalizes_wildcards_ports_and_trailing_dots() {
    let cases: &[(&[u8], &str)] = &[
        (b"Ads.Example.COM.", "ads.example.com"),
        (b"*.example.test", "example.test"),
        (b"example.test:443", "example.test"),
        (b"*.example.test:8443", "example.test"),
    ];
    for (raw, expected) in cases {
        let (candidates, state) = parse_tls_server_names_state(&client_hello(&sni_extension(raw)));
        assert_eq!(state, SniState::Found, "{raw:?}");
        assert_eq!(candidates.first, *expected, "{raw:?}");
    }
}

#[test]
fn idn_names_are_converted_to_punycode() {
    let (candidates, state) =
        parse_tls_server_names_state(&client_hello(&sni_extension("bücher.example".as_bytes())));
    assert_eq!(state, SniState::Found);
    assert_eq!(candidates.first, "xn--bcher-kva.example");

    assert_eq!(
        candidates_all(&client_hello(&two_entry_sni(
            "例え.テスト".as_bytes(),
            b"ascii.example",
        ))),
        vec!["xn--r8jz45g.xn--zckzah", "ascii.example"]
    );
}

#[test]
fn every_distinct_server_name_is_a_candidate() {
    let input = client_hello(&two_entry_sni(b"first.example", b"second.example"));
    assert_eq!(
        candidates_all(&input),
        vec!["first.example", "second.example"]
    );

    // A duplicate SNI extension is illegal, but stacks disagree on
    // which name they route by; both must be judged.
    let mut extensions = sni_extension(b"allowed.example");
    extensions.extend_from_slice(&sni_extension(b"blocked.example"));
    assert_eq!(
        candidates_all(&client_hello(&extensions)),
        vec!["allowed.example", "blocked.example"]
    );

    // Duplicates are folded.
    let mut extensions = sni_extension(b"same.example");
    extensions.extend_from_slice(&sni_extension(b"same.example"));
    assert_eq!(
        candidates_all(&client_hello(&extensions)),
        vec!["same.example"]
    );
}

#[test]
fn candidate_count_is_capped() {
    let mut extensions = Vec::new();
    for index in 0..20 {
        extensions.extend_from_slice(&sni_extension(format!("h{index}.example").as_bytes()));
    }
    let candidates = candidates_all(&client_hello(&extensions));
    assert_eq!(candidates.len(), 8);
    assert_eq!(candidates[0], "h0.example");
}

#[test]
fn a_malformed_extension_tail_keeps_names_already_read() {
    let mut extensions = sni_extension(b"kept.example");
    // Extension claims 4 header bytes plus a body longer than the hello.
    extensions.extend_from_slice(&[0x00, 0x2b, 0xff, 0xff]);
    let (candidates, state) = parse_tls_server_names_state(&client_hello(&extensions));
    assert_eq!(candidates.first, "kept.example");
    assert_eq!(state, SniState::Found);
}

#[test]
fn an_overclaimed_extension_block_is_clamped() {
    let hello = client_hello(&sni_extension(b"clamped.example"));
    let mut body = hello[5..].to_vec();
    // Extension block length sits right after the fixed fields.
    let extension_len_at = 4 + 2 + 32 + 1 + 1 + 2 + 1 + 1;
    body[extension_len_at] = 0xff;
    body[extension_len_at + 1] = 0xff;
    let inflated = record(&body);
    let (name, state) = parse_tls_server_name_state(&inflated);
    assert_eq!(state, SniState::Found);
    assert_eq!(name, "clamped.example");
}

#[test]
fn ech_marks_the_candidates_as_outer_names() {
    for ech_type in [
        crate::tls::ECH_EXTENSION_TYPE,
        crate::tls::ECH_LEGACY_EXTENSION_TYPE,
    ] {
        let mut extensions = sni_extension(b"outer.example");
        extensions.extend_from_slice(&opaque_extension(ech_type, 8));
        let (candidates, state) = parse_tls_server_names_state(&client_hello(&extensions));
        assert_eq!(state, SniState::Ech, "extension {ech_type:#06x}");
        assert_eq!(candidates.first, "outer.example");
    }
    // ECH after server_name is still seen.
    let mut extensions = opaque_extension(0x002b, 4);
    extensions.extend_from_slice(&sni_extension(b"late-outer.example"));
    extensions.extend_from_slice(&opaque_extension(crate::tls::ECH_EXTENSION_TYPE, 4));
    assert_eq!(
        parse_tls_server_names_state(&client_hello(&extensions)).1,
        SniState::Ech
    );
}

#[test]
fn change_cipher_spec_between_fragments_is_skipped() {
    let extensions = {
        let mut extensions = sni_extension(b"ccs.example");
        extensions.extend_from_slice(&opaque_extension(0x000d, 300));
        extensions
    };
    let handshake = hello_body(&extensions);
    let split = handshake.len() / 2;
    let mut input = record(&handshake[..split]);
    input.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    input.extend_from_slice(&record(&handshake[split..]));
    let (name, state) = parse_tls_server_name_state(&input);
    assert_eq!(state, SniState::Found);
    assert_eq!(name, "ccs.example");
}

#[test]
fn a_second_client_hello_in_the_flight_contributes_candidates() {
    let first = client_hello(&sni_extension(b"first.example"));
    let second = client_hello(&sni_extension(b"second.example"));
    let mut input = first.clone();
    input.extend_from_slice(&second);
    assert_eq!(
        candidates_all(&input),
        vec!["first.example", "second.example"]
    );
    // ECH in the second hello downgrades the whole flight.
    let mut ech = vec![0x16, 0x03, 0x01];
    let body = hello_body(&{
        let mut extensions = sni_extension(b"second.example");
        extensions.extend_from_slice(&opaque_extension(crate::tls::ECH_EXTENSION_TYPE, 4));
        extensions
    });
    ech.extend_from_slice(&(body.len() as u16).to_be_bytes());
    ech.extend_from_slice(&body);
    input.extend_from_slice(&ech);
    assert_eq!(parse_tls_server_names_state(&input).1, SniState::Ech);
}

#[test]
fn parse_tls_server_name_only_returns_found_names() {
    assert_eq!(
        parse_tls_server_name(&client_hello(&sni_extension(b"found.example"))).as_deref(),
        Some("found.example")
    );
    let mut ech = sni_extension(b"outer.example");
    ech.extend_from_slice(&opaque_extension(crate::tls::ECH_EXTENSION_TYPE, 4));
    assert_eq!(parse_tls_server_name(&client_hello(&ech)), None);
}

#[test]
fn known_ech_public_names_cover_subdomains_only() {
    assert!(is_ech_public_name("cloudflare-ech.com"));
    assert!(is_ech_public_name("x.Cloudflare-ECH.com."));
    assert!(!is_ech_public_name("cloudflare-ech.com.evil.com"));
    assert!(!is_ech_public_name("notcloudflare-ech.com"));
}

#[test]
fn garbage_names_are_not_candidates() {
    for raw in [
        &b"bad name.example"[..],
        b"bad\x00name.example",
        b"a..b.example",
        b".leading.example",
    ] {
        let input = client_hello(&sni_extension(raw));
        let (candidates, state) = parse_tls_server_names_state(&input);
        assert!(candidates.is_empty(), "{raw:?}");
        assert_eq!(state, SniState::None, "{raw:?}");
    }
}

/// Small deterministic xorshift PRNG so randomized tests are
/// reproducible across machines and toolchains.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }
}

fn split_handshake_into_records(handshake: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut input = Vec::new();
    let mut at = 0;
    while at < handshake.len() {
        let remaining = handshake.len() - at;
        let take = match rng.below(4) {
            0 => 1,
            1 => 2,
            2 => remaining.min(1 + rng.below(97)),
            _ => remaining.min(1 + rng.below(1200)),
        };
        input.extend_from_slice(&record(&handshake[at..at + take]));
        at += take;
    }
    input
}

fn random_host(rng: &mut Rng, index: usize) -> String {
    let labels = ["a", "edge", "cdn", "api", "long-label-name", "x1"];
    let mut host = format!("{}-{index}", labels[rng.below(labels.len())]);
    for _ in 0..=rng.below(3) {
        host.push('.');
        host.push_str(labels[rng.below(labels.len())]);
    }
    host.push_str(".example.test");
    host
}

#[test]
fn randomized_fragmentation_and_truncation_never_panics_or_misparses() {
    let mut rng = Rng::new(0x5eed_c0de_2026_0001);
    for case in 0..64 {
        let host = random_host(&mut rng, case);
        let mut extensions = Vec::new();
        for _ in 0..=rng.below(3) {
            let len = rng.below(700);
            extensions.extend_from_slice(&opaque_extension(0x0015 + rng.below(200) as u16, len));
        }
        extensions.extend_from_slice(&sni_extension(host.as_bytes()));
        if rng.below(2) == 0 {
            extensions.extend_from_slice(&opaque_extension(0x002b, rng.below(4000)));
        }
        let handshake = hello_body(&extensions);
        let input = split_handshake_into_records(&handshake, &mut rng);
        let (candidates, state) = parse_tls_server_names_state(&input);
        assert_eq!(state, SniState::Found, "case {case} host {host}");
        assert_eq!(candidates.first, host, "case {case}");

        // Every strict prefix of a valid fragmented hello must ask for
        // more input instead of reporting a malformed message or
        // completing early.
        let step = (input.len() / 32).max(1);
        let mut cut = 0;
        while cut < input.len() {
            assert_eq!(
                parse_tls_server_names_state(&input[..cut]).1,
                SniState::NeedMore,
                "case {case} cut {cut} rejected or completed a valid prefix"
            );
            cut += step;
        }
    }
}

#[test]
fn randomized_bytes_and_mutations_never_panic() {
    let mut rng = Rng::new(0x5eed_c0de_2026_0002);
    for _ in 0..3000 {
        let len = rng.below(300);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push((rng.next() & 0xff) as u8);
        }
        let first = parse_tls_server_names_state(&bytes);
        assert_eq!(first, parse_tls_server_names_state(&bytes));
    }

    let base = client_hello(&{
        let mut extensions = sni_extension(b"mutation.example");
        extensions.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
        extensions
    });
    for _ in 0..2000 {
        let mut mutated = base.clone();
        match rng.below(5) {
            0 => {
                let cut = rng.below(mutated.len());
                mutated.truncate(cut);
            }
            1 => {
                for _ in 0..=rng.below(4) {
                    if mutated.is_empty() {
                        break;
                    }
                    let at = rng.below(mutated.len());
                    mutated[at] ^= (1 + rng.below(255)) as u8;
                }
            }
            2 => {
                let at = rng.below(mutated.len().max(1));
                let extra = rng.below(32);
                for _ in 0..extra {
                    mutated.insert(at.min(mutated.len()), (rng.next() & 0xff) as u8);
                }
            }
            3 => {
                let at = rng.below(mutated.len());
                mutated[at] = (rng.next() & 0xff) as u8;
            }
            _ => {
                let len = rng.below(160);
                mutated.clear();
                for _ in 0..len {
                    mutated.push((rng.next() & 0xff) as u8);
                }
            }
        }
        let first = parse_tls_server_names_state(&mutated);
        assert_eq!(first, parse_tls_server_names_state(&mutated));
        let _ = parse_tls_server_name(&mutated);
    }
}
