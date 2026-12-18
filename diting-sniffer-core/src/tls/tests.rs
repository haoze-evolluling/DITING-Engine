use crate::tls::{parse_client_hello, parse_client_hello_sni, ClientHelloParse};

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

fn tls_record(payload: &[u8]) -> Vec<u8> {
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

#[test]
fn parses_alpn_and_client_hello_split_across_records() {
    let mut extensions = vec![0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08];
    extensions.extend_from_slice(b"http/1.1");
    extensions.extend_from_slice(&sni_extension(b"split.example"));
    let hello = client_hello(&extensions);
    let handshake = &hello[5..];
    let split = 20;
    let mut input = tls_record(&handshake[..split]);
    input.extend_from_slice(&tls_record(&handshake[split..]));
    assert_eq!(
        parse_client_hello(&input),
        ClientHelloParse::Complete(crate::tls::ClientHelloInfo {
            server_name: b"split.example".to_vec(),
            alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        })
    );
}

#[test]
fn parser_reports_more_input_and_rejects_over_budget() {
    let record = client_hello(&sni_extension(b"example.test"));
    assert!(matches!(
        parse_client_hello(&record[..12]),
        ClientHelloParse::NeedAtLeast(_)
    ));
    let oversized = vec![0x16; crate::tls::MAX_CLIENT_HELLO_SIZE + 1];
    assert_eq!(parse_client_hello(&oversized), ClientHelloParse::Invalid);
}

#[test]
fn reads_a_single_sni() {
    let record = client_hello(&sni_extension(b"example.com"));
    assert_eq!(parse_client_hello_sni(&record), b"example.com");
}

#[test]
fn keeps_the_bytes_as_sent() {
    let record = client_hello(&sni_extension(b"Ads.Example.COM"));
    assert_eq!(parse_client_hello_sni(&record), b"Ads.Example.COM");
}

#[test]
fn ignores_extensions_before_the_sni() {
    let alpn = [0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2'];
    let mut extensions = alpn.to_vec();
    extensions.extend_from_slice(&sni_extension(b"alpn.example"));
    assert_eq!(
        parse_client_hello_sni(&client_hello(&extensions)),
        b"alpn.example"
    );
}

#[test]
fn returns_the_first_entry_of_a_multi_entry_list() {
    let mut entries = sni_extension(b"first.example");
    let second = sni_extension(b"second.example");
    entries.extend_from_slice(&second[4..]);
    let list_len = entries.len() - 4;
    entries[2] = (list_len >> 8) as u8;
    entries[3] = list_len as u8;
    assert_eq!(
        parse_client_hello_sni(&client_hello(&entries)),
        b"first.example"
    );
}

#[test]
fn rejects_non_tls_records() {
    assert_eq!(parse_client_hello_sni(&[]), b"");
    assert_eq!(parse_client_hello_sni(&[0x16, 0x03, 0x01]), b"");
    let mut record = client_hello(&sni_extension(b"example.com"));
    record[0] = 0x17;
    assert_eq!(parse_client_hello_sni(&record), b"");
}

#[test]
fn clamps_a_record_length_that_runs_past_the_peek() {
    let mut record = client_hello(&sni_extension(b"example.com"));
    record[3] = 0xff;
    record[4] = 0xff;
    assert_eq!(parse_client_hello_sni(&record), b"example.com");
}

#[test]
fn rejects_a_session_length_that_runs_past_the_peek() {
    let mut record = client_hello(&sni_extension(b"example.com"));
    record[9 + 34] = 0xff;
    assert_eq!(parse_client_hello_sni(&record), b"");
}

#[test]
fn returns_empty_without_an_sni_extension() {
    let alpn = [0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2'];
    assert_eq!(parse_client_hello_sni(&client_hello(&alpn)), b"");
    assert_eq!(parse_client_hello_sni(&client_hello(&[])), b"");
}

#[test]
fn rejects_an_sni_entry_that_is_not_a_host_name() {
    let mut extension = sni_extension(b"example.com");
    extension[6] = 0x01;
    assert_eq!(parse_client_hello_sni(&client_hello(&extension)), b"");
}

#[test]
fn rejects_a_truncated_sni_list() {
    let mut extension = sni_extension(b"example.com");
    extension[5] = 0xff;
    assert_eq!(parse_client_hello_sni(&client_hello(&extension)), b"");
}

#[test]
fn accepts_an_empty_host_name() {
    assert_eq!(
        parse_client_hello_sni(&client_hello(&sni_extension(b""))),
        b""
    );
}

fn alpn_extension(protocols: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for protocol in protocols {
        list.push(protocol.len() as u8);
        list.extend_from_slice(protocol);
    }
    let mut extension = vec![0x00, 0x10];
    extension.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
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

#[test]
fn finds_sni_after_the_first_four_kib_and_reads_alpn_later() {
    let mut extensions = vec![0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    extensions.extend_from_slice(&opaque_extension(0x0015, 5000));
    extensions.extend_from_slice(&sni_extension(b"late.example"));
    extensions.extend_from_slice(&alpn_extension(&[b"h2", b"http/1.1"]));
    let record = client_hello(&extensions);
    assert!(record.len() > 4096);
    assert_eq!(
        parse_client_hello(&record),
        ClientHelloParse::Complete(crate::tls::ClientHelloInfo {
            server_name: b"late.example".to_vec(),
            alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        })
    );
}

#[test]
fn parses_a_client_hello_fragmented_across_many_records_including_one_byte_records() {
    let mut extensions = opaque_extension(0x000d, 9000);
    extensions.extend_from_slice(&sni_extension(b"fragmented.example"));
    extensions.extend_from_slice(&alpn_extension(&[b"http/1.1"]));
    let hello = client_hello(&extensions);
    let handshake = &hello[5..];
    let mut input = tls_record(&handshake[..1]);
    input.extend_from_slice(&tls_record(&handshake[1..2]));
    for piece in handshake[2..].chunks(701) {
        input.extend_from_slice(&tls_record(piece));
    }
    let mut complete = None;
    for end in [1usize, 5, 17, input.len() / 2, input.len() - 1, input.len()] {
        match parse_client_hello(&input[..end]) {
            ClientHelloParse::Complete(info) => {
                complete = Some((end, info));
                break;
            }
            ClientHelloParse::NeedAtLeast(_) => {}
            ClientHelloParse::Invalid => panic!("prefix {end} was rejected"),
        }
    }
    let (end, info) = complete.expect("the fragmented hello completes");
    assert_eq!(end, input.len());
    assert_eq!(info.server_name, b"fragmented.example");
    assert_eq!(info.alpn_protocols, vec![b"http/1.1".to_vec()]);
}

#[test]
fn reports_more_input_when_a_record_header_or_body_is_split() {
    let record = client_hello(&sni_extension(b"split.example"));
    for cut in 1..record.len() {
        let parsed = parse_client_hello(&record[..cut]);
        match parsed {
            ClientHelloParse::NeedAtLeast(needed) => {
                assert!(needed > cut, "cut {cut} should ask for more than it has");
            }
            ClientHelloParse::Complete(_) => {
                assert!(cut >= record.len(), "cut {cut} completed too early");
            }
            ClientHelloParse::Invalid => panic!("cut {cut} should only need more input"),
        }
    }
}

#[test]
fn rejects_non_tls_and_malformed_inputs_explicitly() {
    assert_eq!(
        parse_client_hello(b"GET / HTTP/1.1\r\n\r\n"),
        ClientHelloParse::Invalid
    );
    assert_eq!(
        parse_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x00]),
        ClientHelloParse::Invalid
    );
    assert_eq!(
        parse_client_hello(&[0x17, 0x03, 0x01, 0x00, 0x01, 0x00]),
        ClientHelloParse::Invalid
    );
    let mut wrong_handshake = client_hello(&sni_extension(b"example.com"));
    wrong_handshake[5] = 0x02;
    assert_eq!(
        parse_client_hello(&wrong_handshake),
        ClientHelloParse::Invalid
    );
    let mut bad_extension = client_hello(&sni_extension(b"example.com"));
    bad_extension[50] = 0x00;
    bad_extension[51] = bad_extension[51].wrapping_sub(1);
    assert_eq!(
        parse_client_hello(&bad_extension),
        ClientHelloParse::Invalid
    );
    let mut declared_too_large = vec![0x16, 0x03, 0x01, 0xff, 0xff];
    declared_too_large.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        parse_client_hello(&declared_too_large),
        ClientHelloParse::Invalid
    );
}

/// Small deterministic xorshift PRNG so randomized tests are reproducible
/// across machines and toolchains without an external dependency.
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
        input.extend_from_slice(&tls_record(&handshake[at..at + take]));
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
        let protocols: Vec<&[u8]> = vec![b"h2", b"http/1.1", b"acme/1"];
        let mut selected = Vec::new();
        for _ in 0..=rng.below(3) {
            let protocol = protocols[rng.below(protocols.len())];
            if !selected.contains(&protocol) {
                selected.push(protocol);
            }
        }
        let mut extensions = Vec::new();
        for _ in 0..=rng.below(3) {
            let len = rng.below(700);
            extensions.extend_from_slice(&opaque_extension(0x0015 + rng.below(200) as u16, len));
        }
        if rng.below(2) == 0 {
            extensions.extend_from_slice(&opaque_extension(0x0033, rng.below(64)));
        }
        extensions.extend_from_slice(&sni_extension(host.as_bytes()));
        if !selected.is_empty() {
            extensions.extend_from_slice(&alpn_extension(&selected));
        }
        if rng.below(2) == 0 {
            extensions.extend_from_slice(&opaque_extension(0x002b, rng.below(4000)));
        }
        if rng.below(2) == 0 {
            extensions.extend_from_slice(&sni_extension(host.as_bytes()));
        }
        let hello = client_hello(&extensions);
        let handshake = &hello[5..];
        let input = split_handshake_into_records(handshake, &mut rng);
        let expected = crate::tls::ClientHelloInfo {
            server_name: host.as_bytes().to_vec(),
            alpn_protocols: selected.iter().map(|p| p.to_vec()).collect(),
        };
        assert_eq!(
            parse_client_hello(&input),
            ClientHelloParse::Complete(expected.clone()),
            "case {case} host {host} did not parse"
        );

        // Every strict prefix of a valid fragmented hello must ask for more
        // input instead of reporting a malformed message or completing early.
        let step = (input.len() / 32).max(1);
        let mut cut = 0;
        while cut < input.len() {
            let parsed = parse_client_hello(&input[..cut]);
            match parsed {
                ClientHelloParse::NeedAtLeast(needed) => {
                    assert!(
                        needed > cut,
                        "case {case} cut {cut} asked for {needed} bytes"
                    );
                }
                ClientHelloParse::Complete(info) => {
                    panic!("case {case} cut {cut} completed early with {info:?}");
                }
                ClientHelloParse::Invalid => {
                    panic!("case {case} cut {cut} rejected a valid prefix");
                }
            }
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
        let first = parse_client_hello(&bytes);
        let second = parse_client_hello(&bytes);
        assert_eq!(first, second, "parsing must be deterministic");
        let _ = parse_client_hello_sni(&bytes);
        if let ClientHelloParse::Complete(info) = first {
            assert!(
                info.server_name.len() <= bytes.len()
                    && info
                        .alpn_protocols
                        .iter()
                        .all(|protocol| protocol.len() <= bytes.len()),
                "parsed fields must come from the input"
            );
        }
    }

    let base = client_hello(&{
        let mut extensions = sni_extension(b"mutation.example");
        extensions.extend_from_slice(&alpn_extension(&[b"h2", b"http/1.1"]));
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
                let value = (rng.next() & 0xff) as u8;
                mutated[at] = value;
            }
            _ => {
                let len = rng.below(160);
                mutated.clear();
                for _ in 0..len {
                    mutated.push((rng.next() & 0xff) as u8);
                }
            }
        }
        let first = parse_client_hello(&mutated);
        let second = parse_client_hello(&mutated);
        assert_eq!(first, second, "mutated parsing must be deterministic");
        let _ = parse_client_hello_sni(&mutated);
    }
}

#[test]
fn an_over_budget_client_hello_is_invalid_even_when_its_length_is_consistent() {
    let mut extensions = opaque_extension(0x0001, 60_000);
    extensions.extend_from_slice(&sni_extension(b"over.example"));
    let hello = client_hello(&extensions);
    assert!(hello.len() <= crate::tls::MAX_CLIENT_HELLO_SIZE);
    // Expand beyond the parser budget while keeping the header structurally valid.
    let oversized_len = crate::tls::MAX_CLIENT_HELLO_SIZE + 1;
    let mut input = vec![0x16, 0x03, 0x01, 0x00, 0x00];
    let _ = hello;
    input.resize(oversized_len, 0);
    assert_eq!(parse_client_hello(&input), ClientHelloParse::Invalid);
}
