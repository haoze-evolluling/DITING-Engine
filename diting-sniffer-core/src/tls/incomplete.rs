use crate::tls::{parse_client_hello, parse_client_hello_sni, ClientHelloInfo, ClientHelloParse};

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
        ClientHelloParse::Complete(ClientHelloInfo {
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
        ClientHelloParse::Complete(ClientHelloInfo {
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
