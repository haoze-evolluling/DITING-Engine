use super::*;

#[test]
fn the_refusal_reasons_are_the_go_strings() {
    assert_eq!(
        refusal_reason(true, false),
        Some("client-certificate (mTLS) request")
    );
    assert_eq!(refusal_reason(false, true), Some("EV certificate"));
    assert_eq!(
        refusal_reason(true, true),
        Some("client-certificate (mTLS) request")
    );
    assert_eq!(refusal_reason(false, false), None);
}

#[test]
fn the_intercepted_ports_are_80_and_443() {
    assert_eq!(PORT_HTTP, 80);
    assert_eq!(PORT_HTTPS, 443);
}

#[test]
fn supported_alpn_is_claimed_by_the_http_session() {
    let enabled = vec![ALPN_H2.to_vec(), ALPN_HTTP1.to_vec()];
    assert_eq!(
        client_alpn_protocols(&hello_with_alpn(&[b"h2"]), &enabled),
        ClientAlpn::Supported(vec![ALPN_H2.to_vec()])
    );
    assert_eq!(
        client_alpn_protocols(&hello_with_alpn(&[b"h2", b"http/1.1"]), &enabled),
        ClientAlpn::Supported(enabled.clone())
    );
    assert_eq!(
        client_alpn_protocols(&hello_with_alpn(&[]), &enabled),
        ClientAlpn::Supported(vec![ALPN_HTTP1.to_vec()])
    );
    assert_eq!(
        client_alpn_protocols(&hello_with_alpn(&[b"acme/1"]), &enabled),
        ClientAlpn::Unsupported
    );
    let http1_only = vec![ALPN_HTTP1.to_vec()];
    assert_eq!(
        client_alpn_protocols(&hello_with_alpn(&[b"h2"]), &http1_only),
        ClientAlpn::Unsupported
    );
    assert_eq!(
        client_alpn_protocols(&hello_with_alpn(&[]), &http1_only),
        ClientAlpn::Supported(vec![ALPN_HTTP1.to_vec()])
    );
    let h2_only = vec![ALPN_H2.to_vec()];
    assert_eq!(
        client_alpn_protocols(&hello_with_alpn(&[]), &h2_only),
        ClientAlpn::Unsupported
    );
    assert_eq!(
        client_alpn_protocols(&[0x16, 3, 1, 0, 10], &enabled),
        ClientAlpn::Incomplete
    );
    assert_eq!(
        client_alpn_protocols(&[0x16, 3, 1, 0, 4, 0x02, 0, 0, 0], &enabled),
        ClientAlpn::Invalid
    );
}

fn hello_with_alpn(protocols: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for protocol in protocols {
        list.push(protocol.len() as u8);
        list.extend_from_slice(protocol);
    }
    let mut extension = Vec::new();
    if !protocols.is_empty() {
        extension.extend_from_slice(&[0, 16]);
        extension.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
        extension.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extension.extend_from_slice(&list);
    }
    let mut body = vec![1, 0, 0, 0, 3, 3];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    body.extend_from_slice(&(extension.len() as u16).to_be_bytes());
    body.extend_from_slice(&extension);
    let length = body.len() - 4;
    body[1] = (length >> 16) as u8;
    body[2] = (length >> 8) as u8;
    body[3] = length as u8;
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

#[tokio::test(start_paused = true)]
async fn a_split_http_request_waits_for_its_host_header() {
    use crate::tunnel::queue::Events;
    use tokio::sync::mpsc;

    let engine = Arc::new(Engine::new());
    let events = Arc::new(Events::new(8));
    let key = crate::netstack::TcpKey::new(
        "10.0.0.1:80".parse().expect("local"),
        "10.0.0.2:1234".parse().expect("remote"),
    );
    let (tx, rx) = mpsc::channel(8);
    let mut stream = ClientStream::new(
        Arc::clone(&engine),
        Arc::clone(&events),
        crate::tunnel::queue::FlowKey::new(key, 0),
        1000,
        rx,
    );
    tx.send(Inbound::Data(
        b"GET /ad.js HTTP/1.1\r\nHost: ads.example.com".to_vec(),
    ))
    .await
    .expect("send the split request");
    let peeked = stream.peek_http(std::time::Duration::from_secs(1)).await;
    assert_eq!(peeked, b"GET /ad.js HTTP/1.1\r\nHost: ads.example.com");

    // The completing blank line ends the wait without another timeout.
    tx.send(Inbound::Data(b"\r\n\r\n".to_vec()))
        .await
        .expect("send the terminator");
    let peeked = stream.peek_http(std::time::Duration::from_secs(1)).await;
    assert_eq!(
        diting_sniffer_core::classify(&peeked).candidates,
        vec!["ads.example.com"]
    );
}
