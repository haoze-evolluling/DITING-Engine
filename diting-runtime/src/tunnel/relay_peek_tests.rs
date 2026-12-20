use super::*;

fn client_hello(host: &[u8]) -> Vec<u8> {
    let mut entry = vec![0x00];
    entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    entry.extend_from_slice(host);
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    let mut extension = vec![0x00, 0x00];
    extension.extend_from_slice(&(list.len() as u16).to_be_bytes());
    extension.extend_from_slice(&list);
    let mut body = vec![0x01, 0, 0, 0, 0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(extension.len() as u16).to_be_bytes());
    body.extend_from_slice(&extension);
    let handshake_len = body.len() - 4;
    body[1] = (handshake_len >> 16) as u8;
    body[2] = (handshake_len >> 8) as u8;
    body[3] = handshake_len as u8;
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(body.len() as u16).to_be_bytes());
    record.extend_from_slice(&body);
    record
}

#[tokio::test]
async fn a_split_client_hello_is_waited_for_and_judged_as_one() {
    let record = client_hello(b"split.example");
    let cut = 20;
    let (sender, mut inbound) = mpsc::channel(4);
    sender
        .try_send(Inbound::Data(record[..cut].to_vec()))
        .unwrap();
    sender
        .try_send(Inbound::Data(record[cut..].to_vec()))
        .unwrap();
    let (peeked, eof) = peek_client(&mut inbound, Duration::from_secs(1)).await;
    assert!(!eof);
    assert_eq!(peeked, record);
    assert_eq!(sniff_hosts(&peeked), vec!["split.example"]);
}

#[tokio::test]
async fn every_server_name_candidate_is_returned() {
    let record = client_hello(b"first.example");
    let mut with_two = record.clone();
    let second = client_hello(b"second.example");
    // Append a second hello in the same flight.
    with_two.extend_from_slice(&second);
    assert_eq!(
        sniff_hosts(&with_two),
        vec!["first.example", "second.example"]
    );
}
use std::future::Future;
use std::task::{Context, Poll, Waker};

async fn original_peek(
    inbound: &mut mpsc::Receiver<Inbound>,
    timeout: Duration,
) -> (Vec<u8>, bool) {
    let mut peeked = Vec::new();
    match tokio::time::timeout(timeout, inbound.recv()).await {
        Ok(Some(Inbound::Data(data))) => peeked.extend_from_slice(&data),
        Ok(Some(Inbound::Eof)) | Ok(None) => return (peeked, true),
        Err(_) => return (peeked, false),
    }
    while peeked.len() < HOST_PEEK_SIZE {
        match inbound.try_recv() {
            Ok(Inbound::Data(data)) => peeked.extend_from_slice(&data),
            Ok(Inbound::Eof) => return (peeked, true),
            Err(_) => break,
        }
    }
    (peeked, false)
}

fn remaining(inbound: &mut mpsc::Receiver<Inbound>) -> Vec<Option<Vec<u8>>> {
    let mut rest = Vec::new();
    while let Ok(item) = inbound.try_recv() {
        rest.push(match item {
            Inbound::Data(data) => Some(data),
            Inbound::Eof => None,
        });
    }
    rest
}

#[tokio::test]
async fn first_chunk_keeps_its_buffer_instead_of_copying() {
    for length in [1, 4095, 4096, 4097, 8192] {
        let (sender, mut inbound) = mpsc::channel(4);
        let data = vec![17; length];
        let ptr = data.as_ptr();
        let capacity = data.capacity();
        sender.try_send(Inbound::Data(data)).unwrap();
        let (peeked, eof) = peek_client(&mut inbound, Duration::from_secs(1)).await;
        assert_eq!(peeked.as_ptr(), ptr);
        assert_eq!(peeked.capacity(), capacity);
        assert_eq!(peeked, vec![17; length]);
        assert!(!eof);
        assert!(remaining(&mut inbound).is_empty());
    }
}

#[tokio::test]
async fn chunk_boundaries_eof_and_remaining_input_match_the_original() {
    for first in [0, 1, 4095, 4096, 4097] {
        for second in [0, 1, 4096] {
            for eof in [false, true] {
                for closed in [false, true] {
                    let (sender, mut actual) = mpsc::channel(8);
                    let (reference_sender, mut reference) = mpsc::channel(8);
                    for (index, length) in [first, second, 3].into_iter().enumerate() {
                        sender
                            .try_send(Inbound::Data(vec![index as u8; length]))
                            .unwrap();
                        reference_sender
                            .try_send(Inbound::Data(vec![index as u8; length]))
                            .unwrap();
                    }
                    if eof {
                        sender.try_send(Inbound::Eof).unwrap();
                        reference_sender.try_send(Inbound::Eof).unwrap();
                    }
                    let senders = (sender, reference_sender);
                    let _open_senders = if closed {
                        drop(senders);
                        None
                    } else {
                        Some(senders)
                    };
                    assert_eq!(
                        peek_client(&mut actual, Duration::from_secs(1)).await,
                        original_peek(&mut reference, Duration::from_secs(1)).await
                    );
                    assert_eq!(remaining(&mut actual), remaining(&mut reference));
                }
            }
        }
    }
}

#[tokio::test]
async fn pending_timeout_and_initial_eof_keep_the_original_results() {
    let (sender, mut actual) = mpsc::channel(4);
    let (reference_sender, mut reference) = mpsc::channel(4);
    assert_eq!(
        peek_client(&mut actual, Duration::ZERO).await,
        original_peek(&mut reference, Duration::ZERO).await
    );
    assert_eq!(remaining(&mut actual), remaining(&mut reference));

    let mut pending = Box::pin(peek_client(&mut actual, Duration::from_secs(1)));
    assert!(matches!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
    let request = b"GET / HTTP/1.1\r\nHost: EXAMPLE.TEST\r\n\r\n".to_vec();
    sender.try_send(Inbound::Data(request.clone())).unwrap();
    reference_sender.try_send(Inbound::Data(request)).unwrap();
    let result = pending.await;
    assert_eq!(
        result,
        original_peek(&mut reference, Duration::from_secs(1)).await
    );
    assert_eq!(sniff_hosts(&result.0), vec!["example.test"]);

    sender.try_send(Inbound::Eof).unwrap();
    reference_sender.try_send(Inbound::Eof).unwrap();
    assert_eq!(
        peek_client(&mut actual, Duration::from_secs(1)).await,
        (Vec::new(), true)
    );
    assert_eq!(
        original_peek(&mut reference, Duration::from_secs(1)).await,
        (Vec::new(), true)
    );
    drop(sender);
    drop(reference_sender);
    assert_eq!(
        peek_client(&mut actual, Duration::from_secs(1)).await,
        (Vec::new(), true)
    );
    assert_eq!(
        original_peek(&mut reference, Duration::from_secs(1)).await,
        (Vec::new(), true)
    );
}
