use super::*;
use std::sync::Arc;
use std::time::Duration;

use crate::netstack::TcpKey;
use crate::tunnel::dnsflow::{serve_tcp, Inbound};
use crate::tunnel::gate::FlowContext;
use crate::tunnel::queue::{Event, Events, FlowKey};

fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 2);
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Byte-at-a-time model of the framing rules: zero-length frames are
/// skipped, over-cap frames are skipped by byte count, incomplete
/// frames wait. Used to check the borrowing parser at every split.
#[derive(Default)]
struct Reference {
    buffer: Vec<u8>,
    skip: usize,
}

impl Reference {
    fn push(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        let mut consumed = 0usize;
        let mut out = Vec::new();
        loop {
            if self.skip > 0 {
                let available = self.buffer.len() - consumed;
                if available == 0 {
                    break;
                }
                let take = self.skip.min(available);
                consumed += take;
                self.skip -= take;
                if self.skip > 0 {
                    break;
                }
            }
            let remaining = &self.buffer[consumed..];
            if remaining.len() < 2 {
                break;
            }
            let length = usize::from(u16::from_be_bytes([remaining[0], remaining[1]]));
            if length == 0 {
                consumed += 2;
                continue;
            }
            if length > MAX_FRAME {
                let total = 2 + length;
                let now = total.min(remaining.len());
                consumed += now;
                self.skip = total - now;
                continue;
            }
            if remaining.len() < 2 + length {
                break;
            }
            out.push(remaining[2..2 + length].to_vec());
            consumed += 2 + length;
        }
        self.buffer.drain(..consumed);
        out
    }

    fn rest(&self) -> &[u8] {
        &self.buffer
    }
}

fn read_batch(buffer: &mut Vec<u8>, skip: &mut usize) -> (Vec<Vec<u8>>, bool) {
    let mut frames = Frames::new(buffer, skip);
    let mut out = Vec::new();
    while let Some(frame) = frames.next() {
        out.push(frame.to_vec());
    }
    let full = frames.batch_full();
    (out, full)
}

fn drain_all(buffer: &mut Vec<u8>, skip: &mut usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let (mut batch, full) = read_batch(buffer, skip);
        let empty = batch.is_empty();
        out.append(&mut batch);
        if !full && empty {
            return out;
        }
    }
}

#[test]
fn a_frame_is_taken_only_when_it_is_complete() {
    let mut buffer = framed(b"abc");
    let partial = buffer.split_off(3);
    let mut skip = 0;
    assert_eq!(take_frame(&mut buffer, &mut skip), None);
    buffer.extend_from_slice(&partial);
    assert_eq!(take_frame(&mut buffer, &mut skip), Some(b"abc".to_vec()));
    assert!(buffer.is_empty());
    assert_eq!(skip, 0);
}

#[test]
fn multiple_zero_length_and_trailing_partial_frames_are_framed() {
    let mut buffer = vec![0, 0];
    buffer.extend(framed(b"one"));
    buffer.extend(framed(b"two"));
    buffer.extend([0, 0]);
    let mut skip = 0;
    assert_eq!(take_frame(&mut buffer, &mut skip), Some(b"one".to_vec()));
    assert_eq!(take_frame(&mut buffer, &mut skip), Some(b"two".to_vec()));
    assert_eq!(take_frame(&mut buffer, &mut skip), None);
    assert!(buffer.is_empty());
}

#[test]
fn an_oversized_frame_is_skipped_across_batches_and_the_next_frame_still_judged() {
    let oversized_len = MAX_FRAME + 1;
    let mut buffer = framed(b"valid");
    buffer.extend((oversized_len as u16).to_be_bytes());
    buffer.extend(vec![9u8; 100]);
    let mut skip = 0;
    let (frames, full) = read_batch(&mut buffer, &mut skip);
    assert!(!full);
    assert_eq!(frames, vec![b"valid".to_vec()]);
    assert_eq!(skip, oversized_len - 100, "owes the rest of the frame");
    assert!(buffer.is_empty());

    // Feed the rest of the oversized frame, then a real frame: the
    // skip ends exactly where the next length prefix begins.
    buffer.extend(vec![7u8; oversized_len - 100]);
    buffer.extend(framed(b"after"));
    let (frames, _) = read_batch(&mut buffer, &mut skip);
    assert_eq!(frames, vec![b"after".to_vec()]);
    assert_eq!(skip, 0);
    assert!(buffer.is_empty());
}

#[test]
fn a_fully_received_oversized_frame_does_not_stall_the_batch() {
    let mut buffer = (MAX_FRAME as u16 + 1).to_be_bytes().to_vec();
    buffer.extend(vec![1u8; MAX_FRAME + 1]);
    buffer.extend(framed(b"after"));
    let mut skip = 0;
    let (frames, _) = read_batch(&mut buffer, &mut skip);
    assert_eq!(frames, vec![b"after".to_vec()]);
    assert!(buffer.is_empty());
    assert_eq!(skip, 0);
}

#[test]
fn the_batch_cap_keeps_the_rest_for_another_pass() {
    let mut wire = Vec::new();
    for index in 0..(MAX_BATCH_FRAMES + 3) {
        wire.extend(framed(format!("f{index}").as_bytes()));
    }
    let mut buffer = wire;
    let mut skip = 0;
    let (first, full) = read_batch(&mut buffer, &mut skip);
    assert!(full);
    assert_eq!(first.len(), MAX_BATCH_FRAMES);
    let rest = drain_all(&mut buffer, &mut skip);
    assert_eq!(rest.len(), 3);
    assert_eq!(rest[0], b"f16".to_vec());
    assert!(buffer.is_empty());
}

#[test]
fn resetting_the_batch_continues_the_same_buffer_in_order() {
    let mut wire = Vec::new();
    for index in 0..(MAX_BATCH_FRAMES + 3) {
        wire.extend(framed(format!("f{index}").as_bytes()));
    }
    let mut buffer = wire;
    let mut skip = 0;
    let mut frames = Frames::new(&mut buffer, &mut skip);
    let mut names = Vec::new();
    loop {
        while let Some(frame) = frames.next() {
            names.push(String::from_utf8(frame.to_vec()).expect("ascii"));
        }
        if !frames.batch_full() {
            break;
        }
        frames.reset_batch();
    }
    drop(frames);
    assert_eq!(names.len(), MAX_BATCH_FRAMES + 3);
    assert_eq!(names[0], "f0");
    assert_eq!(names[MAX_BATCH_FRAMES], format!("f{MAX_BATCH_FRAMES}"));
    assert!(buffer.is_empty());
}

#[test]
fn the_parser_matches_the_byte_model_at_every_chunk_boundary() {
    let mut wire = vec![0, 0, 0, 0];
    wire.extend(framed(b"one"));
    wire.extend(framed(b"two"));
    wire.extend([0, 0]);
    wire.extend(framed(&vec![7; MAX_FRAME]));
    wire.extend(framed(b"last"));
    wire.extend((MAX_FRAME as u16 + 1).to_be_bytes());
    wire.extend(vec![3u8; 40]);
    wire.extend(framed(b"after-oversized"));
    wire.extend([0, 3, b'x']);
    for split in 0..=wire.len() {
        let mut actual = Vec::new();
        let mut skip = 0;
        let mut model = Reference::default();
        for chunk in [&wire[..split], &wire[split..]] {
            actual.extend_from_slice(chunk);
            let expected = model.push(chunk);
            assert_eq!(drain_all(&mut actual, &mut skip), expected, "split {split}");
            assert_eq!(actual, model.rest(), "split {split}");
            assert_eq!(skip, model.skip, "split {split}");
        }
    }
}

#[test]
fn byte_by_byte_input_never_loses_a_frame() {
    let mut wire = Vec::new();
    for index in 0..24u8 {
        wire.extend(framed(&[index; 33]));
    }
    wire.extend((MAX_FRAME as u16 + 1).to_be_bytes());
    wire.extend(vec![0u8; 700]);
    wire.extend(framed(b"tail"));
    let mut actual = Vec::new();
    let mut skip = 0;
    let mut model = Reference::default();
    let mut got = Vec::new();
    let mut expected = Vec::new();
    for byte in &wire {
        actual.push(*byte);
        got.extend(drain_all(&mut actual, &mut skip));
        expected.extend(model.push(std::slice::from_ref(byte)));
    }
    assert_eq!(got, expected);
    // The trailing frame is swallowed by the declared 16385-byte frame
    // that never delivered its body: the stream is malformed, and the
    // parser must not resynchronise inside the skipped span.
    assert_eq!(got.len(), 24);
    assert_eq!(actual, model.rest());
    assert_eq!(skip, model.skip);
    assert!(skip > 0);
}

#[test]
fn random_corrupt_streams_do_not_panic_and_stay_bounded() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..300 {
        let mut actual = Vec::new();
        let mut skip = 0;
        let mut model = Reference::default();
        let mut got = Vec::new();
        let mut expected = Vec::new();
        for _ in 0..12 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let len = (seed % 48) as usize;
            let chunk: Vec<u8> = (0..len).map(|index| (seed >> index) as u8).collect();
            if len >= 2 && seed & 0x8000_0000 != 0 {
                // Bias chunks toward plausible 16-bit lengths.
                let mut chunk = chunk;
                chunk[0] = (seed >> 8) as u8 & 0x3f;
                chunk[1] = seed as u8;
                actual.extend_from_slice(&chunk);
                expected.extend(model.push(&chunk));
            } else {
                actual.extend_from_slice(&chunk);
                expected.extend(model.push(&chunk));
            }
            got.extend(drain_all(&mut actual, &mut skip));
            assert!(actual.len() <= MAX_FRAME + 2, "buffer bounded");
        }
        assert_eq!(got, expected, "seed path");
        assert_eq!(actual, model.rest());
        assert_eq!(skip, model.skip);
    }
}

async fn next_write(events: &Events) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(Event::Write(_, bytes, None)) = events.pop(Duration::ZERO) {
                return bytes;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("DNS response should be queued")
}

#[tokio::test]
async fn tcp_serves_batched_frames_and_keeps_a_truncated_tail_across_awaits() {
    let engine = Arc::new(crate::engine::Engine::new());
    let events = Arc::new(Events::new(8));
    let key = TcpKey::new(
        "127.0.0.1:53".parse().expect("local endpoint"),
        "127.0.0.1:53000".parse().expect("peer endpoint"),
    );
    let context = FlowContext {
        uid: 1,
        app: "test.app".to_string(),
    };
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    let task = tokio::spawn(serve_tcp(
        Arc::clone(&engine),
        Arc::clone(&events),
        FlowKey::new(key, 0),
        receiver,
        context,
    ));

    let mut first = crate::resolver::build_query("local.pwhs.app", 1).expect("query");
    first[..2].copy_from_slice(&0x1234u16.to_be_bytes());
    let mut second = crate::resolver::build_query("local.pwhs.app", 1).expect("query");
    second[..2].copy_from_slice(&0x5678u16.to_be_bytes());
    let mut third = crate::resolver::build_query("local.pwhs.app", 1).expect("query");
    third[..2].copy_from_slice(&0x9abcu16.to_be_bytes());

    let second_wire = framed(&second);
    let mut first_batch = framed(&first);
    first_batch.extend_from_slice(&second_wire[..4]);
    sender
        .send(Inbound::Data(first_batch))
        .await
        .expect("send initial batch");

    let first_response = next_write(&events).await;
    assert_eq!(
        usize::from(u16::from_be_bytes([first_response[0], first_response[1]])),
        first_response.len() - 2,
        "response has a valid TCP length prefix"
    );
    assert_eq!(&first_response[2..4], &0x1234u16.to_be_bytes());

    let mut remainder = second_wire[4..].to_vec();
    remainder.extend(framed(&third));
    sender
        .send(Inbound::Data(remainder))
        .await
        .expect("complete the truncated frame and append another");

    let second_response = next_write(&events).await;
    let third_response = next_write(&events).await;
    assert_eq!(&second_response[2..4], &0x5678u16.to_be_bytes());
    assert_eq!(&third_response[2..4], &0x9abcu16.to_be_bytes());

    sender.send(Inbound::Eof).await.expect("send EOF");
    task.await.expect("TCP DNS task");
    assert!(matches!(
        events.pop(Duration::ZERO),
        Some(Event::CloseWrite(_))
    ));
}

#[tokio::test]
async fn a_pipelined_burst_beyond_the_batch_cap_is_still_answered() {
    let engine = Arc::new(crate::engine::Engine::new());
    let events = Arc::new(Events::new(64));
    let key = TcpKey::new(
        "127.0.0.1:53".parse().expect("local endpoint"),
        "127.0.0.1:53001".parse().expect("peer endpoint"),
    );
    let context = FlowContext {
        uid: 1,
        app: "test.app".to_string(),
    };
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    let task = tokio::spawn(serve_tcp(
        Arc::clone(&engine),
        Arc::clone(&events),
        FlowKey::new(key, 0),
        receiver,
        context,
    ));
    let count = MAX_BATCH_FRAMES + 5;
    let mut burst = Vec::new();
    for index in 0..count {
        let mut query = crate::resolver::build_query("local.pwhs.app", 1).expect("query");
        query[..2].copy_from_slice(&(0x2000u16 + index as u16).to_be_bytes());
        burst.extend(framed(&query));
    }
    sender.send(Inbound::Data(burst)).await.expect("send burst");
    for index in 0..count {
        let response = next_write(&events).await;
        assert_eq!(
            &response[2..4],
            &(0x2000u16 + index as u16).to_be_bytes(),
            "response {index}"
        );
    }
    sender.send(Inbound::Eof).await.expect("send EOF");
    task.await.expect("TCP DNS task");
}
