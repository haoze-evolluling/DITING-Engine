const MAX_FRAME: usize = 4096;

pub(super) struct Frames<'a> {
    buffer: &'a mut Vec<u8>,
    consumed: usize,
}

impl<'a> Frames<'a> {
    pub(super) fn new(buffer: &'a mut Vec<u8>) -> Self {
        Self {
            buffer,
            consumed: 0,
        }
    }

    pub(super) fn next(&mut self) -> Option<&[u8]> {
        loop {
            let remaining = &self.buffer[self.consumed..];
            if remaining.len() < 2 {
                return None;
            }
            let length = usize::from(u16::from_be_bytes([remaining[0], remaining[1]]));
            if length == 0 {
                self.consumed += 2;
                continue;
            }
            if length > MAX_FRAME {
                self.consumed = self.buffer.len();
                return None;
            }
            if remaining.len() < 2 + length {
                return None;
            }
            let frame = &remaining[2..2 + length];
            self.consumed += 2 + length;
            return Some(frame);
        }
    }
}

impl Drop for Frames<'_> {
    fn drop(&mut self) {
        if self.consumed > 0 {
            self.buffer.drain(..self.consumed);
        }
    }
}

#[allow(dead_code)]
pub fn take_frame(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut frames = Frames::new(buffer);
    frames.next().map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::netstack::TcpKey;
    use crate::tunnel::dnsflow::{serve_tcp, Inbound};
    use crate::tunnel::gate::FlowContext;
    use crate::tunnel::queue::{Event, Events};

    fn framed(message: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(message.len() + 2);
        out.extend_from_slice(&(message.len() as u16).to_be_bytes());
        out.extend_from_slice(message);
        out
    }

    fn reference_take_frame(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
        loop {
            if buffer.len() < 2 {
                return None;
            }
            let length = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
            if length == 0 {
                buffer.drain(..2);
                continue;
            }
            if length > MAX_FRAME {
                buffer.clear();
                return None;
            }
            if buffer.len() < 2 + length {
                return None;
            }
            let frame = buffer[2..2 + length].to_vec();
            buffer.drain(..2 + length);
            return Some(frame);
        }
    }

    fn read_batch(buffer: &mut Vec<u8>) -> Vec<Vec<u8>> {
        let mut frames = Frames::new(buffer);
        let mut out = Vec::new();
        while let Some(frame) = frames.next() {
            out.push(frame.to_vec());
        }
        out
    }

    #[test]
    fn take_frame_waits_for_a_complete_frame_and_preserves_public_ownership() {
        let mut buffer = framed(b"abc");
        let partial = buffer.split_off(3);
        assert_eq!(take_frame(&mut buffer), None);
        buffer.extend_from_slice(&partial);
        assert_eq!(take_frame(&mut buffer), Some(b"abc".to_vec()));
        assert!(buffer.is_empty());
    }

    #[test]
    fn multiple_and_zero_length_frames_keep_the_original_semantics() {
        let mut buffer = vec![0, 0];
        buffer.extend(framed(b"one"));
        buffer.extend(framed(b"two"));
        assert_eq!(take_frame(&mut buffer), Some(b"one".to_vec()));
        assert_eq!(take_frame(&mut buffer), Some(b"two".to_vec()));
        assert_eq!(take_frame(&mut buffer), None);
    }

    #[test]
    fn batches_match_the_original_parser_at_every_chunk_boundary() {
        let mut wire = vec![0, 0, 0, 0];
        wire.extend(framed(b"one"));
        wire.extend(framed(b"two"));
        wire.extend([0, 0]);
        wire.extend(framed(&vec![7; MAX_FRAME]));
        wire.extend(framed(b"last"));
        wire.extend([0, 3, b'x']);
        for split in 0..=wire.len() {
            let mut expected = Vec::new();
            let mut actual = Vec::new();
            for chunk in [&wire[..split], &wire[split..]] {
                expected.extend_from_slice(chunk);
                actual.extend_from_slice(chunk);
                let mut frames = Vec::new();
                while let Some(frame) = reference_take_frame(&mut expected) {
                    frames.push(frame);
                }
                assert_eq!(read_batch(&mut actual), frames, "split {split}");
                assert_eq!(actual, expected, "split {split}");
            }
        }
    }

    #[test]
    fn oversized_frame_discards_the_remaining_batch() {
        let mut buffer = framed(b"valid");
        buffer.extend([0, 0]);
        buffer.extend((MAX_FRAME as u16 + 1).to_be_bytes());
        buffer.extend(framed(b"discarded"));
        assert_eq!(read_batch(&mut buffer), vec![b"valid".to_vec()]);
        assert!(buffer.is_empty());
    }

    #[test]
    fn dropping_early_preserves_unconsumed_frames() {
        let mut buffer = framed(b"one");
        buffer.extend(framed(b"two"));
        {
            let mut frames = Frames::new(&mut buffer);
            assert_eq!(frames.next(), Some(b"one".as_slice()));
        }
        assert_eq!(buffer, framed(b"two"));
    }

    #[test]
    fn oversized_length_discards_the_buffer() {
        let mut buffer = (MAX_FRAME as u16 + 1).to_be_bytes().to_vec();
        assert_eq!(take_frame(&mut buffer), None);
        assert!(buffer.is_empty());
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
            key,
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
}
