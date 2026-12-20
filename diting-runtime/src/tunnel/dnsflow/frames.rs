//! DNS-over-TCP length-prefixed frames.
//! Ported from nora-adblock 1.7.0 (GPL-3.0) `rust/packet/src/dns.rs`
//! (`split_tcp_frames`) and `rust/packet/src/reassembly.rs` (the
//! over-cap frame skip). Modifications: the parser borrows the
//! stream buffer with a cursor instead of copying each frame out;
//! the skip count survives across batches so a stream-split
//! oversized frame is discarded by byte count.
//!
//! A frame over [`MAX_FRAME`] is skipped, never fatal: consuming the
//! rest of the buffer let one oversized or corrupt frame hide every
//! pipelined query behind it. Zero-length frames are skipped too
//! (prefixing `00 00` must not fail-open the following query), and a
//! batch yields at most [`MAX_BATCH_FRAMES`] frames so one burst
//! cannot monopolise the loop.

pub const MAX_FRAME: usize = 16384;
const MAX_BATCH_FRAMES: usize = 16;

/// Borrowing frame parser over the persistent stream buffer `buffer`.
/// `skip` is caller-owned state: bytes still to discard from an
/// oversized frame whose tail has not arrived yet. Consumed bytes are
/// drained from `buffer` when the parser is dropped.
pub(super) struct Frames<'a> {
    buffer: &'a mut Vec<u8>,
    consumed: usize,
    skip: &'a mut usize,
    emitted: usize,
}

impl<'a> Frames<'a> {
    pub(super) fn new(buffer: &'a mut Vec<u8>, skip: &'a mut usize) -> Self {
        Self {
            buffer,
            consumed: 0,
            skip,
            emitted: 0,
        }
    }

    pub(super) fn next(&mut self) -> Option<&[u8]> {
        if self.emitted >= MAX_BATCH_FRAMES {
            return None;
        }
        loop {
            if *self.skip > 0 {
                let available = self.buffer.len() - self.consumed;
                if available == 0 {
                    return None;
                }
                let take = (*self.skip).min(available);
                self.consumed += take;
                *self.skip -= take;
                if *self.skip > 0 {
                    return None; // the frame (and its skip) is still arriving
                }
            }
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
                // Over-cap: discard exactly `2 + length` bytes, what is
                // here now and the rest as it arrives, then keep framing
                // the stream. The reference does the same (r49/r61).
                let total = 2 + length;
                let now = total.min(remaining.len());
                self.consumed += now;
                *self.skip = total - now;
                if *self.skip > 0 {
                    return None;
                }
                continue;
            }
            if remaining.len() < 2 + length {
                return None;
            }
            let frame = &remaining[2..2 + length];
            self.consumed += 2 + length;
            self.emitted += 1;
            return Some(frame);
        }
    }

    /// Whether the batch cap stopped this pass. The caller keeps the
    /// unconsumed bytes for another pass so a pipelined burst is not
    /// left waiting on input that may never come.
    pub(super) fn batch_full(&self) -> bool {
        self.emitted >= MAX_BATCH_FRAMES
    }

    /// Start another pass over the bytes this parser has not consumed
    /// yet. Consumed bytes stay in the cursor until the parser is
    /// dropped, so a burst is drained exactly once instead of moving
    /// the remaining tail once per pass.
    pub(super) fn reset_batch(&mut self) {
        self.emitted = 0;
    }
}

impl Drop for Frames<'_> {
    fn drop(&mut self) {
        if self.consumed > 0 {
            self.buffer.drain(..self.consumed);
        }
    }
}

/// One owned frame, for callers that do not keep the stream buffer.
#[allow(dead_code)] // the frame benchmark compiles this file standalone
pub fn take_frame(buffer: &mut Vec<u8>, skip: &mut usize) -> Option<Vec<u8>> {
    let mut frames = Frames::new(buffer, skip);
    frames.next().map(<[u8]>::to_vec)
}

#[cfg(test)]
#[path = "frames_tests.rs"]
mod tests;
