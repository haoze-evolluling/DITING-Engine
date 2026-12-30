use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Size of pooled buffers handed to the netstack receive path.
pub const CHUNK_BUFFER: usize = 16 * 1024;
/// Size of pooled buffers used by the relay read path.
pub const RELAY_BUFFER: usize = 32 * 1024;

const MAX_CHUNK_BUFFERS: usize = 128;
const MAX_RELAY_BUFFERS: usize = 64;

/// A bounded, shared pool of reusable byte buffers.
///
/// Buffers are owned while in use and returned by their last consumer (the
/// write backlog or the relay), so the pool never shares mutable storage. Two
/// capacity classes are kept separately; a buffer whose capacity no longer
/// matches a class is dropped instead of being retained.
pub struct BufferPool {
    chunks: Mutex<Vec<Vec<u8>>>,
    relays: Mutex<Vec<Vec<u8>>>,
    fresh_allocations: AtomicU64,
}

impl Default for BufferPool {
    fn default() -> Self {
        Self::new()
    }
}

impl BufferPool {
    pub fn new() -> Self {
        Self {
            chunks: Mutex::new(Vec::new()),
            relays: Mutex::new(Vec::new()),
            fresh_allocations: AtomicU64::new(0),
        }
    }

    /// Returns a buffer of [`CHUNK_BUFFER`] bytes (contents unspecified).
    pub fn acquire_chunk(&self) -> Vec<u8> {
        self.acquire(&self.chunks, CHUNK_BUFFER)
    }

    /// Returns a buffer of [`RELAY_BUFFER`] bytes (contents unspecified).
    pub fn acquire_relay(&self) -> Vec<u8> {
        self.acquire(&self.relays, RELAY_BUFFER)
    }

    pub(crate) fn release_chunk(&self, buffer: Vec<u8>) {
        self.release_into(&self.chunks, buffer, CHUNK_BUFFER, MAX_CHUNK_BUFFERS);
    }

    pub(crate) fn release_relay(&self, buffer: Vec<u8>) {
        self.release_into(&self.relays, buffer, RELAY_BUFFER, MAX_RELAY_BUFFERS);
    }

    /// Returns a pooled buffer without re-zeroing it.
    ///
    /// Callers must guarantee that every byte in `0..buffer.capacity()` is
    /// initialized; buffers acquired from this pool satisfy that invariant.
    pub(crate) fn release_initialized(&self, buffer: Vec<u8>) {
        match buffer.capacity() {
            CHUNK_BUFFER => self.release_chunk(buffer),
            RELAY_BUFFER => self.release_relay(buffer),
            _ => {}
        }
    }

    /// Returns a buffer to the matching class based on its capacity, or drops
    /// it when it grew past the pooled size. This safe entry point zero-fills
    /// the pooled length so buffers from any caller can be reused soundly.
    pub fn release(&self, mut buffer: Vec<u8>) {
        let size = match buffer.capacity() {
            CHUNK_BUFFER => CHUNK_BUFFER,
            RELAY_BUFFER => RELAY_BUFFER,
            _ => return,
        };
        buffer.clear();
        buffer.resize(size, 0);
        if size == CHUNK_BUFFER {
            self.push(&self.chunks, buffer, MAX_CHUNK_BUFFERS);
        } else {
            self.push(&self.relays, buffer, MAX_RELAY_BUFFERS);
        }
    }

    /// Number of buffers allocated fresh because the pool was empty.
    pub fn fresh_allocations(&self) -> u64 {
        self.fresh_allocations.load(Ordering::Relaxed)
    }

    pub fn pooled_len(&self) -> usize {
        self.lock(&self.chunks).len() + self.lock(&self.relays).len()
    }

    fn acquire(&self, bucket: &Mutex<Vec<Vec<u8>>>, size: usize) -> Vec<u8> {
        if let Some(mut buffer) = self.lock(bucket).pop() {
            // SAFETY: pooled buffers were created as `vec![0u8; size]` and are
            // only returned through `release_into` (which checks the capacity
            // and clears the length) or the zero-filling `release` path. Every
            // byte in `0..size` was therefore initialized before the length
            // was cleared, and restoring it avoids a full-buffer memset.
            unsafe { buffer.set_len(size) };
            return buffer;
        }
        self.fresh_allocations.fetch_add(1, Ordering::Relaxed);
        vec![0u8; size]
    }

    fn release_into(
        &self,
        bucket: &Mutex<Vec<Vec<u8>>>,
        mut buffer: Vec<u8>,
        size: usize,
        max: usize,
    ) {
        if buffer.capacity() != size {
            return;
        }
        buffer.clear();
        self.push(bucket, buffer, max);
    }

    fn push(&self, bucket: &Mutex<Vec<Vec<u8>>>, buffer: Vec<u8>, max: usize) {
        let mut pool = self.lock(bucket);
        if pool.len() < max {
            pool.push(buffer);
        }
    }

    fn lock<'a>(&self, bucket: &'a Mutex<Vec<Vec<u8>>>) -> std::sync::MutexGuard<'a, Vec<Vec<u8>>> {
        bucket.lock().unwrap_or_else(|error| error.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn released_buffers_are_reused_with_the_same_storage() {
        let pool = BufferPool::new();
        let buffer = pool.acquire_relay();
        assert_eq!(buffer.len(), RELAY_BUFFER);
        assert_eq!(pool.fresh_allocations(), 1);
        let ptr = buffer.as_ptr();
        pool.release_relay(buffer);
        let again = pool.acquire_relay();
        assert_eq!(again.as_ptr(), ptr);
        assert_eq!(again.len(), RELAY_BUFFER);
        assert_eq!(pool.fresh_allocations(), 1);
    }

    #[test]
    fn truncated_buffers_are_restored_to_full_length_without_zeroing() {
        let pool = BufferPool::new();
        let mut buffer = pool.acquire_relay();
        buffer[..4].copy_from_slice(b"data");
        buffer.truncate(4);
        pool.release_relay(buffer);
        let again = pool.acquire_relay();
        assert_eq!(again.len(), RELAY_BUFFER);
        assert_eq!(&again[..4], b"data");
        assert_eq!(pool.fresh_allocations(), 1);
    }

    #[test]
    fn classes_are_kept_separate_and_foreign_capacities_are_dropped() {
        let pool = BufferPool::new();
        let relay = pool.acquire_relay();
        let chunk = pool.acquire_chunk();
        assert_eq!(chunk.len(), CHUNK_BUFFER);
        assert_ne!(relay.len(), chunk.len());
        let foreign = Vec::with_capacity(123);
        pool.release(foreign);
        assert_eq!(pool.pooled_len(), 0);
        pool.release(relay);
        pool.release(chunk);
        assert_eq!(pool.pooled_len(), 2);
        assert_eq!(pool.acquire_chunk().len(), CHUNK_BUFFER);
        assert_eq!(pool.acquire_relay().len(), RELAY_BUFFER);
    }

    #[test]
    fn retention_is_bounded_per_class() {
        let pool = BufferPool::new();
        let mut buffers = Vec::new();
        for _ in 0..(MAX_RELAY_BUFFERS + 16) {
            buffers.push(pool.acquire_relay());
        }
        for buffer in buffers {
            pool.release_relay(buffer);
        }
        assert_eq!(pool.pooled_len(), MAX_RELAY_BUFFERS);
        let mut chunks = Vec::new();
        for _ in 0..(MAX_CHUNK_BUFFERS + 16) {
            chunks.push(pool.acquire_chunk());
        }
        for chunk in chunks {
            pool.release_chunk(chunk);
        }
        assert_eq!(pool.pooled_len(), MAX_RELAY_BUFFERS + MAX_CHUNK_BUFFERS);
    }

    #[test]
    fn a_grown_buffer_is_not_retained() {
        let pool = BufferPool::new();
        let mut buffer = pool.acquire_relay();
        buffer.extend_from_slice(&[1; 1024]);
        let capacity = buffer.capacity();
        assert!(capacity > RELAY_BUFFER);
        pool.release(buffer);
        assert_eq!(pool.pooled_len(), 0);
    }
}
