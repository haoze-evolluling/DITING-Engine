#[path = "../src/tunnel/dnsflow/frames.rs"]
mod frames;

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

struct CountingAllocator;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static ALLOCATED_BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let result = System.alloc(layout);
        if TRACKING.load(Ordering::Relaxed) && !result.is_null() {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATED_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        result
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let result = System.realloc(ptr, layout, new_size);
        if TRACKING.load(Ordering::Relaxed) && !result.is_null() {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATED_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        }
        result
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn make_wire(frame_size: usize, frame_count: usize) -> Vec<u8> {
    let mut wire = Vec::with_capacity((frame_size + 2) * frame_count);
    for index in 0..frame_count {
        wire.extend_from_slice(&(frame_size as u16).to_be_bytes());
        wire.resize(wire.len() + frame_size, (index % 251) as u8);
    }
    wire
}

struct CopyFrames<'a> {
    buffer: &'a mut Vec<u8>,
    consumed: usize,
}

impl<'a> CopyFrames<'a> {
    fn new(buffer: &'a mut Vec<u8>) -> Self {
        Self {
            buffer,
            consumed: 0,
        }
    }

    fn next(&mut self) -> Option<Vec<u8>> {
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
            if length > 4096 {
                self.consumed = self.buffer.len();
                return None;
            }
            if remaining.len() < 2 + length {
                return None;
            }
            let frame = remaining[2..2 + length].to_vec();
            self.consumed += 2 + length;
            return Some(frame);
        }
    }
}

impl Drop for CopyFrames<'_> {
    fn drop(&mut self) {
        if self.consumed > 0 {
            self.buffer.drain(..self.consumed);
        }
    }
}

fn measure(
    frame_size: usize,
    frame_count: usize,
    fragmented: bool,
    reference: bool,
) -> (u64, u64, u64) {
    let wire = make_wire(frame_size, frame_count);
    let iterations = if frame_size == 4096 { 20 } else { 300 };
    let mut buffer = Vec::with_capacity(wire.len());
    let mut checksum = 0u64;
    ALLOCATIONS.store(0, Ordering::SeqCst);
    ALLOCATED_BYTES.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
    let started = Instant::now();
    for _ in 0..iterations {
        buffer.clear();
        if fragmented {
            for byte in &wire {
                buffer.push(*byte);
                if reference {
                    let mut parser = CopyFrames::new(&mut buffer);
                    while let Some(frame) = parser.next() {
                        checksum = checksum.wrapping_add(u64::from(frame[0]));
                        black_box(frame);
                    }
                } else {
                    let mut parser = frames::Frames::new(&mut buffer);
                    while let Some(frame) = parser.next() {
                        checksum = checksum.wrapping_add(u64::from(frame[0]));
                        black_box(frame);
                    }
                }
            }
        } else {
            buffer.extend_from_slice(&wire);
            if reference {
                let mut parser = CopyFrames::new(&mut buffer);
                while let Some(frame) = parser.next() {
                    checksum = checksum.wrapping_add(u64::from(frame[0]));
                    black_box(frame);
                }
            } else {
                let mut parser = frames::Frames::new(&mut buffer);
                while let Some(frame) = parser.next() {
                    checksum = checksum.wrapping_add(u64::from(frame[0]));
                    black_box(frame);
                }
            }
        }
        assert!(buffer.is_empty(), "parser left bytes behind");
    }
    let elapsed_ns = started.elapsed().as_nanos() as u64;
    TRACKING.store(false, Ordering::SeqCst);
    let parsed_frames = iterations as u64 * frame_count as u64;
    black_box(checksum);
    (
        elapsed_ns / parsed_frames,
        ALLOCATIONS.load(Ordering::SeqCst) / parsed_frames,
        ALLOCATED_BYTES.load(Ordering::SeqCst) / parsed_frames,
    )
}

fn main() {
    println!("parser,size,frames,fragmentation,ns_per_frame,allocs_per_frame,bytes_per_frame");
    for size in [64, 512, 4096] {
        for count in [1, 16, 64] {
            for fragmented in [false, true] {
                for (name, reference) in [("production", false), ("copy_reference", true)] {
                    let (ns, allocs, bytes) = measure(size, count, fragmented, reference);
                    println!(
                        "{name},{size},{count},{},{ns},{allocs},{bytes}",
                        if fragmented { "byte" } else { "coalesced" }
                    );
                }
            }
        }
    }
}
