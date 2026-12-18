//! A counting global allocator used by `tests/mitm_alloc.rs`.
//!
//! The counters are only meaningful in a dedicated test binary, because a
//! global allocator is process-wide. This module is compiled only by that
//! integration test.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, AtomicU64, AtomicUsize, Ordering};

pub struct CountingAllocator;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static ALLOCATED_BYTES: AtomicU64 = AtomicU64::new(0);
static FREED_BYTES: AtomicU64 = AtomicU64::new(0);
static ENABLED: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        if ENABLED.load(Ordering::Relaxed) != 0 {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATED_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        if ENABLED.load(Ordering::Relaxed) != 0 {
            FREED_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE_BYTES.fetch_add(
            new_size as isize - layout.size() as isize,
            Ordering::Relaxed,
        );
        if ENABLED.load(Ordering::Relaxed) != 0 {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATED_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
            FREED_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        System.realloc(ptr, layout, new_size)
    }
}

/// Approximate bytes currently allocated through this allocator. Useful for
/// asserting that repeated rounds of traffic do not retain memory.
pub fn live_bytes() -> usize {
    LIVE_BYTES.load(Ordering::Relaxed).max(0) as usize
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocationSnapshot {
    pub allocations: u64,
    pub allocated_bytes: u64,
    pub freed_bytes: u64,
}

/// Starts counting. Nested scopes are supported through a counter.
pub fn enable() {
    ENABLED.fetch_add(1, Ordering::Relaxed);
}

pub fn disable() {
    let _ = ENABLED.fetch_sub(1, Ordering::Relaxed);
}

pub fn snapshot() -> AllocationSnapshot {
    AllocationSnapshot {
        allocations: ALLOCATIONS.load(Ordering::Relaxed),
        allocated_bytes: ALLOCATED_BYTES.load(Ordering::Relaxed),
        freed_bytes: FREED_BYTES.load(Ordering::Relaxed),
    }
}

/// Runs `measure` with counting enabled and returns the delta between snapshots.
pub fn measure<T>(measure: impl FnOnce() -> T) -> (T, AllocationSnapshot) {
    let before = snapshot();
    enable();
    let output = measure();
    disable();
    let after = snapshot();
    (
        output,
        AllocationSnapshot {
            allocations: after.allocations.saturating_sub(before.allocations),
            allocated_bytes: after.allocated_bytes.saturating_sub(before.allocated_bytes),
            freed_bytes: after.freed_bytes.saturating_sub(before.freed_bytes),
        },
    )
}

pub async fn measure_async<T, F: std::future::Future<Output = T>>(
    future: F,
) -> (T, AllocationSnapshot) {
    let before = snapshot();
    enable();
    let output = future.await;
    disable();
    let after = snapshot();
    (
        output,
        AllocationSnapshot {
            allocations: after.allocations.saturating_sub(before.allocations),
            allocated_bytes: after.allocated_bytes.saturating_sub(before.allocated_bytes),
            freed_bytes: after.freed_bytes.saturating_sub(before.freed_bytes),
        },
    )
}
