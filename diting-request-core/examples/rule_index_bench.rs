//! Deterministic probe for the compiled request-rule index.
//!
//! Run with `cargo run --release -p diting-request-core --example rule_index_bench`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use diting_request_core::match_rule::decide;
use diting_request_core::rule_index::RuleIndex;
use diting_request_core::rules::{normalize_all, Rule};

struct CountingAllocator;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

fn measure(run: impl FnOnce() -> usize, queries: usize) -> (usize, f64, f64, f64) {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    COUNTING.store(true, Ordering::Relaxed);
    let started = Instant::now();
    let matched = run();
    let elapsed = started.elapsed();
    COUNTING.store(false, Ordering::Relaxed);
    let allocations = ALLOCATIONS.load(Ordering::Relaxed);
    (
        matched,
        elapsed.as_secs_f64() * 1000.0,
        elapsed.as_nanos() as f64 / queries as f64,
        allocations as f64 / queries as f64,
    )
}

fn main() {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for index in 0..2_000 {
        pairs.push((
            "block".to_string(),
            format!("host-{index}.example/ads/{index}"),
        ));
    }
    for index in 0..500 {
        pairs.push((
            "allow".to_string(),
            format!("host-{index}.example/ads/{index}/ok"),
        ));
    }
    for index in 0..1_000 {
        pairs.push(("block".to_string(), format!("/tracker-{index}")));
    }
    for index in 0..500 {
        pairs.push((
            "block".to_string(),
            format!("*.wild-{index}.example/pixel*"),
        ));
    }
    let rules: Vec<Rule> = normalize_all(&pairs);
    let index = RuleIndex::new(&rules);

    let probes: Vec<(&str, &str, &str)> = (0..1_000)
        .map(|probe| match probe % 4 {
            0 => ("https", "host-0.example", "/ads/0"),
            1 => ("https", "host-1.example", "/ads/1/ok/more"),
            2 => ("https", "miss.example", "/tracker-1"),
            _ => ("https", "x.wild-1.example", "/pixel.gif"),
        })
        .collect();
    let queries = probes.len() * 10;

    let _ = index.decide("https", "warmup.example", "/");
    let (linear_matched, linear_ms, linear_ns, linear_alloc) = measure(
        || {
            let mut matched = 0;
            for _ in 0..10 {
                for &(scheme, host, path) in &probes {
                    if decide(&rules, scheme, host, path).matched {
                        matched += 1;
                    }
                }
            }
            matched
        },
        queries,
    );
    let (indexed_matched, indexed_ms, indexed_ns, indexed_alloc) = measure(
        || {
            let mut matched = 0;
            for _ in 0..10 {
                for &(scheme, host, path) in &probes {
                    if index.decide(scheme, host, path).matched {
                        matched += 1;
                    }
                }
            }
            matched
        },
        queries,
    );
    assert_eq!(linear_matched, indexed_matched);
    println!(
        "{{\"entries\":{},\"queries\":{},\"matched\":{},\"linear\":{{\"elapsedMs\":{:.3},\"nsPerQuery\":{:.1},\"allocationsPerQuery\":{:.2}}},\"indexed\":{{\"elapsedMs\":{:.3},\"nsPerQuery\":{:.1},\"allocationsPerQuery\":{:.2}}}}}",
        rules.len(),
        queries,
        indexed_matched,
        linear_ms,
        linear_ns,
        linear_alloc,
        indexed_ms,
        indexed_ns,
        indexed_alloc
    );
}
