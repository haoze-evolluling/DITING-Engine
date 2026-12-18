//! Deterministic hot-path probe for the indexed MITM host list.
//!
//! Run with `cargo run --release -p diting-mitm-core --example hostlist_bench`.

use std::time::Instant;

use diting_mitm_core::HostList;

fn main() {
    let mut rules = Vec::with_capacity(10_004);
    for index in 0..10_000 {
        rules.push(format!("host-{index}.wildcard.example"));
        if index % 10 == 0 {
            rules.push(format!("*.edge{index}.wildcard.example"));
        }
    }
    let content = rules.join("\n");
    let list = HostList::parse(&content).expect("the benchmark host list parses");
    let probes: Vec<String> = (0..2_000)
        .map(|index| {
            if index % 2 == 0 {
                format!("host-{}.wildcard.example", index % 10_000)
            } else {
                format!("miss-{index}.wildcard.example")
            }
        })
        .collect();
    let rounds = 50;
    let mut matched = 0usize;
    let started = Instant::now();
    for _ in 0..rounds {
        for host in &probes {
            if list.matches(host, 443) {
                matched += 1;
            }
        }
    }
    let elapsed = started.elapsed();
    let queries = probes.len() * rounds;
    let nanos_per_query = elapsed.as_nanos() as f64 / queries as f64;
    println!(
        "{{\"entries\":{},\"queries\":{},\"matched\":{},\"elapsedMs\":{:.3},\"nsPerQuery\":{:.1}}}",
        list.len(),
        queries,
        matched,
        elapsed.as_secs_f64() * 1000.0,
        nanos_per_query
    );
}
