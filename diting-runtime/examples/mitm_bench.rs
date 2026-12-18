//! Loopback MITM benchmark. Measures TLS handshake latency, concurrent request
//! throughput, and small/1 MiB response forwarding over the real `handle_tcp`
//! path. Outputs a single JSON document to stdout.
//!
//! Run with `cargo run --release -p diting-runtime --example mitm_bench -- --help`.

#[path = "../tests/support/mitm.rs"]
mod support;

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Instant;

use diting_runtime::Engine;
use support::{
    http_get, key_for, scratch_cert_dir, tls_connect, Harness, HttpReply, Origin, OriginMode,
    ResponseReader, TestAuthority, TEST_APP, TEST_UID,
};
use tokio::io::AsyncWriteExt;

const SMALL_BODY: usize = 1024;
const LARGE_BODY: usize = 1024 * 1024;

struct Options {
    concurrency: usize,
    rounds: usize,
    baseline: Option<String>,
    max_regression_pct: f64,
    help: bool,
}

fn parse_options() -> Result<Options, String> {
    let mut options = Options {
        concurrency: 8,
        rounds: 20,
        baseline: None,
        max_regression_pct: 10.0,
        help: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => options.help = true,
            "--concurrency" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--concurrency needs a value".to_string())?;
                options.concurrency = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --concurrency: {value}"))?
                    .max(1);
            }
            "--rounds" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--rounds needs a value".to_string())?;
                options.rounds = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --rounds: {value}"))?
                    .max(1);
            }
            "--baseline" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--baseline needs a file path".to_string())?;
                options.baseline = Some(value);
            }
            "--max-regression" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--max-regression needs a value".to_string())?;
                let parsed = value
                    .parse::<f64>()
                    .map_err(|_| format!("invalid --max-regression: {value}"))?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return Err(format!("invalid --max-regression: {value}"));
                }
                options.max_regression_pct = parsed;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(options)
}

fn usage() -> &'static str {
    "mitm_bench — loopback HTTPS MITM benchmark\n\
     \n\
     USAGE:\n\
       mitm_bench [--concurrency N] [--rounds N] [--baseline FILE] [--max-regression PCT]\n\
     \n\
     OPTIONS:\n\
       --concurrency N        parallel connections for the concurrent phase (default 8)\n\
       --rounds N             requests per phase and per concurrent worker (default 20)\n\
       --baseline FILE        compare against a previous JSON output and report changes\n\
       --max-regression PCT   fail when a compared metric regresses more than PCT (default 10)\n\
       --help, -h             print this help and exit\n\
     \n\
     OUTPUT:\n\
       One JSON document with TLS handshake latency (p50/p99 ms), small and\n\
       1 MiB response throughput, and concurrent request throughput. With\n\
       --baseline, the document also carries a machine-readable comparison\n\
       and the process exits non-zero when any metric crosses the threshold.\n"
}

struct Bench {
    engine: Arc<Engine>,
    hub: Arc<support::EventHub>,
    ca_pem: String,
    origin: Origin,
    next_port: AtomicU16,
}

impl Bench {
    async fn new() -> Result<Bench, String> {
        let authority = TestAuthority::new();
        let origin = Origin::start_tls(
            "bench.test",
            &authority,
            OriginMode::HttpRoute(vec![
                (
                    "/data".to_string(),
                    HttpReply::bytes(vec![b'a'; SMALL_BODY]),
                ),
                (
                    "/large".to_string(),
                    HttpReply::bytes(vec![b'a'; LARGE_BODY]),
                ),
            ]),
        )
        .await;
        let engine = Arc::new(Engine::new());
        let dir = scratch_cert_dir("bench");
        let trust = authority.trust();
        let (ca_pem, _messages) = engine.mitm_state().start(&dir, &trust);
        if ca_pem.is_empty() {
            return Err("the MITM session did not start".to_string());
        }
        let mitm = engine
            .mitm_state()
            .session()
            .ok_or_else(|| "the MITM session is not active".to_string())?;
        mitm.filter().set_allowed_uids_csv(&TEST_UID.to_string());
        Ok(Bench {
            engine,
            hub: support::EventHub::start(),
            ca_pem,
            origin,
            next_port: AtomicU16::new(1),
        })
    }

    fn key(&self) -> diting_runtime::netstack::TcpKey {
        let port = 30000 + self.next_port.fetch_add(1, Ordering::Relaxed);
        key_for(self.origin.addr, port)
    }

    async fn handshake_once(&self) -> Result<f64, String> {
        let key = self.key();
        let mut harness = Harness::start_on(&self.hub, Arc::clone(&self.engine), key, TEST_APP);
        let pipe = harness.client();
        let started = Instant::now();
        let stream = tls_connect(pipe, &self.ca_pem, "bench.test").await;
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        drop(harness);
        stream.map(|_| elapsed)
    }

    async fn request_once(&self, path: &str) -> Result<(f64, usize), String> {
        let key = self.key();
        let mut harness = Harness::start_on(&self.hub, Arc::clone(&self.engine), key, TEST_APP);
        let pipe = harness.client();
        let started = Instant::now();
        let mut client = tls_connect(pipe, &self.ca_pem, "bench.test").await?;
        client
            .write_all(&http_get("bench.test", path, "application/octet-stream"))
            .await
            .map_err(|error| error.to_string())?;
        let response = ResponseReader::new()
            .read(&mut client)
            .await
            .map_err(|error| error.to_string())?;
        let elapsed = started.elapsed().as_secs_f64() * 1000.0;
        if response.status != 200 {
            return Err(format!("unexpected status {}", response.status));
        }
        let bytes = response.body.len();
        drop(harness);
        Ok((elapsed, bytes))
    }
}

fn percentile(sorted: &[f64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

fn summarize(mut samples: Vec<f64>) -> (f64, f64, f64) {
    samples.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    (
        percentile(&samples, 0.5),
        percentile(&samples, 0.99),
        samples.iter().sum::<f64>() / samples.len().max(1) as f64,
    )
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

struct Phase {
    p50: f64,
    p99: f64,
    mean: f64,
    bytes: usize,
    elapsed: f64,
    requests: usize,
}

impl Phase {
    fn document(&self) -> serde_json::Value {
        serde_json::json!({
            "requests": self.requests,
            "bytes": self.bytes,
            "elapsedMs": round3(self.elapsed * 1000.0),
            "requestsPerSec": round3(self.requests as f64 / self.elapsed.max(1e-9)),
            "mibPerSec": round3(self.bytes as f64 / 1_048_576.0 / self.elapsed.max(1e-9)),
            "latencyMs": {
                "p50": round3(self.p50),
                "p99": round3(self.p99),
                "mean": round3(self.mean),
            },
        })
    }
}

async fn sequential(bench: &Bench, path: &str, rounds: usize) -> Result<Phase, String> {
    let started = Instant::now();
    let mut samples = Vec::with_capacity(rounds);
    let mut bytes = 0usize;
    for _ in 0..rounds {
        let (elapsed, body) = bench.request_once(path).await?;
        samples.push(elapsed);
        bytes += body;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let (p50, p99, mean) = summarize(samples);
    Ok(Phase {
        p50,
        p99,
        mean,
        bytes,
        elapsed,
        requests: rounds,
    })
}

async fn concurrent(
    bench: &Arc<Bench>,
    path: &str,
    concurrency: usize,
    rounds: usize,
) -> Result<Phase, String> {
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let bench = Arc::clone(bench);
        let path = path.to_string();
        tasks.push(tokio::spawn(async move {
            let mut samples = Vec::with_capacity(rounds);
            let mut bytes = 0usize;
            for _ in 0..rounds {
                let (elapsed, body) = bench.request_once(&path).await?;
                samples.push(elapsed);
                bytes += body;
            }
            Ok::<(Vec<f64>, usize), String>((samples, bytes))
        }));
    }
    let mut samples = Vec::new();
    let mut bytes = 0usize;
    for task in tasks {
        let (mut part, part_bytes) = task
            .await
            .map_err(|error| format!("worker panicked: {error}"))??;
        samples.append(&mut part);
        bytes += part_bytes;
    }
    let elapsed = started.elapsed().as_secs_f64();
    let (p50, p99, mean) = summarize(samples);
    Ok(Phase {
        p50,
        p99,
        mean,
        bytes,
        elapsed,
        requests: concurrency * rounds,
    })
}

#[tokio::main]
async fn main() {
    let options = match parse_options() {
        Ok(options) => options,
        Err(error) => {
            eprintln!("mitm_bench: {error}\n\n{}", usage());
            std::process::exit(2);
        }
    };
    if options.help {
        println!("{}", usage());
        return;
    }
    if let Err(error) = run(options).await {
        eprintln!("mitm_bench: {error}");
        std::process::exit(1);
    }
}

fn compare_to_baseline(
    document: &serde_json::Value,
    baseline: &serde_json::Value,
    max_regression_pct: f64,
    baseline_path: &str,
) -> serde_json::Value {
    let higher_is_better = [
        "smallResponse.requestsPerSec",
        "largeResponse.requestsPerSec",
        "largeResponse.mibPerSec",
        "concurrent.requestsPerSec",
        "concurrent.mibPerSec",
    ];
    let lower_is_better = [
        "tlsHandshakeMs.p50",
        "tlsHandshakeMs.p99",
        "smallResponse.latencyMs.p50",
        "smallResponse.latencyMs.p99",
        "largeResponse.latencyMs.p50",
        "largeResponse.latencyMs.p99",
        "concurrent.latencyMs.p50",
        "concurrent.latencyMs.p99",
    ];
    fn lookup(value: &serde_json::Value, path: &str) -> Option<f64> {
        let mut current = value;
        for segment in path.split('.') {
            current = current.get(segment)?;
        }
        current.as_f64()
    }
    let mut metrics = serde_json::Map::new();
    let mut regressions = Vec::new();
    for (path, higher_better) in higher_is_better
        .iter()
        .map(|path| (*path, true))
        .chain(lower_is_better.iter().map(|path| (*path, false)))
    {
        let (Some(base), Some(current)) = (lookup(baseline, path), lookup(document, path)) else {
            continue;
        };
        if base <= 0.0 || current <= 0.0 {
            continue;
        }
        let change_pct = (current - base) / base * 100.0;
        let regression_pct = if higher_better {
            (base - current) / base * 100.0
        } else {
            (current - base) / base * 100.0
        };
        let regressed = regression_pct > max_regression_pct;
        if regressed {
            regressions.push(path.to_string());
        }
        metrics.insert(
            path.to_string(),
            serde_json::json!({
                "baseline": round3(base),
                "current": round3(current),
                "changePct": round3(change_pct),
                "regressionPct": round3(regression_pct.max(0.0)),
                "regressed": regressed,
            }),
        );
    }
    let config_matches = match (baseline.get("config"), document.get("config")) {
        (Some(base), Some(current)) => base == current,
        _ => true,
    };
    serde_json::json!({
        "baseline": baseline_path,
        "maxRegressionPct": max_regression_pct,
        "configMatches": config_matches,
        "passed": regressions.is_empty(),
        "regressions": regressions,
        "metrics": metrics,
    })
}

async fn run(options: Options) -> Result<(), String> {
    let bench = Arc::new(Bench::new().await?);

    let mut handshakes = Vec::with_capacity(options.rounds);
    for _ in 0..options.rounds {
        handshakes.push(bench.handshake_once().await?);
    }
    let (handshake_p50, handshake_p99, handshake_mean) = summarize(handshakes);

    let small = sequential(&bench, "/data", options.rounds).await?;
    let large = sequential(&bench, "/large", options.rounds).await?;
    let parallel = concurrent(&bench, "/data", options.concurrency, options.rounds).await?;

    let mut document = serde_json::json!({
        "config": {
            "concurrency": options.concurrency,
            "rounds": options.rounds,
            "smallBodyBytes": SMALL_BODY,
            "largeBodyBytes": LARGE_BODY,
        },
        "tlsHandshakeMs": {
            "p50": round3(handshake_p50),
            "p99": round3(handshake_p99),
            "mean": round3(handshake_mean),
            "samples": options.rounds,
        },
        "smallResponse": small.document(),
        "largeResponse": large.document(),
        "concurrent": parallel.document(),
    });
    let mut failed = None;
    if let Some(path) = &options.baseline {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read baseline {path}: {error}"))?;
        let baseline: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|error| format!("invalid baseline JSON {path}: {error}"))?;
        let comparison =
            compare_to_baseline(&document, &baseline, options.max_regression_pct, path);
        if comparison.get("passed").and_then(|value| value.as_bool()) == Some(false) {
            let names = comparison
                .get("regressions")
                .and_then(|value| value.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            failed = Some(format!("benchmark regression exceeds threshold: {names}"));
        }
        document["comparison"] = comparison;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&document).map_err(|error| error.to_string())?
    );
    if let Some(message) = failed {
        return Err(message);
    }
    Ok(())
}
