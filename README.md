# DITING-Engine

DITING-Engine is Diting's platform-neutral Rust networking core. The workspace contains diting-runtime and its shared DNS, resolver, proxy, policy, certificate, MITM, flow, telemetry, and support crates. Android JNI and TUN adapters and desktop operating-system integrations remain in the DITING application repository.

## Use from a Rust application

Add this dependency to Cargo.toml:

diting-runtime = { git = "https://github.com/haoze-evolluling/DITING-Engine", branch = "main" }

Pin a commit with rev when an application needs a reproducible dependency update. Cargo fetches this repository as one Git source; the runtime's sibling core crates are resolved from the same checkout.

See diting-runtime/README.md for engine setup, host capabilities, and the integration example.

HTTPS MITM interception configuration, protocol support (HTTP/1.1, HTTP/2,
WebSocket upgrades), limits/degradation semantics and compatibility notes are
documented in the "MITM (HTTPS) interception" section of diting-runtime/README.md.
Performance and allocation baselines, benchmark commands and regression rules
live in docs/performance.md.

## Development

Run cargo fmt --all --check, cargo test --workspace, and cargo clippy --workspace --all-targets -- -D warnings from this repository root.

This project is licensed under GPL-3.0-or-later; see LICENSE.
