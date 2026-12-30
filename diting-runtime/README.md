# Diting Runtime

`diting-runtime` is the embeddable Rust network runtime. It owns DNS and proxy
processing, configuration state, tunnel sessions, and service lifecycle. It does
not depend on JNI or a platform TUN descriptor.

Add it to a Rust application with a workspace path dependency:

```toml
[dependencies]
diting-runtime = { path = "../diting-runtime" }
```

Start and stop the standalone DNS service through `Engine`:

```rust,no_run
use diting_runtime::Engine;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Arc::new(Engine::new());
    engine.start_standalone(0)?;
    if let Some(port) = engine.standalone_port() {
        println!("DNS service listening on port {port}");
    }
    engine.stop();
    Ok(())
}
```

Applications that process routed packets implement `PacketLink` for their own
TUN, TAP, or virtual device and pass it to `Engine::start_full_with_link`. The
link is the only packet-device boundary: the runtime owns the network stack and
flow processing while the application owns device creation and permissions.

Platform services such as socket protection, UID lookup, and event delivery are
provided through runtime callback traits. Android keeps those adapters in
`diting-engine`; other applications can supply implementations for their host.

Host-controlled capabilities use individual runtime APIs:

| Capability | Runtime entry point | Default or host responsibility |
| --- | --- | --- |
| Packet device | `PacketLink` and `Engine::start_full_with_link` | Host creates and owns the TUN/TAP device and its permissions. |
| Socket routing | `Engine::protector()` with `protect::Protector` | Optional. Install before starting DNS or packet services when sockets need VPN exclusion or host binding. |
| Flow identity | `Engine::attribution()` with `UidResolver` and `AppUidResolver` | Optional. Without resolvers, UID and package attribution stay unknown. |
| System DNS | `Engine::set_system_dns` | Host supplies resolver addresses when system DNS should be used as fallback. |
| Upstream TLS roots | `Engine::set_upstream_trust` with `resolver::trust::UpstreamTrust` | Defaults to bundled ISRG roots and reads no host files. Install host roots before applying DNS config or starting MITM. |
| Events, traffic, proxy status, HTTP requests | `Engine::set_event_sink`, `set_traffic_sink`, outbound status sink, and `MitmSettings::set_http_log` | Optional host callbacks. |
| MITM certificate and blacklist persistence | `MitmState::start(cert_dir, ...)` | Host selects and provides a writable directory. The runtime owns files within that directory. |
| DNS configuration and rules | `apply_dns_config`, `apply_rule_snapshot`, and related setters | Host owns fetching, storage, and lifecycle; the runtime accepts in-memory data. |

Android's JNI adapter explicitly installs Android system roots using
`UpstreamTrust::platform()`. That compatibility loader reads Android Conscrypt and
system certificate directories. General purpose hosts can keep the bundled
default or construct an `UpstreamTrust` from their own root store. The desktop
resolver already loads native OS roots in `diting-desktop-core`.

## MITM (HTTPS) interception

`MitmState::start(cert_dir, &trust)` starts an interception session and returns
the CA PEM plus startup messages. `MitmState::stop()` closes the session and
cancels every connection it owns. The CA, leaf certificate cache, failure
blacklist and session limits are owned by the session; a host can reload
settings at runtime through `MitmState::settings()` without disconnecting
existing sessions.

### Default behavior and compatibility

With no new options configured, the runtime keeps the historical behavior:

- Only flows whose UID is in the allowed UID list (`Filter::set_allowed_uids_csv`)
  are considered for interception on ports 80/443.
- Sensitive financial/payment hosts, IP literals, bypass rules, host scope
  exclusions and blacklisted hosts are passed through transparently. Bypass and
  sensitive checks take priority over host scope includes.
- Existing `MitmSettings` setters (`set_cosmetic_rules`, `set_scriptlet_rules`,
  `set_remove_param_rules`, `set_request_rules`, `set_http_log`), the
  `Relay::new(...).serve(...)` entry point, `CertStore::leaf_for` /
  `CertStore::server_config` and all existing FFI symbols keep their signatures
  and behavior. `ABI_VERSION` stays `1` in `diting-cert-core`,
  `diting-mitm-core` and `diting-sniffer-core`.
- An unconfigured host list means "intercept every public 80/443 host for an
  allowed UID" (the legacy default). Configuring a host list narrows
  interception to matching hosts/ports; it never expands it.

### Host scope, ALPN and protocols

- **Host scope**: `Mitm::set_host_list` / `Mitm::set_host_list_detailed` (also
  `Filter::set_host_list*` and FFI `diting_mitm_set_host_list*`) accept a
  Surge/Concord-style list: include/exclude entries (`-`, `!`, `@@`), optional
  ports (`host:443`, `host:0` for any port), exact names, `*.suffix`, `*`/`?`
  globs, IP literals and tokens such as `<ip-address>`, `<ipv4-address>`,
  `<ipv6-address>`, `<simple-hostname>`. Entries are evaluated in file order.
  The detailed API returns accepted entries and per-item parse diagnostics.
- **TLS sniffing**: the ClientHello parser reads incrementally up to 64 KiB,
  across TCP fragments and multiple TLS records, and extracts both SNI and ALPN.
  Any failure or timeout replays every peeked byte losslessly.
- **ALPN**: `MitmSettings::set_alpn_protocols("h2,http/1.1")` (or
  `set_enabled_alpn`) controls which protocols MITM will serve. The default is
  `h2` + `http/1.1`. A client that offers no ALPN is handled as HTTP/1.1; a
  client that offers only unsupported protocols is passed through untouched.
  Upgrade/WebSocket requests force HTTP/1.1 on the upstream leg.
- **HTTP**: both the client and upstream sides support HTTP/1.1 and HTTP/2.
  Sessions keep a small per-host upstream pool (HTTP/2 multiplexing; up to two
  idle HTTP/1.1 connections, 30 s idle timeout) and tunnel HTTP/1.1 upgrades
  (for example WebSocket) after a `101` response. Injection/rewrite rules only
  run on ordinary rewritable responses; hop-by-hop headers and no-body responses
  (HEAD/204/304/1xx) follow RFC semantics.
- **Upstream-first TLS**: the runtime completes the upstream TCP and TLS
  handshake (15 s default timeout) before answering the client with a minted
  certificate. Upstream failures, untrusted certificates, mTLS requests and EV
  certificates fall back to a byte-for-byte transparent relay; mTLS/EV refusals
  are recorded in the failure blacklist.

### Limits and degradation

`MitmState::set_limits_json` applies a partial camelCase JSON update; omitted
fields keep their current values and invalid input leaves the active snapshot
unchanged. `MitmSettings::set_limits` accepts the same struct directly and
`set_memory_pressure` sets only the pressure level.

| JSON field | Default | Meaning |
| --- | ---: | --- |
| `maxSessions` | `4096` | Concurrent intercepted sessions; extra flows fall back to transparent relay. |
| `firstByteTimeoutMs` | `5000` | Wait for the first client byte. |
| `clientHelloTimeoutMs` | `10000` | Wait for a complete TLS ClientHello. |
| `requestHeaderTimeoutMs` | `30000` | HTTP/1.1 request header read timeout. |
| `tlsHandshakeTimeoutMs` | `15000` | Upstream and client TLS handshake timeout. |
| `upstreamConnectTimeoutMs` | `15000` | Upstream TCP dial timeout. |
| `upstreamResponseHeaderTimeoutMs` | `30000` | Upstream response header wait timeout; exceeding it answers `504`. |
| `upstreamResponseBodyIdleTimeoutMs` | `30000` | Idle timeout between upstream response body frames; a stalled body closes the response. |
| `sessionIdleTimeoutMs` | `30000` | Idle session timeout. |
| `maxRequestBodyBytes` | `67108864` | Request body cap; larger requests get `413`. |
| `maxResponseBodyBytes` | `67108864` | Response body cap; declared-oversize responses get `502` and streamed bodies fail once the limit is crossed. |
| `maxDecompressedBytes` | `16777216` | Decompressed HTML injection cap; exceeding it fails the rewritten stream instead of buffering without bound. |
| `maxBodyTransforms` | `64` | Concurrent body transform limit. |
| `maxBodyTransformBytes` | `4194304` | Aggregate transform byte budget. |
| `pressure` | `"normal"` | `"normal"`, `"elevated"` (skip HTML injection) or `"high"` (also skip URL rewrites); forwarding continues. |

All limits are captured once per request/session snapshot, so a concurrent rule
or limit update is never observed half-applied by an in-flight request.
Write backpressure uses the same byte-credit mechanism as the tunnel: slow
clients queue at most `MAX_PENDING_WRITE` bytes, and overflow rejects writes with
an explicit abort/statistic instead of growing memory without bound.

### Failure circuit breaker and diagnostics

Upstream TLS failures, mTLS/EV refusals and client certificate rejections are
counted per host. Three generic failures within ten minutes (two for certificate
rejections) blacklist the host for seven days; the blacklist is persisted
atomically next to the CA in `mitm_blacklist.txt`, bounded to 16,384 entries /
1 MiB, and reloaded on start. `Filter::stats()`, `Filter::diagnostics()` and
`MitmState::diagnostics()` expose interception counts and reason histograms
without parsing log strings. Log lines and outcome strings stay compatible with
the previous Go implementation.

### FFI additions

The existing C ABI is unchanged. New symbols in `diting-mitm-core` (all payloads
use the versioned binary layout and are released with `diting_mitm_free_bytes`):

- `diting_mitm_set_host_list(handle, content, len) -> u32` — returns the number
  of accepted entries, or `0` when the list is rejected.
- `diting_mitm_set_host_list_detailed(handle, content, len, out, out_len) -> u32`
  — applies valid entries and writes the accepted count plus per-entry errors.
- `diting_mitm_diagnostics(handle, out, out_len) -> u32` — writes the filter
  statistics and reason histograms.

### Design notes and licensing

The HTTPS filtering, protocol, resource-limit and relay improvements follow
design ideas from the GPL-3.0-or-later Concord proxy kernel (incremental
ClientHello peeking, upstream-first TLS with transparent replay, host-scope
indexing, bounded session/body budgets, single-task relay with pooled buffers).
They were reimplemented on top of the existing `rustls(ring)` +
`x509-cert`/`p256` + `hyper` + `smoltcp` stack; no Concord source files are
vendored and no BoringSSL/QuickJS dependency was added. The workspace remains
licensed under GPL-3.0-or-later.

Recorded decisions for the open questions in the implementation plan:

1. **Default host scope**: keep "intercept all public 80/443 hosts for allowed
   UIDs" when no host list is configured; host lists are opt-in narrowing.
2. **Rewrite scope**: this work keeps the existing cosmetic/scriptlet/request/
   remove-param rules and does not add jq body rewrites or server-side scripts.
3. **TLS stack**: keep `rustls(ring)` + `x509-cert`/`p256` and reimplement
   needed mechanisms; no BoringSSL/`aws-lc`/`rcgen` switch.
4. **Performance acceptance**: compare same-machine same-build baselines using
   `docs/performance.md`; allocation counters and benchmark medians are the
   regression gate.

The independent host example exercises standalone DNS, a custom `PacketLink`,
socket protection, and UID/package callbacks against a local DNS server:

~~~sh
cargo run -p diting-runtime --example host
cargo test -p diting-runtime --example host
~~~

It needs no JNI or Android application crate. This crate currently uses workspace
path dependencies and remains `publish = false`, so it is ready for workspace or
repository integrations; external consumers need the dependency graph to be
published or vendored before a standalone Cargo dependency can be provided.
