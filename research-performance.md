# 性能问题排查（research-performance.md）

> 对应索引见 [research.md](research.md)。基于 `main`（5c41712）静态阅读，未运行基准测试；性能项按热路径影响排序。

---

## PERF-01 BufferPool::release_into 每次归还零填充整块缓冲区（中低）

**位置**：`diting-runtime/src/tunnel/buffer_pool.rs` `BufferPool::release_into`

**事实**：归还缓冲区时执行 `clear + resize(size, 0)`（16KB/32KB），即使数据长度由 `truncate` 管理、下次写入会覆盖。热路径每次 relay 数据块归还都会触发一次整块 memset。

**影响**：高吞吐 relay 场景下产生可观的额外内存带宽消耗（与 docs/performance.md 关注的确定性分配/CPU 基线相关）。

**建议**：仅 `clear()` 并保留容量（若 `Vec<u8>` 长度由写入决定），或改为基于长度跟踪的缓冲区；补充基准对比。

**置信度**：高。

> **核验标注（2026-12-30）**：`clear + resize(size, 0)` 的整块清零事实属实（`release_into` 在 `diting-runtime/src/buffer_pool.rs:94-95`，文件路径并非 `diting-runtime/src/tunnel/buffer_pool.rs`；relay 缓冲区经 `release`/`release_relay` 进入同一路径）。但“仅 `clear()` 并保留容量”不能直接落地：`acquire_chunk`/`acquire_relay` 返回的 `Vec<u8>` 长度约定为 `size`，调用方依赖该长度（`netstack/stack/tcp.rs:240-241` 使用 `&mut chunk[..want]`，`tunnel/relay.rs:454` 使用 `buffer.as_mut_slice()`，`buffer_pool.rs` 单测也断言 `again.len() == RELAY_BUFFER`）；若归还时只 `clear()`，下次取出的缓冲区长度为 0，会触发切片越界或读 0 字节。需同步改为在 acquire 时恢复长度，或改用显式长度跟踪的缓冲区接口。

---

## PERF-02 Netstack 每轮 poll 全量扫描 TCP flows 与 UDP bindings（中低）

**位置**：`diting-runtime/src/netstack/stack/tcp.rs` `collect_tcp_output_into`/`collect_tcp`、`diting-runtime/src/netstack/stack.rs` `collect`/`collect_udp`、`diting-runtime/src/tunnel/session/stack.rs`

**事实**：每轮 poll 遍历全部 TCP flows（上限 2048）检查可读/可写/关闭状态，以及全部 UDP bindings（上限 2048）做 drain；带 upload gate 的 relay flow 也会被反复处理（条件 `!flow.dirty && flow.upload.is_none() && ...` 无法跳过 upload gate flow）。

**影响**：flow 数量多时每 poll 开销线性增长，空轮询也付出全表扫描成本，影响隧道吞吐/延迟。

**建议**：维护 dirty/ready 集合（如 Vec/IndexSet 或每 flow 状态位），只处理活跃 flow；UDP 绑定使用事件驱动或按需扫描；基准测试验证。

**置信度**：高（源码结构）。

> **核验标注（2026-12-30）**：核心事实属实：`collect_tcp_output_into` 与 `collect_tcp` 均全量遍历 `self.tcp`，`collect_udp` 全量遍历 `self.udp`；带 upload gate 的 flow 因 `flow.upload.is_none()` 为假而每轮都进入处理分支（`netstack/stack/tcp.rs:215`）。仅位置需修正：`collect_udp` 定义在 `diting-runtime/src/netstack/stack/udp.rs:83`，`stack.rs` 只定义 `collect`；`tunnel/session/stack.rs` 每轮循环调用 `net.poll` 两次（`:75`、`:112`），因此 `collect_tcp`/`collect_udp` 每轮实际执行两次，`collect_tcp_output_into` 在 `dispatch_tcp_output` 中执行一次（`tunnel/session/tcp.rs:150`）。

---

## PERF-03 规则快照 prewarm_from 未在 runtime 应用规则时调用（低）

**位置**：`diting-policy-core/src/snapshot.rs` `prewarm_from`、`diting-runtime/src/policy.rs` `Policy::apply`

**事实**：规则更新构建新快照时未调用 `prewarm_from` 预热热缓存，导致每次规则更新后首个查询需要重新构建/查询结构。

**影响**：规则频繁更新时出现延迟抖动；低频更新场景影响小。

**建议**：在 `Policy::apply` 构建快照时调用 `prewarm_from`（或复用旧快照热项）。

**置信度**：高。

> **核验标注（2026-12-30）**：未在 runtime 应用规则时调用 `prewarm_from` 属实：`Policy::apply`（`diting-runtime/src/policy.rs:19-27`）只执行 `Snapshot::build`，`prewarm_from` 定义在 `diting-policy-core/src/snapshot/query.rs:62`（不在 `snapshot.rs`），仅在单测和 FFI 导出 `diting_policy_prewarm`（`diting-policy-core/src/ffi.rs:167-173`）中被调用，仓内无 runtime/宿主调用点。措辞上，`Snapshot::build` 仍会完整构建各规则索引，缺少预热只导致新快照的 `DecisionCache` 为空、热 key 在规则更新后首次查询重新走 `verdict` 计算，而非重新构建规则结构。

---

## PERF-04 IpRuleStore::blocked 线性扫描（低）

**位置**：`diting-runtime/src/engine/ip_rules.rs` `IpRuleStore::blocked`

**事实**：对每个 IP 线性遍历全部规则取最长前缀、同前缀 allow 优先，未使用前缀树/排序二分。规则多时每条 IP O(n)。

**影响**：规则数量大（数千条）且查询频繁时 CPU 开销明显；当前规则通常较小，影响有限。

**建议**：按前缀长度排序或构建 trie/区间索引；至少按前缀长度分桶。

**置信度**：高。

---

## PERF-05 MITM 每 host TLS 会话缓存开销（低）

**位置**：`diting-runtime/src/mitm/cert.rs` `server_config_for_alpn`/`sessions`

**事实**：每个 host 创建 `ServerSessionMemoryCache::new(256)`，配置缓存上限 1024；最坏 1024×256 会话对象常驻内存；淘汰配置时仅删除同 host 的 sessions（部分路径），存在内存放大。

**影响**：访问大量不同 HTTPS 域名时内存占用上升；属有界但偏大。

**建议**：共享会话缓存或按 LRU 淘汰 host 配置与对应 session；评估 256 是否必要。

**置信度**：中。

> **核验标注（2026-12-30）**：每 host 独立会话缓存与 1024 配置上限属实（`cert.rs:323-333` 创建 `ServerSessionMemoryCache::new(256)`，`MAX_CACHED_CONFIGS = 1024`）。需修正内存构成：rustls 0.23.46 的 `ServerSessionMemoryCache::new(256)` 通过 `LimitedCache::new(256)` 立即执行 `HashMap::with_capacity(256)` 与 `VecDeque::with_capacity(256)`（`rustls-0.23.46/src/limited_cache.rs:66-72`），放大来自每个 host 预分配 256 槽位容量，而非 256 个真实会话对象常驻（实际存储的会话条目最多 256/host）。另外配置淘汰时，若该 host 已无其他 ALPN 配置会同步移除其 sessions（`cert.rs:302-310`），并非仅部分路径清理；sessions 数量受配置缓存 host 数上限约束。

---

## PERF-06 负缓存 retain 与缓存命中重复解析（低）

**位置**：`diting-runtime/src/dns/negative.rs` `put`、`diting-runtime/src/dns/forward.rs`

**事实**：负缓存每次 `put` 对 4096 条做 `retain`（O(n)），满时直接 clear；forward 缓存命中时每次 `ParsedMessage::parse` 重新解析并重编码 `strip_ipv6_hints`；日志开启时缓存命中/stale 分支还会在 `log_row` 闭包内再次调用 `diting_dns_core::message::extract(&hit.wire)` 仅为获取 rcode，命中热路径多一次完整响应解析。

**影响**：高频查询/大量唯一域名下产生额外 CPU 分配；可用时间轮/环形队列或惰性清理优化。

**建议**：负缓存使用带过期堆/分片；缓存条目存储已解析结构或标记是否需要 strip。

**置信度**：中。

> **核验标注（2026-12-30）**：负缓存 `put` 的 `retain` 与满时 `clear`、`log_row` 中为取 rcode 再次 `extract(&hit.wire)`（仅日志开启时闭包才执行，`diting-runtime/src/engine/mod.rs:328-333`）均属实。需修正：缓存命中/stale 分支调用 `strip_ipv6_hints` 的 `ParsedMessage::parse` 与重编码并非每次发生，仅在 `engine.block_ipv6()` 为真且 qtype 为 HTTPS/SVCB/ANY（`forward.rs:296-310`）时才解析，且仅当确实剥离了 ipv6hint 才 `to_wire` 重编码；`block_ipv6` 默认关闭（`engine/mod.rs:151`）。

---

## PERF-07 DoH 连接池调优字段未接入（低）

**位置**：`diting-engine-core/src/resolver/doh.rs`、`diting-upstream-core/src/tuning.rs`

**事实**：`TUNING.doh_max_idle_conns` 字段存在但 builder 只使用 per_host 限制，未设置总空闲连接池限制（需复核 hyper builder 调用）。

**影响**：多 provider/多 host 场景下空闲连接数可能高于预期。

**建议**：将总池限制接入 builder 并测试。

**置信度**：中。

> **核验标注（2026-12-30）**：`TUNING.doh_max_idle_conns` 定义但未被使用、`DohClient::new` 只设置 `pool_idle_timeout` 与 `pool_max_idle_per_host` 属实（`doh.rs:39-44`）。补充：当前 `hyper-util 0.1.21` 的 legacy `ClientBuilder`/`Pool` 配置只有 `idle_timeout` 与 `max_idle_per_host`（`client/legacy/pool.rs` 的 `Config`），没有总空闲连接池上限 API，无法直接把总池限制接入 builder；需要额外封装/限制 provider 数量或降低 per-host 上限，或更换连接池实现。

---

## PERF-08 每请求/每查询的临时分配与全表扫描（低）

**位置与事实**

- `diting-runtime/src/mitm/privacy.rs:97` `RemoveParamStore::rewrite`：每次请求都构造 `applicable: Vec<&CompiledRule>` 并遍历全部规则；查询串为空/规则为空才提前返回。
- `diting-runtime/src/mitm/scriptlets.rs:255` `ScriptletStore::matches`：每个 HTML 响应都遍历 `by_host` 与 `exceptions_by_host` 全部条目做 `domain_matches`，而非按 host 索引或缓存结果。
- `diting-cosmetic-core/src/rules.rs:75` `host_suffixes`：每次 CSS 请求都分配多份 `String`；`Rules::render` 为每次请求重建 `HashSet` 并排序。
- `diting-safebrowsing-core/src/cache.rs:65` `lookup`：每次查询分配 `seen` Vec 与 `need_query` Vec；`store` 对每个 queried hash 全量扫描 received 过滤前缀（O(n*m)）。
- `diting-runtime/src/mitm/settings.rs:86` `log_http`：每次请求克隆一次 `Arc<dyn HttpLogSink>`。
- `diting-runtime/src/mitm/inject.rs:273` `InjectingReader::poll_read`：每次 poll 调用 `scratch.resize(READ_CHUNK, 0)`（长度通常不变但仍有边界检查开销），且每次读取都 `pending.clear()` + `extend_from_slice` 复制。

**影响**

请求/查询热路径上的小分配与全表扫描会放大 CPU 与内存压力，尤其在大量规则/大量请求场景；单项影响低，合并优化收益明显。

**建议**

- remove_param 与 scriptlet 在 `set_*` 更新快照时预编译 host→规则索引（与 request RuleIndex 类似），或对最近 host 做小型缓存；
- cosmetic 的 `host_suffixes` 可复用缓冲或按 host 缓存渲染结果（注意 payload_bytes 失效）；
- Safe Browsing 查询复用线程局部 Vec，或先按 prefix 分组再匹配；
- `log_http` 可直接持有引用避免每次克隆 Arc。

**置信度**：中（源码结构）。

> **核验标注（2026-12-30）**：前四项及第六项事实属实，但 `log_http` 一项不属实：`SettingsSnapshot::log_http`（`diting-runtime/src/mitm/settings.rs:69-86`）通过 `let Some(sink) = &self.http_log` 借用 sink，并未克隆 `Arc<dyn HttpLogSink>`；会克隆 `Arc<dyn HttpLogSink>` 的是未被请求路径调用的 `http_log()`（`:65-67`）。`MitmSettings::log_http`（`:330-340`）每次调用会克隆一次 `Arc<SettingsSnapshot>`（`self.snapshot()`），开销对象是快照 Arc 而非 sink Arc。此外各项行号与当前源码不符：`privacy.rs` 的 `rewrite`/`applicable` 在 `:73`/`:81`，`scriptlets.rs` 的 `matches` 在 `:221`（`by_host`/`exceptions_by_host` 遍历在 `:231-252`），`rules.rs` 的 `host_suffixes` 在 `:79`、`render` 在 `:44`，`safebrowsing-core/src/cache.rs` 的 `lookup` 在 `:58`，`settings.rs` 的 `log_http` 在 `:69`（`:86` 是函数结束花括号），`inject.rs` 的 `poll_read` 在 `:271`、`scratch.resize` 在 `:289`。

---

## PERF-09 开启 DNS64 后所有 AAAA 查询跳过 DNS 缓存（低中）

**位置**：`diting-runtime/src/dns/forward.rs:28-31`、`:215-235`（`maybe_synthesize` 分支）

**事实**：`forward` 定义 `dns64_active = qtype == TYPE_AAAA && engine.dns64().is_some()`，并在 `if cache.is_enabled() && !dns64_active` 时才查询缓存。只要配置了 DNS64（即使未开启/前缀为空？`engine.dns64().is_some()` 仅判断 Option 是否存在），所有 AAAA 查询都会跳过缓存命中/陈旧回退分支，直接进入负缓存与 `flight::resolve` 上游查询；合成路径 `dns64::maybe_synthesize` 每次还会再发起 A 查询并返回新渲染的响应，不把合成结果写入缓存。

**影响**：开启 DNS64 时，重复的 AAAA 查询（尤其 IPv4-only 域名）每次都命中不了缓存，需要向上游发 AAAA（可能再发 A）查询；高 QPS 下显著放大上游流量与延迟，也使缓存统计失真。

**建议**：缓存查询路径对 AAAA 也生效：若缓存命中且响应包含有效 AAAA，直接返回；若无有效 AAAA 再走合成；可将合成后的 AAAA 响应按 TTL 写入缓存（或在缓存条目中保存合成标志）。`dns64_active` 应以 `dns64.is_enabled()` 判断而非仅 `is_some()`。

**置信度**：高（源码逻辑）。

> **核验标注（2026-12-30）**：开启 DNS64 后所有 AAAA 查询跳过缓存查询/陈旧回退、每次合成再发 A 查询且合成结果不回写缓存属实；但“即使未开启”不属实：`Engine::set_dns64(false, ...)` 直接存入 `None`，`Some` 仅由 `Engine::new(true, prefixes)` 构造（`engine/config.rs:140-154`），因此当前 `is_some()` 等价于已启用，`is_enabled()` 判断只是防御性写法；`DnsConfig` 只有 `dns64: bool`（`diting-engine-core/src/config.rs:200`），`apply_dns_config` 传入空前缀 `&[]`，而空前缀仍会用 well-known prefix 合成（`dns64.rs:62-63` 测试及 `diting-dns64-core/src/engine.rs:61-66`），并非禁用。另两点补充：`maybe_synthesize` 直接调用 `flight::resolve(engine, &a_query)`（`dns64.rs:24-26`），该函数不查缓存，所以即使 A 记录已在缓存中也会再走上游解析；而原 AAAA 上游响应仍会被 `flight::resolve` 写入缓存（`flight.rs:81-83`），只是在 `dns64_active` 期间永远不会被读取。

---

## PERF-10 Netstack 对每个入站 TCP/UDP 包重复解析（低）

**位置**：`diting-runtime/src/netstack/stack.rs:126-205` `ingress`/`dispatch`、`diting-runtime/src/netstack/device.rs`

**事实**：`Netstack::ingress` 先解析 IP 头，再调用 `dispatch` 解析 TCP/UDP 头及 `TcpRepr::parse`/`UdpRepr::parse`（含校验和验证）以维护 flow/UDP 绑定，随后把原始 packet 压入 `IpDevice::rx`；`poll` 中 smoltcp `Interface::poll` 会再次解析 IP/TCP/UDP 并再次校验校验和。

**影响**：每个入站包在 netstack 线程内重复解析与校验，增加隧道每包 CPU；包速率高时（小包/UDP）开销明显。当前未做基准量化。

**建议**：评估将 flow 创建/跟踪改为基于 smoltcp 的 socket 状态或事件，或复用一次解析结果；至少在基准中量化重复解析占比。若保留双解析，可考虑在 dispatch 中跳过校验和验证（交由 smoltcp 统一校验）以降低重复计算。

**置信度**：高（调用结构明确）。

> **核验标注（2026-12-30）**：重复解析与重复校验属实：`Netstack::ingress`（`stack.rs:123-155`）解析 IP 头后，`dispatch`（`:180-242`）用默认 `ChecksumCapabilities`（TCP/UDP 均启用 rx 校验）解析并校验 TCP/UDP，随后 smoltcp `Interface::poll` 以设备默认 `ChecksumCapabilities`（`device.rs:46`，同样启用校验）再次解析并校验。位置需修正为 `ingress` `:123-155`、`dispatch` `:180-242`。细节：IPv4 头校验和只在 smoltcp 侧校验一次（`Ipv4Packet::new_checked` 只做长度检查），被重复校验的是 TCP/UDP 校验和。
