# 正确性问题排查：DNS 与解析器（research-correctness-dns.md）

> 对应索引见 [research.md](research.md)。基于 `main`（5c41712）静态阅读，未动态复现。
> 本文为原 `research-correctness.md` 拆分后的 DNS 协议、解析器、缓存、策略规则与独立服务部分；其余内容见 [research-correctness-runtime.md](research-correctness-runtime.md)。

---

## COR-01 UDP DNS 响应不截断、不处理 EDNS UDP size（中）

**位置**：`diting-runtime/src/standalone.rs:276`、`diting-runtime/src/tunnel/dnsflow.rs:24`、`diting-runtime/src/dns/forward.rs`、`diting-dns-wire/src/build/edns.rs:301` `truncate_udp`

**事实**：全仓库未调用 `truncate_udp`/`parse_opt` 做 UDP 响应裁剪。独立 DNS 服务 UDP 路径直接 `socket.send_to(&response)` 且忽略发送错误；netstack 的 UDP socket 发送缓冲为 4096 字节，`serve_udp` 通过 `Event::Datagram` 投递，超过缓冲或大响应会失败/被丢弃（计入 `udp_replies_dropped`）。客户端未带 EDNS 时响应也未按 512 字节截断并设置 TC 位。

**影响**：大响应（DNSSEC、大 TXT、多答案、TCP fallback 后的大报文）经 UDP 返回时可能被截断/丢弃，客户端收不到响应或收不到正确 TC 提示，表现为解析超时或失败。TCP 查询走 UDP 发送路径时同样受影响。

**建议**：在 UDP 响应出口统一调用 `truncate_udp(message, client_max)`（根据查询 OPT 的 UDP payload size，缺省 512，上限如 4096），超限时截断并置 TC；检查 `send_to` 结果并记录/计数。

**置信度**：高（调用缺失已 grep 确认）。

---

## COR-03 DoH 全量读取无流式上限；DoT 硬上限 4096 与 DoH 不一致（中）

**位置**：`diting-engine-core/src/resolver/doh.rs:90`、`diting-upstream-core/src/framing.rs:3` `DOT_MAX_RESPONSE_LEN = 4096`

**事实**：
- DoH `query` 先 `body.collect().await` 全量读入内存，再按 `TUNING.max_read_bytes` 截断；恶意/异常 DoH 服务器可在截断前返回超大 body 导致内存占用暴涨（受 hyper 默认与 TCP 流控约束，但无显式上限）。
- DoT 长度前缀解析限制 `length == 0 || length > 4096` 即拒绝；合法的大响应（DNSSEC、大 TXT，最大可达 65535）会被丢弃，且与 DoH 的 65535 级限制不一致。

**影响**：DoH 路径存在内存放大/DoS 面；DoT 路径对正常大响应误报失败并触发其他 transport 重试，影响可用性。

**建议**：DoH 用流式读取（`frame`/`body_mut().read`）并在超过 `max_read_bytes` 时立即中止；DoT 上限提升到 65535（或与配置一致），并保持与 DoH/TCP 统一。

**置信度**：高。

---

## COR-04 blocked_chain 的 allow 豁免过宽（低中）

**位置**：`diting-runtime/src/dns/forward.rs:261` `blocked_chain`

**事实**：

```rust
if qnames.iter().any(|qname| {
    engine.policy().evaluate(qname, app_name, qtype)
        .is_some_and(|verdict| verdict.reason == "__ALLOW__")
}) {
    return None;
}
```

只要任一 qname 命中显式 allow，整条 CNAME 链目标检查被跳过。多问题查询（QDCOUNT>1）时可用一个 allow 域作为陪衬，让另一问题的 CNAME 链指向阻断域而不被检查；即便单问题，设计上“allow QNAME 即允许其 CNAME 目标”是否合理也需确认（注释表明是有意行为）。

**影响**：多问题查询下可绕过链目标阻断；单问题下若上游 CNAME 目标被明确阻断，allow 源域会放行。

**建议**：改为按 qname 分别判断，仅对命中 allow 的 qname 跳过其自身链，或明确要求所有 qname 均 allow 才豁免；多问题查询场景建议拒绝或逐问题独立检查。

**置信度**：高。

---

## COR-05 并发去重仅以第一个问题作 key（中低）

**位置**：`diting-runtime/src/dns/flight.rs`

**事实**：`question_key(query)`（`diting-dns-wire/src/key.rs:22` `write_question_key`）只编码第一个 question；多问题查询 Q1 相同、Q2 不同时共享同一响应；`flight`、`NegativeCache` 与 DNS 缓存（`dns-cache-core` 也使用 `write_question_key`）均按第一问题作 key。

**影响**：waiter 收到的响应问题段与其查询不一致，可能被客户端丢弃或造成缓存/负缓存串扰。

**建议**：key 包含完整 question 列表，或对 QDCOUNT>1 不合并/直接拒绝。

**置信度**：高（与 SEC-10 关联）。

---

## COR-06 多问题查询阻断响应按第一问题构造（低）

**位置**：`diting-runtime/src/dns/mod.rs:83`、`diting-runtime/src/dns/forward.rs` `reply::block`、`diting-dns-core/src/reply.rs`

**事实**：`serve_for_client` 对每个问题调用 `blocked_question`，若第二个问题被阻断，调用 `reply::block(query, mode)`；而 `reply::block` 使用 `parse_query` 只取第一问题来构造答案名称，`reply::render` 回显全部问题但答案名按第一问题。

**影响**：多问题查询中第二问题被阻断时返回的阻断响应语义错乱（答案 owner 与问题不匹配）。

**建议**：多问题查询逐问题处理或直接 FORMERR；阻断响应确保问题段/答案 owner 一致。

**置信度**：中。

> **核验标注（2026-12-30）**：核心事实属实，但位置与影响表述需修正：`reply::block` 定义在 `diting-dns-core/src/reply.rs`，`diting-runtime/src/dns/forward.rs` 并未定义或直接调用它（由 `diting-runtime/src/dns/mod.rs` 的 `block()` 调用）。另外答案 owner 不匹配仅在自定义 IP 阻断模式（`RESPONSE_CUSTOM_IP`，默认模式）下出现；NXDOMAIN/REFUSED/NO_DATA 模式不生成答案记录，只回显全部问题。

---

## COR-12 DynamicBlocks 在 request_threshold=0 时无界增长（低，纵深防御）

**位置**：`diting-dns-core/src/block.rs:47` `response_for`、`:82` `escalated`、`:91` `entries.len() > MAX_ENTRIES`

**事实**：`escalated = entry.request_count > config.request_threshold`；若 `request_threshold=0`，首次请求即 escalated。代码在清理 `entries.len() > MAX_ENTRIES` 之前提前 `return RESPONSE_NX_DOMAIN`，导致 entries 持续增长且无法被清理（清理分支被跳过）。

**影响**：threshold=0 时每个新域名都会插入 entry 并立即返回 NXDOMAIN，entries 无界增长 → 内存耗尽。补充：`diting-config-core/src/dynamic.rs:27` 的 `DynamicBlock::normalized` 已将 `<1` clamp 为默认值 3，`diting-engine-core/src/config.rs` 的 runtime 配置路径也会再次 `.max(0)`，因此正常配置入口无法得到 0；仅直接调用 `diting-dns-core` API 或通过其 FFI 构造 `BlockConfig{request_threshold:0}` 时可能触发，故降级为低/纵深防御。

**建议**：在 `response_for` 返回前先执行容量清理（或插入前检查）；对 `request_threshold=0` 做防御性处理；补充测试。

**置信度**：高（源码路径已核对）。

---

## COR-13 DNS 缓存 TTL 偏移与元数据一致性（低）

**位置**：`diting-dns-cache-core/src/cache.rs`、`diting-dns-wire/src/response.rs`

**事实**：
- NXDOMAIN 且 answer_count>0（含 CNAME）时，`ttl_offsets` 选择 answer 偏移，authority SOA TTL 不随时间衰减；
- `put_keyed_meta` 不校验响应 question 与 key 一致性（依赖调用方 validate）；
- `import` 不校验 wire/键一致性。

**影响**：缓存负响应 TTL 语义不准确；直接 API/导入路径可注入与 key 不匹配的缓存条目。

**建议**：NXDOMAIN 的 TTL 依据 SOA MINIMUM/authority 计算；写入/导入时校验 question 与 key 匹配。

**置信度**：中。

---

## COR-14 strip_ipv6_hints 解析失败时原样返回（低）

**位置**：`diting-runtime/src/dns/forward.rs` `strip_ipv6_hints`

**事实**：`ParsedMessage::parse(&response)` 失败时直接返回原始响应；若上游响应含 ipv6hint 且解析失败（异常/截断），`block_ipv6` 不会剥离提示。

**影响**：罕见，仅在畸形响应时绕过 ipv6hint 清理；解析失败本身可能已导致其他错误。

**建议**：解析失败时对 HTTPS/SVCB 响应按失败处理（丢弃或返回 SERVFAIL），而非原样透传。

**置信度**：高。

---

## COR-15 解析路径宽松（低）

**位置**：`diting-dns-wire/src/build/parse.rs` `parse_question`、`validate`、`parse_sections`

**事实**：`parse_question` 非严格模式与 `validate`/`parse_sections` 使用宽松解析，可能接受截断/异常 question（例如问题段长度与实际不符、多余字节）。由于后续 `extract`/`response_chain` 有边界检查，未发现直接越界，但语义校验可能被绕过。

**影响**：可能接受不合法响应，影响校验强度；需评估是否可用于绕过问题匹配。

**建议**：对严格校验路径启用严格解析；补充截断/异常问题段测试。

**置信度**：中。

> **核验标注（2026-12-30）**：事实属实，但“位置”有误：`parse_question` 定义在 `diting-dns-wire/src/message.rs:58`，`validate`/`parse_sections` 定义在 `diting-dns-core/src/message.rs:121` / `:328`；`diting-dns-wire/src/build/parse.rs` 的 `ParsedMessage::parse` 使用的是严格模式 `parse_question(..., true)`，不属于宽松路径。宽松行为本身已核实：非严格 `parse_question` 在缺少 qtype/qclass 时以 0 补齐并返回 `wire.len()`；`parse_sections`/`validate` 忽略多余尾字节。

---

## COR-16 SVCB/CAA 解析细节不一致（低）

**位置**：`diting-dns-wire/src/build/parse_rdata.rs`

**事实**：
- CAA tag 未限制 ASCII/字母数字；
- `decode_svc_params` 允许重复/无序 key；
- SVCB target name 允许压缩（RFC 禁止但宽松解析）；
- `TYPE_SVCB` 在 `rd_length == 2`（缺 TargetName）时通过解析，而 `collect_alias_target` 要求 `>= 3`，两处一致性有偏差。

**影响**：异常报文可能导致解析结果与策略/链提取不一致；无直接内存安全问题。

**建议**：按 RFC 收紧校验并统一最小长度判断。

**置信度**：中。

> **核验标注（2026-12-30）**：前三点属实；第四点归属有误。`diting-dns-wire/src/build/parse_rdata.rs:129-135` 对 `TYPE_SVCB/TYPE_HTTPS` 调用 `unpack_name(wire, start + 2, end)`，当 `rd_length == 2` 时 `start + 2 == end`，`diting-dns-wire/src/name.rs:150-152` 的 `walk_name_labels` 因 `offset >= limit` 返回 `None`，因此 `parse_rdata` 实际拒绝该记录。接受 `rd_length == 2` 的是 `diting-dns-core/src/message.rs:269-279` 的 `extract` 和 `diting-dns-wire/src/response.rs:233-242` 的 `parse_answer`；要求 `>= 3` 的是 `diting-dns-wire/src/response.rs:274-277` 的 `collect_alias_target`（以及 `diting-dns-wire/src/chain.rs:196` 的 `response_chain`）。因此“两处一致性有偏差”仍成立，但应在 `extract`/`parse_answer` 与 `collect_alias_target`/`response_chain` 之间，而非 `parse_rdata`。

---

## COR-17 DoT 空闲连接无后台清理（低）

**位置**：`diting-engine-core/src/resolver/dot.rs` `DotPool::release`/`acquire`、`close_all`

**事实**：每 host 最多 4 个 idle 连接，`dot_idle_timeout_ms=15s` 仅在 `acquire` 时检查；某 host 不再查询时 4 个 idle 连接保留到 `close_all`/resolver 替换。

**影响**：长期占用 fd（最多 4/provider），资源泄漏轻微。

**建议**：后台定时清理或复用统一连接池超时机制。

**置信度**：中。

---

## COR-18 system_lookup 的 UDP→TCP fallback 未在返回前 validate（低）

**位置**：`diting-engine-core/src/resolver/schedule.rs:114` `system_lookup`、`diting-engine-core/src/resolver/plain.rs:30` `query_udp`/`query_tcp`

**事实**：`plain::query_udp` 在 UDP 截断时调用 `query_tcp` 并直接返回其响应；`schedule::attempt` 会统一 `validate`，但 `system_lookup` 直接调用 `plain::query`，没有外层 `attempt` 校验，因此 TCP fallback 响应未校验。

**影响**：系统 DNS 通常本地可信，但若系统 DNS 被篡改/异常，TCP fallback 响应可绕过 ID/问题校验。

**建议**：`plain::query_udp` 在 TCP fallback 返回前 validate，或 `system_lookup` 统一 validate。

**置信度**：中。

---

## COR-19 ParsedMessage::truncate_to 返回值不严谨（低）

**位置**：`diting-dns-wire/src/build/parse.rs:224`

**事实**：`truncate_to` 去掉所有 additionals/authorities/answers 后，若仍超过 `max` 仍可能返回 `true`（未最终检查 header+questions 是否 ≤ max）；当前 runtime 未调用该方法。

**影响**：未来使用该 API 时可能产生超长 UDP 响应。

**建议**：最终检查 `len <= max` 再返回 true；或补充文档说明。

**置信度**：中。

---

## COR-21 reply::rewrite_cname 复制所有同 qtype 记录（低）

**位置**：`diting-dns-core/src/reply.rs` `rewrite_cname`、`render`、`decode_reply`

**事实**：`rewrite_cname` 复制 `resolved_wire` 中所有同 qtype 的 A/AAAA 记录，不校验 owner 是否属于目标链，也不校验响应 question/ID；调用方 `standalone_rewrite` 通过 `resolver.resolve(target_query)` 获取已 validate 的响应，因此正常路径风险低。`render` 对 A/AAAA 直接写 rdata 不校验长度（内部构造安全，但 FFI `decode_reply` 可构造任意 rdata）。

**影响**：FFI 输入或异常响应下可能生成 owner 不匹配的答案；需确认 FFI 暴露面。

**建议**：校验 owner 归属与 rdata 长度；对 FFI 输入做边界校验。

**置信度**：中。

> **核验标注（2026-12-30）**：`rewrite_cname` 复制全部同 qtype 记录、不校验 owner/question/ID 属实；`render` 对 A/AAAA 不校验 rdata 长度也属实。但“FFI `decode_reply` 可构造任意 rdata”不准确：`decode_reply` 位于 `diting-dns-core/src/payload.rs:177`，并非 `extern "C"` 导出，全仓仅测试调用；`diting-dns-core/src/ffi.rs` 没有接受 `ReplyPlan` 负载再 `render` 的接口。现有 FFI `diting_dns_reply_rewrite_cname` 中，复制的 A/AAAA rdata 还经过 `rewrite_cname` 的 4/16 字节长度过滤（`diting-dns-core/src/reply.rs:177-180`），CNAME 目标经 `pack_name` 校验。因此该 rdata 长度风险目前不构成 FFI 暴露面，仅限内部构造 `ReplyPlan`。

---

## COR-22 extract 与 response_chain 名称规范化不一致（低）

**位置**：`diting-dns-core/src/message.rs` `extract`、`diting-dns-wire/src/chain.rs` `response_chain`/`read_name`

**事实**：`extract` 对 CNAME/SVCB 使用 `unpack_name`（转义展示形式），`response_chain` 使用 `read_name`（规范化 hostname）；链目标虽会 trim/lower/strip dot，但反斜杠转义可能保留，影响策略匹配。runtime `forward` 使用 `response_chain`，`extract` 用于其他调用/FFI。

**影响**：特殊字符/转义域名在策略匹配或日志中表现不一致，可能绕过/漏匹配。

**建议**：统一规范化函数（IDNA/转义规则）并复用于两条路径。

**置信度**：中。

---

## COR-23 schedule::finish 在上游全失败且错误为空时返回空响应（低）

**位置**：`diting-engine-core/src/resolver/schedule.rs` `finish`

**事实**：`Outcome::Event(event)` 且 `!race.success` 且 `race.error_message.is_empty()` 时返回 `Ok(Vec::new())`。调用方 `flight` 得到空响应，`extract` 返回 None → SERVFAIL；逻辑上把“全失败”表达为成功空响应。

**影响**：调用方需额外处理空响应，日志/错误信息不准确；当前路径最终仍返回 SERVFAIL，功能影响低。

**建议**：返回明确的错误结果，或在 finish 层生成 SERVFAIL；补充测试。

**置信度**：中。

---

## COR-28 resolve_domain 未做 rebinding 防护与 CNAME 链策略检查（低）

**位置**：`diting-runtime/src/engine/resolve.rs:52` `resolve_domain`

**事实**

`resolve_domain` 做域名规范化、rewrite、`filter_dns && policy` 阻断、上游响应 `extracted.blocked` 与 `ip_rules_blocked` 检查，但没有：

- `engine.rebinding_protection()` + `privacy::any_private` 检查；
- `forward::blocked_chain` 对 CNAME/HTTPS 链目标的策略检查。

而 `dns/forward.rs` 的正常解析路径包含这两项。

**影响**

通过 `resolve_domain`/`resolve_domain_blocking` API（FFI/应用内解析）解析时，允许域若 CNAME 到被阻断域，或解析到私网地址（开启 rebinding 防护时），仍会返回 IP，绕过与 DNS 转发路径一致的策略。

**建议**

- 抽取 forward 中的响应校验逻辑为公共函数，`resolve_domain` 复用；
- 至少补充 rebinding 与 chain 检查并添加测试。

**置信度**：高（两条路径代码已对比）。

> **核验标注（2026-12-30）**：`resolve_domain` 缺少 rebinding 防护与 `blocked_chain` 链目标检查属实，正常 `forward` 路径确有这两项。补充修正：`diting-runtime` 内没有任何 `extern "C"` 导出，`resolve_domain`/`resolve_domain_blocking` 是 Rust 公开 API，仓库内除 `resolve_domain` 的单测外未见调用；是否经 FFI 暴露取决于仓库外宿主集成。

---

## COR-29 Standalone TCP 读错误被当作成功处理，且缺少查询速率限制（低）

**位置**：`diting-runtime/src/standalone.rs:307`、`:325` `serve_tcp_connection`

**事实**

`serve_tcp_connection` 读取查询体时使用：

`<`<`rust
if tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query))
    .await
    .is_err()
{
    return Ok(());
}
`<`<`

`timeout(...).await` 返回 `Ok(Err(UnexpectedEof/ConnectionReset))` 时 `.is_err()` 为 false，不会返回，而是用零初始化的 `query`（部分/全零）继续调用 `serve_for_client`。另外 standalone TCP 连接只做 accept 时的 `allow_client` 速率限制，未像 `tunnel/dnsflow::serve_tcp` 那样对每条查询调用 `allow_connection_rate(BucketKind::Query, ...)`；单条已建立连接可无限流水线查询（仅受 15s 读超时约束，每读到新数据超时重置）。

**影响**

异常断连时处理垃圾查询/产生错误响应或日志；单连接可绕过查询速率限制进行 DNS 放大/DoS。

**建议**

- 改为 `match tokio::time::timeout(...).await { Ok(Ok(_)) => {}, _ => return Ok(()) }`；
- 在每次查询前调用 `engine.allow_connection_rate(BucketKind::Query, ...)`（与 dnsflow 一致），或增加每连接并发/速率限制。

**置信度**：高。

---

## COR-34 set_rewrite_rules 空负载无法清空重写规则（低）

**位置**：`diting-runtime/src/engine/config.rs:70` `set_rewrite_rules`

**事实**

`set_rewrite_rules` 在 `payload.is_empty()` 时直接 `return`，不会把 `rewrites` 替换为空表。其他设置接口（如 `set_request_rules`）对空负载会清空规则。若调用方通过空字符串下发“清除重写”，旧重写规则会继续生效。

**影响**

配置无法通过空负载撤销重写规则，行为与其他规则接口不一致；可能是调用方预期之外的残留。

**建议**

确认 API 语义：若空负载表示清空，则改为 `rewrites.publish(RewriteTable::build(&[]))`；若有意忽略，则在接口文档中说明。

**置信度**：中（需确认调用约定）。

---

## COR-35 upstream 长度前缀对 >65535 的查询静默截断（低）

**位置**：`diting-upstream-core/src/framing.rs:8-20` `frame_into`/`encode_length_prefixed`、`diting-upstream-core/src/ffi.rs:89-108` `diting_upstream_frame`

**事实**：`frame_into` 先检查 `out.len() < query.len() + 2`，然后用 `(query.len() as u16).to_be_bytes()` 写长度前缀并复制整个 `query`。当 `query.len() > 65535` 时长度前缀按 16 位回绕（如 65536 → 0），而数据仍完整写入；`encode_length_prefixed` 复用同一函数；FFI `diting_upstream_frame` 不校验 `query_len <= 65535`，直接返回写入字节数。

**影响**：调用方传入超长查询时会生成前缀与实际数据不一致的 TCP DNS 帧，上游按错误长度读取，可能造成解析失败或帧同步错乱。运行时正常 DNS 查询受 65535 限制，影响主要在 FFI/公共 API 误用。

**建议**：`frame_into` 对 `query.len() > u16::MAX` 返回 `None`，FFI 返回 `RESULT_BAD_ARGUMENT`；补充边界测试（65535/65536）。

**置信度**：高。

---

## COR-38 缓存命中路径丢失 upstream_dns blocked 分类（低）

**位置**：`diting-runtime/src/dns/forward.rs:28-120`（缓存命中/陈旧分支）、`diting-runtime/src/dns/flight.rs:80-90`（`cache.put`）、`diting-dns-core/src/answer.rs` `inspect`

**事实**：`extract` 的 `blocked` 表示响应中所有 A/AAAA 记录均为 0.0.0.0/::/回环地址（上游 sinkhole）。`flight::resolve` 在 leader 拿到成功响应后先执行 `engine.cache().put(query, response)`，随后 `forward` 才检查 `extracted.blocked`（记录 `blocked_by=upstream_dns` 并 `note_query(true)`）；缓存命中与 stale 分支只检查 `ip_rules_blocked`、`blocked_chain`、`rebinding_protection`，没有检查 `extracted.blocked`，而是按普通命中记录 `note_query(false)` 与 `cache_hit=HIT/STALE`。

**影响**：同一 sinkhole 响应首次未命中会被记为 blocked/upstream_dns，后续缓存命中则记为正常放行，统计与日志分类不一致；若上层依赖 blocked 标记做告警/统计会漏报。客户端收到的地址本身未变（仍可能被 ip_rules/rebinding 拦截）。

**建议**：缓存 `Hit` 中保存 `blocked` 标志（或在命中路径重新调用 `extract/inspect`），保持命中与未命中的日志/统计语义一致；或对 `blocked` 响应不写入缓存。

**置信度**：高。

---

## COR-41 build_query/validate_domain 接受空白、控制字符与非 ASCII 字节（低）

**位置**：`diting-engine-core/src/resolver/mod.rs:280-320` `build_query`/`validate_domain`/`encoded_name_len`

**事实**：`encoded_name_len` 只检查域名非空、各 label 非空、label 字节数 ≤63、总长度 ≤255；`build_query` 随后把 label 原始字节直接写入 wire。它不拒绝空格、控制字符（如 `\x00`/`\n`）、`@` 等非法字符，也不像 sniffer 那样把非 ASCII 域名转成 punycode；非 ASCII UTF-8 多字节会被按字节直接编码成 DNS label。

**影响**：`resolve_name`/rewrite 目标/`resolve_domain` 传入非法域名时生成畸形 DNS 查询或与真实 IDN 表示不一致，上游返回 FORMERR/失败；若域名来自配置或外部输入，错误被推迟到解析阶段才暴露。

**建议**：按主机名规则校验 ASCII 字符集（或调用 `diting-name-core` 做 IDNA/punycode 规范化并拒绝控制字符/空白）；补充非法域名测试。

**置信度**：高。

---

## COR-43 validate/extract/parse_response 静默接受声明记录数多于实际字节的截断响应（中）

**位置**：`diting-dns-core/src/message.rs:121-175` `validate`、`:328-380` `parse_sections`、`:175-210` `extract`、`diting-dns-wire/src/response.rs:85-105` `parse_response`

**事实**：三处遍历记录时都在 `offset == wire.len()` 时直接 `break`，没有核对声明的 `ANCOUNT/NSCOUNT/ARCOUNT` 是否已全部解析：

- `parse_sections`（`message.rs:356`）提前退出后仍返回 `Some(Sections)`，`validate` 只比较 ID、QR、question 与 rcode，于是 `ANCOUNT>0` 但实际字节在 question 后就结束的响应会被判为 `ACCEPTED`；
- `extract`（`message.rs:198`）同样提前退出并返回 `Some(Extracted)`，只得到部分或空地址列表；
- `parse_response`（`response.rs:101`）同样 `break`，且 `meta.answer_count = parsed_answers` 记录的是实际解析数而非声明数。

**影响**：上游/中间人/异常代理返回截断的 NOERROR 响应（例如 ANCOUNT=1 但缺少记录）时会被视为成功，`forward` 返回畸形或空答案；`cache.put` 调用 `parse_response` 后看到 `answer_count == 0`，在启用负缓存时会把它当作 NODATA 负缓存（或把部分记录响应按不一致的 ANCOUNT 缓存），造成该域名一段时间内解析错误/缓存污染。

**建议**：循环结束后若 `offset != wire.len()` 或已解析记录数小于声明数，应返回 `None`/`INVALID_RESPONSE`；三处统一使用严格记录计数检查，并补充 ANCOUNT/NSCOUNT/ARCOUNT 大于实际记录的测试。

**置信度**：高（代码路径明确）。

---

## COR-44 策略路由规则以 `.` 开头的后缀模式未校验标签边界，误匹配非子域主机（低）

**位置**：`diting-policy-core/src/route.rs:40-54` `domain_matches`

**事实**：`MatchKind::Domain` 匹配中，`pattern.strip_prefix(".")` 分支返回 `host.ends_with(rest) && host.len() > rest.len()`，没有检查 `rest` 前面是否是标签分隔符。对模式 `.example.com`，`notexample.com`、`xexample.com` 都会命中；模式 `"."` 时 `rest` 为空，任何非空 host 都命中。相邻的 `*.example.com` 分支则正确检查了前一字节为 `.`。

**影响**：`evaluate_route` 是公开 API（当前 runtime 未见调用），使用 `.domain` 形式做按域名路由/分流时会把不相关域名误路由到指定 upstream/outbound，可能造成流量走错出口或绕过代理策略。

**建议**：`.` 分支要求 `host == rest` 或 `host.ends_with(&format!(".{rest}"))`（并拒绝空 `rest`）；与 `*.`/裸域分支共用边界检查；补充 `notexample.com`/`xexample.com` 测试。

**置信度**：高。

> **核验标注（2026-12-30）**：`.example.com` 后缀分支缺少标签边界检查属实（`notexample.com`、`xexample.com` 均会命中，`diting-policy-core/src/route.rs:51-52`）；但“模式 `.` 时 rest 为空、任何非空 host 都命中”不属实：`domain_matches` 在 `route.rs:41` 先执行 `trim_end_matches('.')`，模式 `"."` 会变成空串并在 `route.rs:43-45` 直接返回 `false`，不会进入 `strip_prefix(".")` 分支。

---

## COR-45 策略规则与禁用规则模式未去除尾部根点，带尾点规则不生效（低）

**位置**：`diting-policy-core/src/snapshot.rs:89-92` `disabled_rules`、`:458-470` `collect_patterns`、`diting-policy-core/src/tables.rs:73` `parse_inverted`、`diting-policy-core/src/special.rs:38` `SpecialRule::parse`、`diting-policy-core/src/glob.rs`/`wildcard_index.rs`

**事实**：查询域名在 `Snapshot::answer` 中经 `normalize_domain` 去掉尾部根点，但规则侧：

- `collect_patterns`、`parse_inverted`、`disabled_rules` 使用 `go_lower_trim`，仅去空白/转小写，不去尾点；
- `SpecialRule::parse` 的非正则模式仅 `go_lower` 与 `go_trim_space`，同样保留尾点；
- 因此 `globalBlock/globalAllow/appRules/inverted/specialBlock/disabledRules` 中写成 FQDN 形式 `example.com.` 的规则存成带点键，无法与规范化后的 `example.com` 匹配；`WildcardMatcher` 虽然对 `*.foo.` 的 `base_domain` 去点，但 `WildcardIndex` 对尾点模式返回不匹配（现有测试明确记录了该 quirk）。

**影响**：用户从规则文件/配置导入带尾点的域名规则时，阻断或放行规则静默失效，造成漏拦或误拦；与 Go 侧测试辅助函数使用 `go_lower_trim_dot` 的预期不一致。

**建议**：规则解析统一对域名模式使用 `go_lower_trim_dot`（正则模式除外），包括 `disabled_rules` 与 appRules 中的域名；修正 `WildcardIndex` 尾点模式的索引行为或至少保持一致；补充带尾点规则的匹配测试。

**置信度**：高（代码路径明确）。

---

## COR-46 多问题查询仍命中本地资源/DDR/CNAME 重写的单问题分支（低）

**位置**：`diting-runtime/src/dns/mod.rs:78-130`

**事实**：`serve_for_client` 在 `infos.len() > 1` 时先逐问题执行 `blocked_question`，注释说明“single-question paths below (local asset, rewrite, DDR) only apply to the first question, so they are skipped here”；但循环结束后代码仍无条件检查 `domain == LOCAL_ASSET_HOST`、`DDR_HOST/DDR_SUFFIX` 和 `engine.rewrites().lookup(&domain)`，其中 `domain` 是第一个问题。

**影响**：多问题查询若第一个问题是 `local.pwhs.app`、`_dns.resolver.arpa` 或命中重写规则，会返回只回答第一问题的本地/重写响应（`reply::render` 回显所有问题），与注释和单问题语义不一致；本地重写路径还会先于普通转发返回。属低概率边界行为。

**建议**：在 `infos.len() > 1` 分支后直接跳转到通用转发/策略流程，或把这些单问题分支显式包在 `infos.len() == 1` 条件内；补充多问题 + local/rewrite/DDR 的测试。

**置信度**：高。

---

## COR-47 DNAME 可达性闭包每轮只重写一个匹配名，多 QNAME/后缀场景可能提前终止漏判（低）

**位置**：`diting-dns-wire/src/chain.rs:391-433` `reachable_set`

**事实**：`reachable_set` 的 DNAME 分支在每轮循环中用 `reachable.iter().find(...)` 找出一个满足后缀条件的名字并重写后插入；若 `HashSet` 迭代首先选中的名字其重写结果已存在（例如重复处理同一个名字），两个 `insert` 都返回 false，`progressed` 保持 false，外层循环即返回，尽管 `reachable` 中可能还有另一个同后缀名字尚未重写。多问题查询或一个 DNAME 覆盖多个可达名字时，后续重写目标不会进入可达集。

**影响**：DNAME 后的别名目标可能不被 `response_chain` 纳入 `targets`，导致链策略检查漏掉本应可达的目标；属罕见 DNS 形态。

**建议**：DNAME 分支对 `reachable` 中所有匹配后缀的名字批量重写（收集快照后处理），或每次重写所有匹配项；避免依赖 `HashSet` 的单次 `find` 结果决定收敛。

**置信度**：中高（逻辑路径明确，需多匹配名/DNAME 组合触发）。

> **核验标注（2026-12-30）**：结论（DNAME 分支每轮只重写一个匹配名，多个同后缀可达名时其余名字不会进入可达集）属实，但所述失败机制不成立：进入 `diting-dns-wire/src/chain.rs:396` 的 DNAME 分支前，`chain.rs:389` 已保证 `!reachable.contains(&target.name)`，因此 `chain.rs:411` 的 `reachable.insert(target.name.clone())` 必然返回 `true`，`progressed` 不可能因“两个 insert 都返回 false”而保持 false。实际漏重写的原因是首轮插入 `target.name` 后，下一轮同一 target 在 `chain.rs:389` 直接 `continue` 被跳过，`find` 不会再去重写其余同后缀名字；同时 `find` 每轮也仅选一个名字。

---

## COR-54 DNS extract 将 authority 段记录当作 answer 记录处理（中低）

**位置**：`diting-dns-core/src/message.rs:175-300` `extract`

**事实**：`extract` 计算 `answer_end = answer_count + authority_count`，在 `for index in 0..total` 中把所有 `index < answer_end` 的记录都按 answer 处理：A/AAAA 写入 `extracted.addresses`，CNAME/SVCB/HTTPS 写入 `chain_targets`；只有 `index >= answer_end`（additional）才仅检查 OPT。因此 authority 段的 A/AAAA/CNAME/SVCB/HTTPS 会被计入 `ips`/`resolved_ips`、`blocked`、`chain_targets` 以及 `remember_answers` 的地址。严格元数据解析 `diting-dns-wire/src/response.rs` 的 `parse_response` 只对 `index < answer_count` 调用 `parse_answer`，authority 仅解析 SOA，两者行为不一致。

**影响**：若 authority 段包含 A/AAAA（如 `0.0.0.0`/`::1`、私网 IP 或无关 glue），会被误判为上游封禁/rebinding/`ip_rules` 命中，或污染 `DomainMap` 与 `chain_targets`；正常 NS/SOA 权威记录不受影响，但异常或恶意上游/非标准服务器可触发误阻断或错误归属。属中低。

**建议**：仅对 `index < answer_count` 提取 answer 记录；authority/additional 如需提取地址或别名，必须按 owner 与 QNAME 可达性过滤并明确用途；补充 authority 段含 A/AAAA 的测试。

**置信度**：高（索引范围与 `parse_response` 对比明确；实际影响取决于响应是否在 authority 放地址记录）。

---

## COR-55 remember_answers 多问题响应把所有地址归属到首个 QNAME（低）

**位置**：`diting-runtime/src/dns/mod.rs:26-51` `remember_answers`

**事实**：`remember_answers` 用 `query_infos(query).into_iter().next()` 只取第一个问题名 `info.name`；随后 `extract(response)` 遍历整个 answer（按 COR-54 还包含 authority）段的所有 A/AAAA，并把每个地址都以 `engine.domains().remember(ip, &info.name, record.ttl)` 记录到首个问题名。多问题查询（QDCOUNT>1）转发后响应若包含第二个问题的地址记录（或 CNAME/附加可达地址），这些 IP 会被映射到第一个域名；`forward` 对多问题仅按 `qnames` 做链/allow 检查，未按问题拆分响应。

**影响**：`DomainMap` 的 IP→host 映射被错误域名覆盖（TTL 30s~1h），后续 `proxy_target` 在代理路由且未嗅探到 host 时可能用错误域名作为代理目标（连接错误站点/日志归属错误）；正常单问题响应不受影响，多问题查询在标准解析器中少见但可被客户端构造。

**建议**：多问题查询的响应不写入 `remember_answers`（或按 answer owner 与问题匹配后再记录）；补充多问题查询的 `DomainMap` 测试。

**置信度**：高（代码路径明确；实际影响取决于多问题查询响应内容与代理路由）。
