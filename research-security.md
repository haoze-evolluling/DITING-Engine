# 安全问题排查（research-security.md）

> 对应索引见 [research.md](research.md)。所有条目均来自当前 `main`（5c41712）静态代码阅读，尚未动态复现；`置信度` 表示对代码行为判断的把握，`可利用性` 需结合部署模式（透明代理/独立 DNS/仅 MITM）评估。

---

## SEC-01 DNS64 合成路径绕过 IP 规则、上游封禁与 CNAME 链检查（高）

**位置**

- `diting-runtime/src/dns/dns64.rs:9` `maybe_synthesize`
- `diting-runtime/src/dns/forward.rs:178`（ip_rules 检查）、`:186`（blocked_chain）、`:201`（rebinding）、`:215`（调用 dns64）

**代码事实**

`forward` 对上游返回的 AAAA 响应依次做 `extracted.blocked`、`engine.ip_rules_blocked`、`blocked_chain`、`rebinding_protection` 检查，然后才调用 `dns64::maybe_synthesize`。当 AAAA 无有效地址时，`maybe_synthesize` 内部执行：

```rust
let a_query = crate::resolver::build_query(domain, TYPE_A).ok()?;
let (a_response, _shared, _provider) =
    crate::dns::flight::resolve(engine, &a_query).await.ok()?;
let a_extract = extract(&a_response)?;
let v4 = first_ipv4(&a_extract.ips)?;
let synthesized = Ipv6Addr::from(dns64.map(v4)).to_string();
let wire = reply::rewrite_ip(query, &synthesized)...
```

该路径直接调用 `flight::resolve`，不经过 `forward` 对 A 查询的以下判断：

1. `extracted.blocked`（上游返回 0.0.0.0/回环等封禁地址的识别）；
2. `engine.ip_rules_blocked(...)`（用户配置的 IP 黑名单）；
3. `blocked_chain`（A 记录若经 CNAME 指向被策略阻断的域名）；
4. `rebinding_protection`（私网/回环重绑定检查）；
5. 合成出的 IPv6 地址本身也没有再做 `ip_rules_blocked` 检查。

**影响**

开启 DNS64 且 `filter_dns` 生效时，攻击者/被允许域名可通过返回指向内网或黑名单 IP 的 A 记录，让客户端收到 `64:ff9b::<v4>` 的 AAAA 合成结果。由于连接层（gate/relay/MITM）只按域名做策略判断、不再检查 IP 规则，IP 黑名单、rebinding 防护和 CNAME 链阻断对 AAAA→DNS64 路径失效。

**建议修复**

- 将 A 记录解析纳入与普通查询一致的检查函数（提取公共的 `evaluate_response`），至少对 A 响应执行 `blocked`、`ip_rules_blocked`、`blocked_chain`、`rebinding_protection`；
- 在 `maybe_synthesize` 返回前，对合成 IPv6 地址和原始 IPv4 再做一次 `ip_rules_blocked`；
- 补充单元测试：A 指向黑名单 IP、A 经 CNAME 指向阻断域、A 指向私网地址 + DNS64 开启时的 AAAA 行为。

**置信度**：高（代码路径明确）；**待动态验证**：需要构造启用 DNS64 的配置复现。

> **核验标注（2026-12-30）**：核心事实属实：`maybe_synthesize`（`diting-runtime/src/dns/dns64.rs:24-32`）直接调用 `flight::resolve` 解析 A 记录，后者只走 `run_resolver`（`diting-runtime/src/dns/flight.rs:80,107-127`），不经过 `forward` 的 `extracted.blocked`、`ip_rules_blocked`、`blocked_chain`、`rebinding_protection` 检查，合成后的 IPv6 也未再做 `ip_rules_blocked`；`flight::resolve` 还会把该 A 响应写入缓存（`flight.rs:81-83`）。需修正/补充：1) `forward.rs` 中 `blocked_chain` 调用位于 `:189-195`（非 `:186`），`ip_rules_blocked` 在 `:177-178`、`rebinding_protection` 在 `:200-201`、`maybe_synthesize` 在 `:214-215`；2) `extracted.blocked` 仅在回答中所有 A/AAAA 记录均为 0.0.0.0/:: 或回环地址时为真（`diting-dns-core/src/answer.rs:48`），并非“任一封禁地址”；3) `ip_rules_blocked` 与 `blocked_chain` 本身要求 `filter_dns()` 为真（`diting-runtime/src/engine/ip_rules.rs:169-172`、`forward.rs:268`），但 `maybe_synthesize` 的调用不受 `filter_dns()` 控制（`dns/mod.rs:163-164,182` 两条路径都会进入 `forward`），且 `extracted.blocked` 与 `rebinding_protection` 在 `forward` 中也不受 `filter_dns()` 控制，因此即使 `filter_dns()` 关闭，DNS64 合成路径仍会跳过 A 记录的 `upstream_dns` 封禁与 rebinding 检查（IP 规则/链检查在 `filter_dns()` 关闭时本就不生效）。

---

## SEC-02 MITM 请求目标与 Host/SNI 不一致导致策略检查与上游 Host 脱节（高）

**位置**

- `diting-runtime/src/mitm/http.rs:184` `target()`
- `diting-runtime/src/mitm/http.rs:201` `normalize_request()`
- `diting-runtime/src/mitm/session.rs:713` `absolute_request()`
- `diting-runtime/src/mitm/session.rs` `handle()` 中 `blocked_by`/`remove_params`

**代码事实**

1. `target()` 优先使用请求行 URI 的 authority；不存在时使用 `Host` 头；再退回 flow host。`blocked_by`、请求规则、参数移除、日志域名都以该返回值作为 host。
2. `normalize_request()` 只把 URI 改成 `path_and_query`，并仅当 `Host` 头缺失时才按 `host:port` 补写；**已有 `Host` 头原样保留**。
3. HTTP/1.1 上游请求复用该 `Host` 头；HTTP/2 上游路径 `absolute_request()` 直接取 `Host` 头作为 `:authority`，缺失时才退回 `self.authority()`（SNI 主机）。

因此客户端可发送：

```http
GET http://allowed.example/ HTTP/1.1
Host: blocked.example
```

策略检查看到的是 `allowed.example`，但实际发给上游的 `Host` / `:authority` 是 `blocked.example`。同时当 SNI 与 `Host` 不一致时（例如 TLS 连接到允许域，但 HTTP `Host` 为另一域名），请求规则、敏感域名排除、日志归属均以不一致的 host 判定。

**影响**

- **域名策略/请求规则绕过**：被阻断的虚拟主机可借助被允许的 URI authority 通过策略检查（尤其在共享 IP/CDN、反向代理场景，上游按 Host 路由，形成域前置效果）。
- **敏感域/排除域处理不一致**：若某些域因敏感而不应被 MITM 或不应注入脚本，客户端可通过 SNI/Host 不一致绕过判定（需结合 `diting-mitm-core` 的 host scope/sensitive 规则进一步确认影响面）。
- **日志与审计失真**：记录的是 URI authority 而非实际上游 Host。

**建议修复**

- 在 `normalize_request` 中统一 `Host` 与最终目标：要么强制用已校验的 host 重写 `Host`/`:authority`，要么当 URI authority 与 `Host`、SNI 不一致时直接拒绝请求（400）；
- 对绝对 URI 形式请求，同时校验 URI authority 与 `Host` 一致；
- 在 MITM 入口处对 SNI/Host 不一致做明确策略（拒绝或按最严格域名检查）。

**置信度**：中高（`target`/`normalize_request`/`absolute_request` 已逐行核对；上游实际路由取决于目标站点是否按 Host 做虚拟主机，需结合部署验证）。

> **核验标注（2026-12-30）**：核心事实与示例属实（`diting-runtime/src/mitm/http.rs:184-199,201-231`、`session.rs:517,713-740`；HTTP/1.1 上游保留原 `Host` 头，HTTP/2 上游 `absolute_request` 以 `Host` 头构造 `:authority`）。需补充/修正两点：1) 策略判定实际按层分裂：`handler` 的 `allows_interception*`（host scope、敏感域、bypass）与 HTTPS `blocked_reason` 使用 SNI 候选（`handler.rs:186-194,257-263`），而 `session` 的请求规则、`domain_blocked`、参数移除、脚本注入与日志使用 `target()` 返回的 URI authority 或 `Host`（`session.rs:517-560,756-774`），并非所有项都用同一个不一致的 host；2) 对 HTTPS origin-form 请求，若仅 SNI 为允许域而 `Host` 为被阻断域，`session::blocked_by` 会按 `Host` 判定并阻断（`target()` 无 URI authority 时回退 `Host`），因此 SNI/Host 不一致要绕过域名阻断仍需配合允许的 URI authority（绝对 URI 或 h2 `:authority`）或 SEC-15 的装饰 Host；另外 `target()` 的 URI authority 分支调用 `http::uri::Authority::host()`，会剥离 userinfo 与端口（保留大小写与尾点），`@` 装饰只会在 origin-form 的 `Host` 头路径保留。

---

## SEC-03 连接层策略阻断未受 filter_dns 控制（中，语义待确认）

**位置**

- `diting-runtime/src/tunnel/relay.rs:185` `policy_blocks`
- `diting-runtime/src/tunnel/relay.rs:232` `let filtering = engine.policy().filtering_active();`
- `diting-runtime/src/mitm/handler.rs:979` `blocked_reason`
- `diting-runtime/src/dns/forward.rs:261`（`blocked_chain` 检查 `engine.filter_dns()`）
- `diting-runtime/src/dns/mod.rs:83`（DNS 阻断入口）

**代码事实**

DNS 路径的阻断受 `engine.filter_dns()` 控制；但连接层 `relay_tcp` 的 `policy_blocks`、MITM 的 `blocked_reason` 只检查 `policy().filtering_active()`，没有检查 `filter_dns()`。关闭 DNS 过滤后，DNS 查询放行，但嗅探到 SNI/Host 后仍会在连接层阻断。

另外，连接层 `policy_blocks`（`relay.rs:185`）与 `http::domain_blocked`（`http.rs:168`）只调用 `policy().evaluate()` 并判断 `verdict.blocked`，没有像 DNS 层那样经过 `pause::effective_block`：

- `engine.block_paused()` 为真时，DNS 层会抑制所有阻断，但连接层仍按规则阻断；
- `engine.allowlist_only()` 为真时，DNS 层会把未显式 allow 的域名阻断为 `allowlist_only`，但连接层对 `blocked=false` 的域名直接放行（按 IP 直连或 DNS 过滤未覆盖时）；同时若请求带尾点等未规范化形式导致 allow 规则未命中，还会出现相反的不一致。

**影响**

若 `filter_dns` 在产品语义中是“DNS 过滤开关”，则行为符合“只关 DNS 过滤、保留连接层过滤”；若它是全局过滤总开关，则关闭后仍阻断属于 bug，且用户排障时表现为“DNS 已放行但连接被拒”。需要对照参考实现或配置文档确认语义。

**建议修复（取决于语义）**

- 若 `filter_dns` 是全局总开关：在 `relay_tcp`/`handler::blocked_reason`/`http::domain_blocked` 中统一增加 `engine.filter_dns()` 条件，或重命名配置项以明确边界；
- 若两者独立：在文档与配置说明中明确 `filter_dns` 仅控制 DNS 层，连接层过滤由独立开关控制，并让日志明确标注阻断层；
- 连接层应复用统一的 `effective_block`（含 pause/allowlist_only）判断，至少明确 pause 与 allowlist_only 是否作用于连接层并保持 DNS/连接层语义一致。

**置信度**：行为高；是否为缺陷取决于产品语义，标为待确认。

> **核验标注（2026-12-30）**：核心行为属实（连接层 `relay_tcp`/`domain_blocked` 未检查 `filter_dns()`、也未应用 `pause::effective_block`；`relay.rs:185-197` 的 `policy_blocks` 与 `http.rs:168-182` 的 `domain_blocked` 只判断 `verdict.blocked`）。需修正三处：1) `mitm/handler.rs:979-986` 的 `blocked_reason` 并不直接检查 `policy().filtering_active()`，而是调用 `http::domain_blocked`，后者只检查 `policy().is_active()` 与 `verdict.blocked`；但 `Snapshot::evaluate/answer` 在 `filter_enabled=false` 时返回 pass（`diting-policy-core/src/snapshot.rs:308-311`、`snapshot/query.rs:27-49`），有效行为等价于 `filtering_active()`，确实未检查 `filter_dns()`；`relay_tcp` 在 `relay.rs:232,244,265` 使用 `filtering_active()`；2) “DNS 路径的阻断受 `engine.filter_dns()` 控制”只对域名策略、IP 规则与 `blocked_chain` 成立：`rebinding_protection`（`forward.rs:47,95,200`）、`extracted.blocked`（`forward.rs:167`）、`block_ipv6`/`record_type_blocked`（`dns/mod.rs:143-161`）均不受 `filter_dns()` 控制；3) “请求带尾点导致 allow 规则未命中、出现相反不一致”不成立：策略层 `Snapshot::answer` 先执行 `normalize_domain` 去尾点（`snapshot/query.rs:31,55`），`relay.rs:152` 的嗅探 host 也 `trim_end_matches('.')`，策略 allow/allowlist_only 判定不会因尾点失配；尾点失配只影响 MITM 请求规则/参数移除（见 SEC-14）。另补充：`filter_dns` 默认 `false`（`diting-runtime/src/engine/mod.rs:150`），仓内除单测外没有调用 `set_filter_dns`（`diting-runtime` 无 FFI 导出，`DnsConfig` 也不含该字段，`diting-engine-core/src/config.rs:191-205`），因此“关闭 DNS 过滤后连接层仍阻断”在宿主未显式调用该 Rust API 时实际是默认状态。

---

## SEC-04 Bootstrap DNS 响应未校验事务 ID 与问题匹配（中）

**位置**

- `diting-engine-core/src/resolver/bootstrap.rs:244` `exchange()`
- `diting-engine-core/src/resolver/bootstrap.rs:268` `extract(&buffer[..read])`

**代码事实**

`exchange` 向 bootstrap 服务器发送 A/AAAA 查询后，只做 `extract(&buffer[..read])` 并取第一个地址，未调用 `validate(query, response)`，也不比较响应 ID 与问题段。UDP socket 虽为 connected 且随机源端口，但在同机/同网段或路径上的攻击者仍可抢答（off-path 需要猜端口与 TXID；本实现完全接受任意 ID 的响应，仅需猜端口）。

**影响**

Bootstrap 解析用于确定上游 DNS 服务器（如 DoH/DoT/plain provider 的主机名）。被劫持后：

- plain DNS provider：直接指向攻击者服务器，后续查询可被篡改；
- DoH/DoT provider：主机名被解析到攻击者 IP，但仍有 TLS 证书校验，攻击难度取决于 TLS 校验与 pin 配置（无 pin 时需有效证书）。

**建议修复**

- 在 `exchange` 中复用 `diting_dns_wire` 的 `validate`（校验 ID、QR、问题名/类型/类匹配），不匹配则丢弃并继续等待直至超时；
- 校验响应来自预期对端（connected UDP 已保证）并限制重试次数。

**置信度**：高。

---

## SEC-05 客户端可故意使 TLS 握手失败，将目标域推入 MITM 失败黑名单（中高，已复核）

**位置**

- `diting-runtime/src/mitm/handler.rs:528` `intercept_tls`
- `diting-runtime/src/mitm/handler.rs:582`、`:694` 调用 `record_failure`
- `diting-runtime/src/mitm/handler.rs:950` `record_failure` → `mitm.filter().record_failure(host, error, now_ms())`

**代码事实**

`intercept_tls` 中客户端侧 TLS 握手失败（`acceptor.accept(...)` 返回错误/超时）会调用 `record_failure(&engine, &mitm, &hostname, ...)`。`record_failure` 将错误交给 `Filter::record_failure`（`diting-mitm-core/src/filter.rs:341`）。已核对常量：`FAILURE_THRESHOLD = 3`、`FAILURE_WINDOW_MS = 10 分钟`、`DEFAULT_BLACKLIST_TTL_MS = 7 天`；错误文本命中 `CERT_REJECTED_MARKERS`（证书类错误）时阈值为 2。达到阈值后 `blacklist()` 写入内存并调用 `persist_snapshot()` 持久化到 `blacklist_path`（`load_persistent` 加载）。`allows_interception_mode`（`:235`）检查黑名单命中后直接返回 `false`，后续该 host 跳过 MITM 透传。补充：客户端握手超时路径（`intercept_tls` 的 `Err(_) => client_tls_timeout`）不调用 `record_failure`，但 `Ok(Err(error))` 路径调用；攻击者可发送畸形 ClientHello/错误 alert 触发后者。

**影响**

恶意本地客户端/应用可对任意域名故意发起失败握手（例如发送畸形 ClientHello、握手后立即断开），累计触发黑名单，使该域后续 HTTPS 流量不再被 MITM 解密，从而绕过依赖 MITM 的内容级过滤（脚本注入、URL/内容规则等）。连接层域名阻断可能仍生效（若 `filtering_active`），但 HTTPS 内容过滤失效。若黑名单持久化，影响持续 7 天。

**建议修复**

- 区分“客户端侧失败”和“上游侧失败”：只有上游 TLS 失败（上游不可达/证书错误/协议不兼容）才应计入 host 黑名单；
- 客户端握手失败只做限流/日志，不改变 host 的黑名单状态；
- 复核黑名单阈值是否可被单客户端轻易触发，并考虑按 (uid, host) 或来源维度计数。

**置信度**：高（调用路径与 `diting-mitm-core/src/filter.rs` 阈值/持久化均已核对）。

> **核验标注（2026-12-30）**：调用路径、阈值与持久化属实（`handler.rs:582,601,694` 均调用 `record_failure`，`:950-955` 转 `Filter::record_failure`；`diting-mitm-core/src/filter.rs:346` 定义，`:13,15,25,27` 常量，`:406-414` 达阈值调用 `blacklist`，`:435-477` 写入并 `persist_snapshot`）。需修正/限定两点：1) 客户端侧 `acceptor.accept` 位于上游 TCP 连接与上游 TLS 握手之后（`handler.rs:552-563,679-689`），因此只有处于 MITM 范围（`allows_interception*` 为真，非敏感域/非 bypass/命中 host list）且上游 TLS 握手成功的域名才能被推入黑名单；被策略阻断的域名在 `handler.rs:257-276` 已先返回，不会到达 `acceptor.accept`，“任意域名”表述过宽；2) “发送畸形 ClientHello”不能直接触发 `record_failure`：初始 ClientHello 若被嗅探器判为 `Invalid`/`Incomplete`，会在 `handler.rs:125-147` 直接走 `relay_peeked`，不会调用 `record_failure`；客户端需先发送能通过嗅探（`parse_client_hello` 为 `Complete`、ALPN 受支持且 host 允许）的 ClientHello，再在 TLS 握手阶段断开/发送错误记录或 alert 才会进入 `Ok(Err(error))` 分支（超时路径 `Err(_)` 不调用，文档已注明）。行号修正：`Filter::record_failure` 在 `filter.rs:346`（非 `:341`），`allows_interception_mode` 在 `:241`（非 `:235`）。

---

## SEC-06 私网/回环判定未覆盖 NAT64、6to4、IPv4-compatible 等表示（中）

**位置**

- `diting-runtime/src/privacy.rs:3` `is_private_or_loopback`（另见 COR-26：`diting-gate-core/src/ipclass.rs` 的 MITM 内网判定更弱，漏掉 ULA/CGNAT）

**代码事实**

当前实现覆盖：

- IPv4：`is_private`、`is_loopback`、`is_link_local`、`is_unspecified`、`is_broadcast`、`100.64.0.0/10`；
- IPv6：`::1`、`::`、`fc00::/7`、`fe80::/10`、IPv4-mapped（`::ffff:0:0/96`）内的 IPv4 判断。

未覆盖：

- NAT64 知名前缀 `64:ff9b::/96`（以及本地前缀 `64:ff9b:1::/48`）中嵌入的私网 IPv4；
- IPv4-compatible `::a.b.c.d`（`::/96` 非 `::`/`::1`）；
- 6to4 `2002::/16` 中嵌入的 IPv4；
- Teredo `2001::/32`；
- IPv4 `198.18.0.0/15`（基准测试网段）、`240.0.0.0/4`（保留）、`192.0.0.0/24` 等特殊用途段。

**影响**

Rebinding 防护（`any_private`）可被上述 IPv6 表示绕过：DNS 返回 `64:ff9b::7f00:1` 或 `2002:7f00:1::` 等，判定为公网地址而放行。实际能否连到内网取决于主机是否存在 NAT64/6to4 路由，因此严重性为中等。

**建议修复**

- 补齐特殊前缀判断：`64:ff9b::/96`、`64:ff9b:1::/48`、`2002::/16`、`::/96`（排除 `::`/`::1`）、`2001::/32`；
- 对嵌入 IPv4 提取后递归调用 IPv4 私网判断；
- IPv4 增加 `198.18.0.0/15`、`240.0.0.0/4`、`192.0.0.0/24`、`192.0.2.0/24` 等保留/文档段（按产品策略）。

**置信度**：高（已读源码）；实际可利用性取决于网络环境。

---

## SEC-07 PinnedVerifier 命中 pin 后跳过有效期、主机名与链校验（中）

**位置**

- `diting-engine-core/src/resolver/pin.rs` `PinnedVerifier::verify_server_cert`

**代码事实**

`verify_server_cert` 中，只要 `pins.get(&host)` 命中且叶证书 TBS 的 SHA-256 与 pin 相同，即直接返回 `Ok(ServerCertVerified::assertion())`，不再调用 `self.inner.verify_server_cert(...)`。因此 pin 校验通过时：

- 不检查证书有效期（`now` 被忽略）；
- 不检查 SAN/主机名（虽然 pin 是按 `server_name` 查的，但证书本身可以不包含该主机名）；
- 不检查签发链/CA 信任、EKU 等；
- 签名校验（`verify_tls12_signature`/`verify_tls13_signature`）仍走 `inner`，能保证持有对应私钥。

**影响**

证书 pin 的常见语义是“固定证书/公钥”，确实可能有意只认 pin；但若 pin 证书泄露或过期，仍被接受，且与用户对“证书校验”的预期不一致。风险级别中，取决于 pin 配置是否被广泛使用。

**建议修复**

- 若希望 pin 作为额外约束而非替代校验：pin 通过后仍调用 `inner.verify_server_cert`（或至少校验有效期与主机名）；
- 若坚持“pin 即信任”：在文档中明确说明 pin 会跳过有效期/链校验，并考虑保留有效期检查（过期证书不应无限期可用）。

**置信度**：高（已读源码）。

---

## SEC-08 叶证书额外签发父域通配 SAN 且所有叶证书共享同一私钥（低中）

**位置**

- `diting-cert-core/src/ca.rs` `dns_names(host)`、`issue_with_policies`、`leaf_secret`

**代码事实**

为多级主机（如 `www.example.com`）签发叶证书时，`dns_names` 额外加入 `*.example.com` 通配 SAN；同时所有叶证书复用同一份 `leaf_secret` 私钥。

**影响**

- 单张叶证书泄露（例如某站点/客户端导出）即可冒充父域下任意子域；
- 作为本地 MITM CA，所有叶证书本就由本地 CA 签发，攻击者若拿到 leaf 私钥即可离线签发有效叶证书（无需 CA 私钥），扩大横向冒充面；
- 通配 SAN 超出实际连接主机所需范围，违背最小权限。

**建议修复**

- 仅签发请求主机名（及必要时的单级通配，需明确需求）；避免为多级域名自动追加父域通配；
- 考虑按 host 生成独立密钥对，或至少缩短证书有效期并限制 SAN 范围。

**置信度**：高（源码事实）；风险级别低中（需要本地 CA 被信任且私钥泄露的前提）。

> **核验标注（2026-12-30）**：源码事实属实（`diting-cert-core/src/ca.rs:290-307` 的 `dns_names` 对去掉首段后仍含 `.` 的主机（至少三个标签，如 `www.example.com`）追加 `*.<rest>`；`:100-102,151-152` 每个 `CertAuthority` 只生成一份 `leaf_secret`，`:172-176,245` 所有叶证书复用同一公钥/私钥）。需修正影响表述：1) 拿到 leaf 私钥并不能在没有 CA 私钥的情况下“离线签发”新叶证书（`issue_with_policies` 仍需 `self.ca_signing` 签名，`ca.rs:235-237`）；真正被放大的是所有叶证书共享同一公钥，攻击者可用泄露的 leaf 私钥搭配任意一张由该 CA 已签发的叶证书（即所有曾被 MITM 的域名）完成 TLS 握手冒充对应主机，无需 CA 私钥；2) 通配 SAN `*.example.com` 按 RFC 6125 只匹配一级子域（如 `a.example.com`，不匹配 `a.b.example.com`），“父域下任意子域”应按单级通配理解；结合共享叶私钥，实际可冒充范围是所有已签发过叶证书的主机。

---

## SEC-09 strip_hop_by_hop 未移除 Proxy-Authorization 等头（低）

**位置**

- `diting-runtime/src/mitm/http.rs:255` `strip_hop_by_hop`

**代码事实**

函数会移除 `Connection` 指定的头以及 `connection`、`proxy-connection`、`keep-alive`、`transfer-encoding`、`upgrade`；`TE` 会被移除并按需重新插入 `trailers`（已核对，处理正确）。但未见移除 `Proxy-Authenticate`、`Proxy-Authorization`、`Trailer`。`Proxy-Authorization` 是逐跳代理凭据，不应转发给上游源站。

**影响**

客户端发往本地代理的 `Proxy-Authorization` 可能被转发到上游服务器，泄露代理凭据；上游若误用该头也可能产生非预期行为。风险较低但属于信息泄露。

**建议修复**

按 RFC 7230/9110 将 `proxy-authenticate`、`proxy-authorization`、`te`、`trailer` 纳入移除列表（`TE: trailers` 可按需保留），并补充测试。

**置信度**：高（源码列表已核对）。

> **核验标注（2026-12-30）**：函数行为属实（`diting-runtime/src/mitm/http.rs:255-285` 未移除 `proxy-authorization`/`proxy-authenticate`/`trailer`，`TE` 处理正确；响应侧 `session.rs:897-900` 复用同一函数，`Proxy-Authenticate` 同样保留）。需限定场景：本仓库 runtime 没有独立的本地 HTTP 代理监听入口，MITM 请求经 netstack 拦截进入；`Proxy-Authorization` 泄露发生在客户端通过被拦截端口发送携带该头的请求时（例如客户端配置了上游 HTTP 代理并以绝对 URI 形式发往代理，MITM 将其按 origin 转发给上游并保留该头），而非一定发往“本地代理”。

---

## SEC-10 并发去重与多问题查询按第一问题作 key（待确认）

**位置**

- `diting-runtime/src/dns/flight.rs` `question_key`/`resolve`
- `diting-runtime/src/dns/mod.rs:83` `blocked_question`
- `diting-runtime/src/dns/forward.rs`

**代码事实**

`flight` 使用 `question_key(query)` 作为去重键，该函数只编码第一个 question（QNAME/QTYPE/QCLASS）。多问题查询（QDCOUNT>1）中，若两个并发查询 Q1 相同、Q2 不同，会共享同一 leader 的响应；响应的问题段与 waiter 的查询不一致，且 `forward` 不重新 validate。同时 `NegativeCache` 也按第一问题 key，错误会在不同 Q2 间串扰。

**影响**

多问题查询本身非常规（多数解析器/客户端只发 QDCOUNT=1），但在允许 QDCOUNT>1 的路径上可造成响应混淆、缓存污染或错误阻断。安全影响取决于是否有攻击者可控的多问题查询入口（FFI/本地 DNS 服务均可能接收任意 query）。

**建议修复**

- `question_key` 编码完整 question 列表（或对 QDCOUNT>1 禁用 flight 合并/直接拒绝）；
- 缓存与负缓存 key 同样包含完整问题段，或拒绝多问题查询。

**置信度**：代码行为中高；可利用性与产品对多问题查询的支持策略待确认。

> **核验标注（2026-12-30）**：核心事实属实（`diting-dns-wire/src/key.rs:22-100` 的 `write_question_key`/`question_key` 只编码第一个 question；`diting-runtime/src/dns/flight.rs:61-88` 以其为 key；`forward` 未调用 `validate`；`negative.rs:20-55` 同 key）。补充：1) 正向缓存 `diting-dns-cache-core/src/cache/keys.rs:6-13` 的 `build_key` 同样使用 `write_question_key`，因此 leader 的响应（`flight.rs:81-83`）及普通 `cache.put/get` 也按第一问题共享，QDCOUNT>1 时不同 Q2 之间不仅负缓存串扰，正向缓存也可能返回问题段不匹配的响应；2) `serve_for_client` 在 `dns/mod.rs:78-89` 对 `infos.len()>1` 会逐问题调用 `blocked_question`（策略/记录类型/ipv6 阻断按每个问题检查），但 `flight`/缓存/负缓存仍只按第一问题合并；3) 上游响应校验（`diting-engine-core/src/resolver/schedule.rs:223` 的 `validate`）只对 leader 自己的查询做校验，不会校验 waiter 的 Q2。


---

## SEC-11 MITM 透传路径绕过连接层域名阻断（高）

**位置**

- `diting-runtime/src/mitm/handler.rs:126`（ALPN Unsupported/Incomplete/Invalid → `relay_peeked`）
- `diting-runtime/src/mitm/handler.rs:155`（无 hostname → `relay_peeked`；实际 `hostname_for` 在 SNI 为空时会回退为目标 IP 文本，该分支通常只在地址文本为空时触发，但回退 IP 后仍可能进入 passthrough/敏感判断）
- `diting-runtime/src/mitm/handler.rs:205`（`allowed == false` → `relay_peeked`）
- `diting-runtime/src/mitm/handler.rs:289`（`max_sessions` → `relay_peeked`）
- `diting-runtime/src/mitm/handler.rs:877`（`relay_peeked` 实现，只拨号并双向复制，无 `policy_blocks`/`blocked_reason`）
- `diting-runtime/src/mitm/handler.rs:260`（HTTPS `blocked_reason` 检查位置在 allowed/local 分支之后）
- `diting-runtime/src/tunnel/session/tcp.rs:74`（MITM 模式下 `FlowAction::Intercept` 直接进入 handler，不经过 `relay_tcp` 的 `policy_blocks`）

**代码事实**

MITM 启用时，gate 对 80/443 的 TCP 流返回 `Intercept`，连接层域名策略只在两个地方执行：

1. `relay_tcp` 的 `policy_blocks`（仅非 MITM 的 Relay 路径）；
2. `handler` 中 `if protocol.is_https()` 的 `blocked_reason`（位置在 `allowed`、本地 asset/rewrite 分支之后，且在 `try_enter_session` 之前）。

任何在到达该 `blocked_reason` 之前返回 `relay_peeked` 的路径都不会做域名策略判断：

- `client_alpn_protocols` 返回 `Unsupported` / `Incomplete` / `Invalid`（客户端可故意只提供不支持的 ALPN，如 `foo`/`h3`，或发送不完整 ClientHello 等待超时）；
- `allows_interception` 为 false（host list 未包含、bypass 规则、`is_sensitive_host` 判定为敏感域如含 `bank`/`login`/`pay` 的域名）；
- `max_sessions` 耗尽（HTTP 路径无任何嗅探阶段 `blocked_reason`，完全依赖 session 内逐请求检查）；
- 本地 asset/rewrite 分支只处理匹配域，不涉及被阻断域；
- 上游拨号失败、上游 TLS 失败、证书准备失败等路径同样 `relay_peeked`。

`relay_peeked`（`handler.rs:877`）只调用 `dial_upstream` 后双向 `tokio::io::copy`，没有 `engine.policy().evaluate`/`domain_blocked` 调用。HTTP 路径则要等进入 `session::handle` 后由 `blocked_by` 检查；上述任意 passthrough 分支都会跳过 session。

**影响**

在 DNS 过滤未覆盖的场景（客户端使用 DoH/DoT、命中缓存、DNS 过滤关闭、按 IP 直连等），被策略阻断的 HTTPS 域名可通过以下方式绕过连接层阻断：

- 自定义 TLS 客户端仅提供不在 `enabled_alpn` 中的 ALPN（默认仅 h2/http/1.1），触发 `unsupported_alpn` 后透传；多数 TLS 服务器忽略未知 ALPN 并继续握手，客户端即可访问被阻断站点；
- 发送分片/不完整 ClientHello 使 `client_alpn_protocols` 得到 `Incomplete`，等待超时后透传；
- 被判定为敏感域或配置在 bypass/host-list 排除项的域名，本应跳过解密但仍应执行域名阻断，现在连阻断也跳过；
- `max_sessions` 耗尽时 HTTP 域名阻断被完全绕过，HTTPS 的内容级过滤也被绕过。

**建议修复**

- 在任何 passthrough 决定之前，对已嗅探出的全部候选 host（含 ECH 外层名按现有策略）统一执行 `domain_blocked` 检查，命中即 `close_write`/`abort` 并记录阻断日志；
- `relay_peeked` 自身增加可选的 host/policy 检查，或在 handler 中封装 `passthrough_checked()`，确保所有调用点都经过阻断判断；
- HTTP 路径在 handler 完成嗅探后即做一次域名阻断，session 内保留逐请求检查作为二次防线；
- 补充测试：被阻断域 + 不支持 ALPN / 不完整 ClientHello / 敏感域 / max_sessions 耗尽。

**置信度**：高（调用路径、gate 分流与 `relay_peeked` 实现均已核对）。

> **核验标注（2026-12-30）**：核心事实属实（`relay_peeked` 无策略检查、各早退分支、`handler.rs:257-277` 的 HTTPS `blocked_reason` 位置、`tunnel/session/tcp.rs:74` 的 Intercept 分流均核对无误）。需修正/补充：1) MITM 模式下 gate 并非对所有 80/443 流都返回 `Intercept`：`admit_mitm_flow` 仅在目标非 loopback/内网、端口 80/443 且 `mitm_uid_allowed`（`mitm_uid_selected` 要求 `uid >= 0` 且 `filter().is_uid_allowed(uid)`）时返回 `Intercept`，否则返回 `Relay` 并走 `relay_tcp::policy_blocks`（`diting-runtime/src/tunnel/gate.rs:48,52-62`、`diting-gate-core/src/admit.rs:108-134`、`tunnel/session/tcp.rs:32-36`）；2) `handler.rs:113-122` 的 `Kind::Unknown`（含 h2c preface）同样在阻断检查前直接 `relay_peeked`；3) “上游拨号失败、上游 TLS 失败、证书准备失败”中，HTTP 上游拨号失败分支是 `stream.abort()` 而非 `relay_peeked`（`handler.rs:328-337`），HTTPS 的失败回退发生在 `blocked_reason` 之后（`:257` 早于 `:297` 起的拨号），因此这些失败路径不会绕过 HTTPS 域名阻断，只绕过内容过滤；4) `max_sessions` 位于 HTTPS `blocked_reason` 之后（`:279`），只绕过 HTTP 域名阻断与 HTTPS 内容过滤（影响段已说明，但前文列表将其列为绕过域名阻断需按 HTTP 限定）。

---

## SEC-12 HTTP MITM 仅按首个候选 host 做拦截范围/敏感域判定（中）

**位置**

- `diting-runtime/src/mitm/handler.rs:200`（`hostname = hostname_for(&sniffed.host, key)`）
- `diting-runtime/src/mitm/handler.rs:220`（HTTP 仅 `allows_interception_at(&hostname, ...)`）

**代码事实**

`diting-sniffer-core` 的 HTTP 解析会收集请求目标 authority 与所有 `Host` 头（含重复 Host、obs-fold 续行）作为候选，最多 8 个。HTTPS 分支对 `candidate_names.iter().all(allows_interception_sniffed_at)` 检查每个候选；HTTP 分支只检查首个 `hostname`（`sniffed.host` 第一个候选）。

同时 HTTP 分支在 handler 嗅探阶段没有 `blocked_reason` 检查，阻断依赖 `session::handle` 的 `blocked_by`；而 `session` 使用 `http::target()`（URI authority 优先，其次首个 `Host` 头）与 `normalize_request` 保留原始 Host 头（见 SEC-02）。因此：

```http
GET / HTTP/1.1
Host: allowed.example
Host: blocked.example
```

首个 Host 为 allowed.example，MITM 范围/敏感域判定只看 allowed.example；上游栈若按最后一个 Host 路由，可访问 blocked.example 虚拟主机。

**影响**

- 敏感域/排除域可通过重复 Host 或绝对 URI + Host 组合进入 MITM 解密流程，绕过 host scope/敏感域保护；
- 与 SEC-02 结合可绕过域名策略（阻断检查对象与上游实际 Host 不一致）。

**建议修复**

- HTTP 分支与 HTTPS 一致，检查 `candidate_names` 全部候选的 `allows_interception_at`，任一不允许即透传；
- 在 handler 对候选 host 执行 `domain_blocked`（见 SEC-11）；
- 在 `session::handle` 拒绝重复 Host 头及 URI authority 与 Host 不一致的请求（见 SEC-02）。

**置信度**：高（sniffer 候选收集与 handler 分支已核对）。

---

## SEC-13 filter_http3 的 QUIC 阻断仅对 MITM 白名单 UID 生效（中低，语义待确认）

**位置**

- `diting-gate-core/src/admit.rs:86` `if input.quic_drop && input.port == PORT_HTTPS && input.quic_uid_selected`
- `diting-runtime/src/tunnel/gate.rs:55`（`selected = !tcp && mitm_uid_selected(...)`）、`:78-79`（`quic_drop: engine.filter_http3(), quic_uid_selected: mitm_uid_allowed`）

**代码事实**

`full_udp` 仅在 `quic_drop && port == 443 && quic_uid_selected` 时返回 `ACTION_BLOCK_QUIC`；而 `quic_uid_selected` 在 runtime 中等于 `mitm.filter().is_uid_allowed(uid)`。若 MITM 的 allowed UID 集合为空（或某 UID 不在集合内），即使全局开启 `set_filter_http3(true)`，其 UDP/443（QUIC）流量也不会被阻断，而是走 `ACTION_RELAY`。

**影响**

若 `filter_http3` 的产品语义是“全局阻止 QUIC、强制回退 TCP 以便 MITM/域名过滤”，则未在 MITM 白名单中的 UID 仍可用 QUIC，绕过 TCP 侧基于 SNI/Host 的嗅探与过滤；若该开关有意仅作用于 MITM 选中应用，则行为正确。需要对照配置文档/参考实现确认。

**建议修复（取决于语义）**

- 若为全局开关：移除 `quic_uid_selected` 条件，对所有 UID 的 UDP/443 执行阻断；
- 若仅针对选中 UID：在配置说明中明确，并评估未选中 UID 的 QUIC 流量是否还有其他过滤手段。

**置信度**：代码行为高；是否为缺陷取决于产品语义，标为待确认。

> **核验标注（2026-12-30）**：行为属实（`diting-gate-core/src/admit.rs:86`、`diting-runtime/src/tunnel/gate.rs:48,78-79`、`tunnel/session/udp.rs:38`；`mitm_uid_selected` 还要求 `uid >= 0`，见 `gate.rs:57-62`）。仅位置修正：`selected = !tcp && mitm_uid_selected(...)` 在 `gate.rs:48`（`:55` 是 `admit_mitm_flow` 的结束括号）。

---

## SEC-14 MITM 请求规则与参数移除未规范化 Host 尾点，可用尾点绕过（中）

**位置**

- `diting-request-core/src/match_rule.rs:14-16` `decide`
- `diting-request-core/src/rule_index.rs:126-145` `decide`
- `diting-runtime/src/mitm/privacy.rs:92-96` `RemoveParamStore::rewrite`
- `diting-runtime/src/mitm/session.rs` `blocked_by`（调用 `request_decision`）与 `remove_params.rewrite`

**代码事实**

- `match_rule::decide` 与 `RuleIndex::decide` 只做 `go_lower(go_trim_space(host))`，仅当端口是当前 scheme 默认端口时剥离端口，**不去掉 Host 尾部根点**（`ads.example.`）；
- 规则在 `rules.rs` 中同样只做 lower/trim，不把 `https://ads.example/` 或 `ads.example/` 规范成无尾点形式；匹配是无通配符时的 `starts_with` 前缀匹配，因此 `https://ads.example./path` 无法匹配 `https://ads.example/`，`ads.example./path` 无法匹配 `ads.example/`；
- `RemoveParamStore::rewrite` 仅 `host.to_ascii_lowercase()`，同样保留尾点，规则 pattern `example.com` 对 `example.com.` 不命中；
- 策略层的 `normalize_domain` 会去掉尾点，因此纯域名阻断规则不受尾点影响，但请求规则（URL/HostPath/Path）和 remove_param 规则受影响。

**影响**

- 被请求规则 block 的路径/域名可通过 `Host: ads.example.` 或 HTTP/2 `:authority: ads.example.` 绕过（上游通常把带根点的 FQDN 视为同一主机；需上游接受该 Host 形式）；
- allowlist_only/显式 allow 场景下，合法域名带尾点可能匹配不到 allow 规则而被错误阻断；
- 隐私参数移除规则对带尾点 Host 失效，造成本应移除的追踪参数被发送到上游。

**建议修复**

- 在 `match_rule::decide`、`RuleIndex::decide`、`RemoveParamStore::rewrite` 中统一对 host 做 `normalize_domain`（去尾点、lower/trim，按需处理端口与 IPv6 括号）后再匹配；
- 规则编译时也规范化 host 部分；补充尾点 Host 的请求规则/参数移除测试。

**置信度**：高（源码路径明确）；可利用性取决于上游是否接受带尾点 Host（常见 Web 服务器与 CDN 接受）。

> **核验标注（2026-12-30）**：核心事实属实（`diting-request-core/src/match_rule.rs:14-24,46-49`、`rule_index.rs:126-147`、`rules.rs:32-61`、`diting-runtime/src/mitm/privacy.rs:73-113,127-135`；策略层 `diting-policy-core/src/snapshot/query.rs:31,55` 先 `normalize_domain` 去尾点）。需修正两点：1) 行号 `diting-runtime/src/mitm/privacy.rs:92-96` 是查询参数遍历，`RemoveParamStore::rewrite` 在 `:73-113`，host 小写在 `:78`，`pattern_matches` 在 `:127-135`；2) 影响中“allowlist_only/显式 allow 场景下合法域名带尾点可能匹配不到 allow 规则而被错误阻断”对策略层 allow 规则不成立（`normalize_domain` 去尾点），只有 MITM 请求规则的 allow pattern 会因尾点失配；要造成“被错误阻断”还需同时存在能匹配该请求的 block 规则（如 path-only 规则），否则请求规则未命中只会放行。

---

## SEC-15 HTTP MITM 重新解析原始 Host，与 sniffer 清洗规则不一致可被装饰 Host 绕过（中）

**位置**

- `diting-runtime/src/mitm/http.rs:184` `target`、`:201` `normalize_request`
- `diting-runtime/src/mitm/local.rs:198` `authority_parts`
- `diting-sniffer-core/src/name.rs:84-105` `clean_http_host`（清洗 userinfo、`*.`、端口、括号、尾点）
- `diting-runtime/src/mitm/session.rs` `handle`/`blocked_by`、`absolute_request`

**代码事实**

sniffer 对 Host/authority 做完整清洗：去首部 `*.`、取 `@` 之后的部分、去 `:port`、去括号与尾点、转小写后校验；handler 用清洗后的 `hostname` 做 host scope/敏感域/阻断判定。但 `Session::handle` 重新用 `http::target()` 从原始请求取 host：

1. 优先取 URI authority（HTTP/2 的 `:authority` 或绝对 URI 的 authority），保留原始大小写/装饰字符；
2. 否则取 `Host` 头交给 `authority_parts`：只按最后一个 `:` 尝试 `parse::<u16>()`，解析失败时把整个 authority（含非法端口/`@` 等）当作 host；不处理 `@`、`*.`、尾点或 IPv6 括号外内容；
3. `blocked_by` 用该原始 host 做请求规则匹配与 `domain_blocked`，`normalize_request` 保留已有 `Host` 头，HTTP/1.1 与 HTTP/2 上游都按该 Host/authority 路由（见 SEC-02）。

示例：

- `Host: allowed.example@blocked.example`：sniffer 清洗为 `blocked.example`，但 `Session` 得到 `allowed.example@blocked.example`，策略/规则按整串判定不命中 `blocked.example`；按 sniffer 注释，部分上游栈会按 `@` 之后路由，从而访问被阻断虚拟主机；
- `Host: blocked.example:abc`：`authority_parts` 返回整串 `blocked.example:abc`，策略不匹配；宽松上游可能忽略非法端口或取冒号前主机名；
- `Host: blocked.example.`：请求规则因尾点失配（SEC-14）；域名策略虽因 `normalize_domain` 去尾点仍能阻断，但 `remove_params` 等仍受影响。

**影响**

- 纯 HTTP MITM 场景（无 SNI 前置阻断）可通过装饰 Host 绕过连接层域名阻断/请求规则，尤其在上游按 `@` 后或冒号前解析 Host 时；
- HTTPS MITM 场景下若 SNI 为允许域而 Host 为装饰后的被阻断域，可形成与 SEC-02 类似的域前置/策略脱节；
- 日志、外观/脚本注入与策略判定可能使用不同 host 形式，审计失真。

**建议修复**

- 统一使用 sniffer 的 `clean_http_host`（或等价规范化）解析策略 host，并在 URI authority 与 Host 头不一致或出现 userinfo/非法端口/重复 Host 时拒绝请求（400）；
- 上游转发前用已校验的 host 重写 `Host`/`:authority`（与 SEC-02 合并修复）；
- 补充 userinfo、非法端口、尾点、重复 Host 与 SNI 不一致的测试。

**置信度**：中高（代码路径已核对；上游对非法 Host 的具体解析行为取决于上游栈）。

> **核验标注（2026-12-30）**：核心事实属实（`diting-sniffer-core/src/name.rs:76-101` 的 `clean_http_host` 清洗规则、`handler.rs:153,186-194` 用清洗后的 `hostname` 判定、`session.rs:517,756-774` 重新用 `target()`、`local.rs:198-217` 的 `authority_parts` 行为及三个示例均与源码一致）。需修正一处：`target()` 的 URI authority 分支使用 `http::uri::Authority::host()`（`diting-runtime/src/mitm/http.rs:185-189`），该方法会剥离 userinfo（取最后一个 `@` 之后）与端口，仅保留大小写、尾点等原始字符；因此 `allowed.example@blocked.example` 这类 userinfo 装饰绕过走的是 origin-form 的 `Host` 头路径（`authority_parts` 原样保留整串），若经可被 `http::Uri` 解析的绝对 URI 或 h2 `:authority` 进入 URI authority 分支，`host()` 会得到 `blocked.example` 并按被阻断域判定。

---

## SEC-16 DoT 连接池按解析后 IP:port 复用，跨 host 共享 TLS 连接可绕过按 host 证书/pin 校验（中）

**位置**：`diting-engine-core/src/resolver/dot.rs:48-49` `query`、`:82-105` `dial`、`:107-145` `exchange_within`/`take`/`put`

**代码事实**

- `DotClient::query` 先用 `dialer.resolve(host, port)` 解析出 `SocketAddr`，然后 `let key = target.to_string()`（即 IP:port），后续 `take(&key)`/`put(&key, ...)` 都以该 IP:port 作为连接池键；
- 实际建连 `dial(dialer, host, port)` 使用原始 `host` 做 TLS SNI/证书校验与 pin 校验，但连接成功后按 IP:port 存入池中；下一次查询另一个解析到同一 IP:port 的 host 时，会直接复用前一个 host 已建立的 TLS 流，不再为第二个 host 做 TLS 握手/证书/ pin 校验；
- 由于 `DotClient` 由所有 DoT provider 共用，若配置了多个 DoT provider 且其主机名解析到相同 IP:port（共享解析器/任播/CDN/别名），后者的查询会通过前者的 TLS 连接发送；配置了第二个 host 的 `pin` 时该 pin 也不会被校验。

**影响**

- 跨 host 复用连接可绕过按 host 的证书身份与证书 pin 绑定，将发往 provider B 的 DNS 查询交给 provider A 的 TLS 会话处理，造成隐私/策略偏差；
- 若某 provider 被要求使用独立 pin 或独立 TLS 身份，该约束在共享 IP 场景下失效；
- 另外 `query` 在 `dialer.resolve` 中先做本地解析，即使 `resolver_uses_proxy` 且出站代理支持域名透传，DoT 仍会触发本地 DNS 查询（泄露/失败时无法仅靠代理解析），与 DoH 路径不一致。

**建议修复**

- 连接池键改为规范化后的 `host:port`（含 SNI/证书校验目标；如支持多 provider 不同 pin，应把 pin 身份纳入键或按 provider 隔离 `DotClient`），解析结果只用于建连；
- `take` 命中连接前确认其认证目标与当前 `host` 一致；
- 在代理路由下避免本地 `resolve`，或仅将解析结果用于直连路径；
- 补充两个不同 host 指向同一 IP、各自配置 pin 的测试。

**置信度**：高（连接池键与 TLS 建连代码路径明确）；实际触发取决于部署中是否存在共享 IP 的 DoT provider。

---

## SEC-17 别名链去重把重复目标误判为环并提前终止，可跳过后续被阻断目标（中高）

**位置**：`diting-response-core/src/chain.rs:23-58` `plan_strs`、`diting-runtime/src/dns/forward.rs:282-297` `blocked_chain`、`diting-dns-wire/src/chain.rs:44-62` `reachable_targets`/`response_chain`

**事实**：

- `reachable_targets`/`response_chain` 按记录顺序返回所有从 QNAME 可达的 `ChainTarget`，不按 `domain` 去重；响应中重复的 CNAME/SVCB 目标（例如两条相同目标的 CNAME，或 CNAME 与 SVCB 指向同一目标）会产生重复条目；
- `blocked_chain` 调用 `plan_strs` 对目标列表去重/限深；`plan_strs` 遇到 `seen.contains(&name)` 时设置 `cycle = true` 并直接 `break`，而不是跳过重复项继续收集后续目标；
- 因此列表 `[dup.example, dup.example, blocked.example]` 的 `plan.targets` 只有 `[dup.example]`，`blocked.example` 不会被 `blocked_chain` 检查（缓存命中路径使用同一套 `chain_targets` 判定，同样受影响）。

**影响**：攻击者控制权威 DNS 响应时，可在允许的 QNAME 后构造重复别名目标作为“刹车”，把真正的被阻断 CNAME/SVCB 目标放在重复项之后，从而绕过基于 CNAME/HTTPS/SVCB 链的策略阻断（脚本/内容/域名规则仍可能阻断，但链检查失效）。合法响应若包含重复记录也会导致后续链目标漏判。

**建议**：`plan_strs` 对重复项应 `continue`（记录 `cycle` 但继续扫描到 `depth` 上限），而不是 `break`；或在 `reachable_targets`/`blocked_chain` 按 `domain` 稳定去重后再做链判定；补充“重复目标后接被阻断目标”的测试（forward 与缓存命中两条路径）。

**置信度**：高（代码路径明确）。

---

## SEC-18 MITM 上游 TLS 忽略 UpstreamTrust 的证书 pin 配置（中低）

**位置**：`diting-runtime/src/mitm/upstream.rs:31-47` `UpstreamTls::new`、`diting-runtime/src/mitm/mod.rs:43-49` `Mitm::start`、`diting-runtime/src/engine/mod.rs:282-291` `set_upstream_trust`、`diting-engine-core/src/resolver/trust.rs:87-143` `UpstreamTrust::with_pins/with_pin_hashes/client_config`

**事实**：

- `UpstreamTrust` 可以携带证书 pin（`with_pins` / `with_pin_hashes`），其 `client_config` 会把 `pins` 交给 `resolver::pin::client_config` 构造 `PinnedVerifier`；
- `Engine::set_upstream_trust` 注释明确该 trust 用于“subsequently configured DNS resolvers and MITM sessions”，`Mitm::start` 也把同一个 `&UpstreamTrust` 传给 `UpstreamTls::new`；
- 但 `UpstreamTls::new` 只读取 `trust.provider()` 和 `trust.roots()`，用 `with_root_certificates` 直接构造 `ClientConfig`，完全未读取/应用 `trust` 的 `pins`（也没有调用 `trust.client_config` 或 `PinnedVerifier`）；`connect_with_alpn` 后续只克隆该基础配置；
- DNS resolver 侧在 `Resolver::configured` 中会临时用 provider.pin 生成带 pin 的 trust 副本，因此 DNS provider 的 pin 生效；MITM 上游路径则始终只按系统/自定义 roots 校验证书。

**影响**：宿主若通过 `UpstreamTrust::with_pins` + `Engine::set_upstream_trust` 为 MITM 上游配置 pin（例如固定上游站点/中间盒证书），MITM 上游 TLS 握手不会执行 pin 校验，仍信任任意受 roots 信任的证书；在需要 pin 的场景下形成策略绕过/安全预期落空。若 pins 设计上只用于 DNS provider，则该公开 API/注释与实际作用范围不一致，应明确文档或拆类型。另需注意若直接复用 `PinnedVerifier` 会同时继承 SEC-07 的 pin 命中后跳过主机名/有效期校验问题，修复时应一并处理。

**建议修复**：在 `UpstreamTls` 中保存/使用带 pin 的证书校验器（可按 `pin::client_config` 构建模板后再安装 per-connection 的 `NoClientCertificate` 观察器），或明确将 pins 限定到 DNS provider 并调整 `UpstreamTrust`/`set_upstream_trust` 的 API 与文档；补充 MITM 上游 pin 命中/不匹配测试。

**置信度**：中高（代码路径明确忽略 pins；是否属于预期语义取决于 UpstreamTrust pins 的设计范围，`set_upstream_trust` 注释倾向应作用于 MITM）。
