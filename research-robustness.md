# 健壮性问题排查（research-robustness.md）

> 对应索引见 [research.md](research.md)。基于 `main`（5c41712）静态阅读，未动态复现。

---

## ROB-01 Standalone 全局 256 permit 被空闲 TCP 连接占满（中）

**位置**：`diting-runtime/src/standalone.rs:20` `MAX_INFLIGHT = 256`、`:89` `Semaphore::new(MAX_INFLIGHT)`

**事实**：独立 DNS 服务的 TCP 与 UDP 共用同一 `Semaphore(256)`。每个 TCP 连接持有一个 permit 直到连接结束（读超时 15s）；256 个空闲/慢速 TCP 连接即可耗尽 permit，使后续 UDP/TCP DNS 查询被静默丢弃。服务绑定 `0.0.0.0`，默认未配置速率限制时局域网内即可触发。

**影响**：本地/LAN 攻击者可轻易造成 DNS 服务拒绝服务（资源耗尽型）。

**建议**：TCP 与 UDP 分开限额；为 UDP 预留 permit 或使用连接数上限+每 IP 限速；accept 前做速率限制；缩短空闲超时/限制每 IP 并发。

**置信度**：高。

---

## ROB-02 本地资源/重定向服务不受 max_sessions 限制且无请求头/空闲超时（中低）

**位置**：`diting-runtime/src/mitm/handler.rs` `serve_local` 分支（在 `try_enter_session` 之前）、`diting-runtime/src/mitm/local.rs` `serve_local`

**事实**：`local::is_asset_host`/`rewrite_target` 分支在获取 session permit 之前执行；`serve_local` 未设置请求头超时/空闲超时，仅受 cancel 与底层 flow 300s idle 影响；连接可长期占用 tokio task。

**影响**：可创建大量本地资源/重定向连接绕过 MITM session 上限，造成任务/连接资源占用（慢速攻击）。

**建议**：将本地服务纳入 session/并发限制；为 HTTP/1.1 本地服务设置 header/idle 超时；限制单 IP 连接数。

**置信度**：中高。

> **核验标注（2026-12-30）**：核心事实属实（`is_asset_host`/`rewrite_target` 分支在 `handler.rs:212`/`:233`，`try_enter_session` 在 `:279`；`local.rs:111-136` 的 `serve_local_with_protocol` 未设置 `.timer()`，hyper 1.12 默认的 30s 请求头超时因 `Time::Empty` 不会生效）。但“仅受 cancel 与底层 flow 300s idle 影响”需修正：`expire_idle` 只从 netstack 删除 flow，不发送 cancel（见 ROB-22），而 `flows` map 仍持有 `tx` 使 `ClientStream` 的 `rx` 不关闭，因此该本地服务任务不会因 300s flow idle 结束，只能靠 cancel、`AbortAll` 或会话关闭回收。

---

## ROB-03 UDP 绑定按目的端口全局共享且永不回收（低中）

**位置**：`diting-runtime/src/tunnel/session/udp.rs` `ensure_udp`、`dispatch_udp`

**事实**：UDP binding 以目的端口为 key 全局共享，最多 2048 个，每个绑定持有 rx/tx 缓冲（约 4KB+元数据），估算上限约 20MB；绑定没有回收/过期机制（仅随会话结束清理）。

**影响**：大量不同目的端口/地址的 UDP 流量会持续占用内存与 fd；同端口不同目的地址共享绑定可能导致流量互相挤占/语义错误（需复核 key 设计）。

**建议**：以完整五元组或 (host, port) 建 key，增加空闲超时回收；限制全局/每会话绑定数。

**置信度**：中。

> **核验标注（2026-12-30）**：位置与部分事实有误：`ensure_udp` 实际在 `diting-runtime/src/netstack/stack/udp.rs:45-81`，由 `netstack/stack.rs:238` 以 `repr.dst_port` 调用，`Netstack.udp` 是 `BTreeMap<u16, UdpBinding>`（`netstack/stack.rs:58`），在单个 `Session` 的 Netstack 内按目的端口共享、上限 `max_udp_bindings=2048`（`:39`），会话内确实没有删除/过期逻辑；每个绑定缓冲为 `udp_rx_bytes=4096` + `udp_tx_bytes=4096`（`:42-43`，另各有 32 个 `PacketMetadata`），数据缓冲合计约 8KB/绑定而非 4KB，2048 个上限约 16MB 数据加元数据，“约 20MB”估算仍大致成立。`diting-runtime/src/tunnel/session/udp.rs` 的 `dispatch_udp` 并不按目的端口建表：`udp_relays: HashMap<TcpKey, ...>`（`session/mod.rs:25`）以完整四元组 `TcpKey::new(datagram.local, datagram.peer)`（`udp.rs:36`）为 key，并在 `try_send` 失败（`:97-99`）或 relay 空闲 `UDP_IDLE=30s` 推送 `Event::UdpExpire`（`relay.rs:558-561`、`session/stack.rs:203-209`）时移除，`AbortAll`/会话结束也会 `clear`（`stack.rs:147,227`）。同端口不同目的地址仅共享 netstack 的 smoltcp UDP socket 收发缓冲（绑定 `addr: None`），分发/中继按四元组隔离，未发现 key 碰撞导致的语义错误。该绑定表属于会话内的 Netstack，并非进程全局。

---

## ROB-04 FFI 函数普遍未包 catch_unwind（低，已完成覆盖审计）

**位置**：22 个 `ffi.rs`；仅 `diting-cert-core`、`diting-policy-core`、`diting-request-core` 使用 `catch_unwind`，其余 19 个未使用。

**事实**：已抽查 dns-core、mitm-core、sniffer-core、proxy-core、config-core、gate-core、ratelimit-core、dns64-core、safebrowsing-core、response-core、cosmetic-core、upstream-core、bootstrap-core、telemetry-core、flow-core、dns-cache-core 的 FFI：输入指针/长度与输出指针检查总体较完整（多使用 `diting-ffi-core` 的 `bytes_argument/text_argument/write_owned/respond`，其对 null 有检查）。发现的具体缺口：

- `diting-safebrowsing-core/src/ffi.rs:88` `diting_sb_plan` 未要求 `out_ptr`/`out_len` 同时非空（见 COR-27）；
- `diting-cosmetic-core/src/ffi.rs:228` 把 `written as u32` 截断；`diting-upstream-core/src/ffi.rs:101` 在 `out` 非空时直接以 `out_cap` 构造可变切片，未限制 `out_cap` 合理性（调用方契约）；
- `diting-dns64-core/src/ffi.rs`、`diting-config-core/src/ffi.rs`、`diting-proxy-core/src/ffi.rs` 等未包 `catch_unwind`，若内部未来引入 panic/expect 会跨 FFI 边界；
- 第 3 轮补充：`diting-upstream-core/src/ffi.rs:89` `diting_upstream_frame` 未限制 `query_len <= 65535`（见 COR-35）；`diting-resolver-core/src/ffi.rs:54` `diting_resolver_record_failure` 的 `weight` 可直接触发线性循环（见 ROB-11）；`diting-resolver-core/src/ffi.rs:109` `score`/`record_success` 接受任意 `now_ns`/`rtt_ns` 可能触发溢出或负 EWMA。

**影响**：当前已审函数未发现由空指针/长度导致的直接 UB，但缺少统一 panic 防护，内部 `expect`/切片 panic 可导致进程 abort 或未定义行为。

**建议**：统一 FFI 包装宏：`catch_unwind` + 空指针/长度校验 + 明确错误码；补全 `safebrowsing plan` 的输出指针校验；审计所有 `as u32/usize` 截断。

**置信度**：高（覆盖统计与抽查已完成，剩余 FFI 细节见待排查清单）。

> **核验标注（2026-12-30）**：覆盖统计属实（22 个 `ffi.rs`，仅 cert/policy/request 三个使用 `catch_unwind`，其余 19 个未使用），所列缺口均核实存在。仅行号需修正：`diting_sb_plan` 定义在 `diting-safebrowsing-core/src/ffi.rs:59`（`:88` 是 `encode_plan` 失败后的 `return PLAN_SKIP`）；`diting-resolver-core/src/ffi.rs` 中 `record_success` 在 `:39-51`，`:109` 是 `score`。补充：`diting_sb_plan` 在仅 `out_len` 非空时会写入长度而不返回 payload 指针，调用方无法安全释放/使用。

---

## ROB-05 mmap 快照 SIGBUS 与 32 位偏移溢出（低）

**位置**：`diting-policy-core/src/dtri_read.rs`

**事实**：mmap 文件若被并发截断/替换，访问映射页可能触发 SIGBUS；`find_child` 在 32 位平台 `first + count` 可能溢出（64 位无问题）；`open_shared` 缓存按 path+size+mod_time，存在 TOCTOU。

**影响**：规则文件被外部并发修改时可能导致进程崩溃（SIGBUS）；32 位平台偏移计算风险。

**建议**：读取前校验文件大小并处理 SIGBUS（或使用预读缓冲）；使用 checked_add；打开后 fstat 校验一致性。

**置信度**：低（理论/平台相关）。

---

## ROB-06 Standalone TCP accept 错误 continue 可能忙循环；shutdown 忙等（低）

**位置**：`diting-runtime/src/standalone.rs`

**事实**：`spawn_tcp` 在 `accept()` 返回错误时直接 `continue`，若 listener 处于持续错误状态（如 fd 耗尽）会忙循环；`Standalone::shutdown` 用 1ms 睡眠轮询最多 250ms。

**影响**：错误场景 CPU 空转；关闭延迟最多 250ms。

**建议**：accept 错误分类处理并退避（backoff）；shutdown 使用 notify/JoinHandle 等待。

**置信度**：中。

---

## ROB-07 独立服务响应长度 as u16 截断与查询长度上限（低）

**位置**：`diting-runtime/src/standalone.rs` `serve_tcp_connection`、`diting-runtime/src/tunnel/dnsflow.rs` `serve_tcp`

**事实**：TCP 响应写回使用 `response.len() as u16`（standalone 与 tunnel `dnsflow::serve_tcp` 的 `framed.extend_from_slice(&(response.len() as u16).to_be_bytes())` 均如此）；若响应长度超过 65535 会被截断（正常由上游/DNS 线格式约束，但构造路径/未来扩展可能超限）。TCP 查询长度 `size` 最小 12、最大 u16，无额外上限检查（分配最多 64KB/请求，可接受）。

**影响**：异常响应可能被截断；每连接无请求数上限但受 15s idle 限制。

**建议**：写回前检查长度并返回错误/截断为合法响应；增加每连接请求数/速率限制。

**置信度**：中。

> **核验标注（2026-12-30）**：`as u16` 截断属实（`standalone.rs:347`、`tunnel/dnsflow.rs:84`）。但“TCP 查询长度最小 12、最大 u16、无额外上限检查”只适用于 standalone（`standalone.rs:330-334`）；隧道 `dnsflow::serve_tcp` 使用 `Frames` 解析器，有 `MAX_FRAME=16384` 上限并跳过零长度及超限帧（`dnsflow/frames.rs:16,62-78`），每批最多产出 16 帧（`:17,41-43`）。15s idle 两者均成立（standalone `TCP_IDLE_TIMEOUT`、dnsflow `DNS_IDLE_TIMEOUT`）。

---

## ROB-08 配置应用部分失败时缺少原子性（低）

**位置**：`diting-runtime/src/engine/config.rs` `apply_dns_config`

**事实**：`set_dns64` 等失败时只记录错误日志，旧状态保留，但其余配置仍继续应用，导致配置处于部分更新的混合状态。

**影响**：用户下发错误配置后，系统以混合状态运行，排障困难。

**建议**：先校验/构建全部新配置再一次性提交；失败时回滚并返回明确错误。

**置信度**：中。

> **核验标注（2026-12-30）**：该问题在当前代码下不可触发，描述不属实：`apply_dns_config` 先执行 `DnsConfig::from_json(payload)?`（`config.rs:13`），解析失败会在任何状态修改前返回 `Err`；之后的所有更新（`cache.apply_policy`/`set_capacity`/`publish_resolver`/原子量写入/`set_rate_limit`/`set_connection_rate_limit` 等）均不会失败。唯一带 `Result` 的 `set_dns64(config.dns64, &[])` 传入空前缀列表，`diting_dns64_core::Engine::new` 对空前缀不会返回错误（`diting-dns64-core/src/engine.rs:21-52`，空前缀回退 well-known prefix），因此 `config.rs:26-28` 的日志分支实际不可达，不会出现部分更新的混合状态。若未来在 `apply_dns_config` 中引入可失败的配置项，该原子性风险才会成立。

---

## ROB-09 Standalone TCP 单连接无查询速率限制与读错误处理（中低）

**位置**：`diting-runtime/src/standalone.rs:307`、`:325` `serve_tcp_connection`

**事实**

- 与 COR-29 相同：`timeout(read_exact).await.is_err()` 判断遗漏 `Ok(Err(_))`，异常断连后会用零填充 query 继续处理；
- standalone TCP 连接只在 accept 时检查 `engine.allow_client`（按 IP），未对每条查询应用 `engine.allow_connection_rate(BucketKind::Query, ...)`；已建立的单连接可无限制流水线发送查询，而 tunnel 的 `dnsflow::serve_tcp` 对每条查询都检查 Query 桶；
- `spawn_udp` 与 `spawn_tcp` 的 `recv_from`/`accept` 错误直接 `continue`，持久错误（如 Windows UDP ICMP 重置、fd 耗尽）可能忙循环。

**影响**

单连接即可绕过查询速率限制进行 DNS 放大/资源消耗；错误路径 CPU 空转。

**建议**

- 对每条查询调用 `allow_connection_rate(BucketKind::Query, ...)`（或引入每连接速率/并发限制）；
- 修正 `read_exact` 错误判断；
- accept/recv 错误分类并退避（sleep/backoff），持续错误时记录日志。

**置信度**：高。

> **核验标注（2026-12-30）**：速率限制与错误 `continue` 两点属实（standalone 仅 accept 时 `allow_client`，无 `allow_connection_rate(Query)`；tunnel `dnsflow.rs:70-77` 每查询检查 Query 桶；`standalone.rs:241-243,295-297` 错误直接 `continue`）。但读错误描述需修正：`serve_tcp_connection` 现在位于 `standalone.rs:314`，第一个 `read_exact(&mut length)`（`:326-329`）已用 `match` 正确处理 `Ok(Err(_))`，仅第二个 `read_exact(&mut query)`（`:335-339`）仍用 `.is_err()` 遗漏 `Ok(Err(_))`；且异常断连时零填充 query 传入 `serve_for_client` 后，`query_infos` 对全零头返回空（`diting-dns-core/src/message.rs:99-115`），`serve_for_client` 返回 `None`，下一轮长度读取即因 EOF 退出，不会回包也不会无限循环。文档中的 `:307/:325` 行号已过时。

---

## ROB-10 配置校验宽松与静默失败（低）

**位置**

- `diting-config-core/src/endpoint.rs:20` `validate_host_port`
- `diting-config-core/src/endpoint.rs:35` `validate_doh`
- `diting-config-core/src/rewrite.rs:18` `classify`
- `diting-runtime/src/engine/ip_rules.rs:34` `IpRuleStore::from_json`

**事实**

- `validate_host_port` 用 `split_host_port(server)` 仅检查格式，忽略返回的端口字符串，且 `split_host_port` 不校验端口为数字：`1.1.1.1:abc`、`1.1.1.1:`、`dns.example:99999` 均通过配置校验；host 部分只拒绝“含冒号但不是 IP”的情况，含空格等非法字符的主机名也会通过。
- `validate_doh` 的 `valid_authority_port` 对空端口（`https://host:`）返回 true（测试明确接受该形式，与 Go URL 解析兼容），但不检查端口范围；对 `[..]` 只检查存在 `]` 及后缀端口，不校验括号内是否为合法 IPv6，`https://[not-an-ip]/x` 可通过配置校验并在运行期 Uri/ServerName 解析时才失败；host 仅排除 `%`/空格/反斜杠。
- `rewrite::classify` 接受任意非 IP 目标字符串作为 cname（测试明确接受 `not a host?`），后续成为 MITM `Location` 头值（可触发 COR-07 panic）。
- `IpRuleStore::from_json` 对非法 CIDR（如拼写错误、带空格、前缀越界）静默跳过，`set_ip_rules` 仍返回 `Ok`，用户无法察觉 IP 阻断规则未生效。

**影响**

错误配置被接受后在运行期表现为解析失败、panic 或过滤静默失效；排障困难，且 rewrite 目标问题可被远程请求触发 panic（见 COR-07）。

**建议**

- 校验 plain/DoT 端口必须为 1..=65535 数字；校验 host 字符集/长度（或明确允许域名与 IP 两种形式并分别校验）；
- DoH URL 校验端口范围合法（空端口按现有测试保留兼容），并校验 `[..]` 内为合法 IPv6；
- rewrite 目标校验为合法域名/IP 或至少为合法 HeaderValue 字符集；
- IP 规则解析对非法 CIDR 返回错误（或至少通过 skipped/诊断上报），不要静默丢弃。

**置信度**：高（源码已核对）。

---

## ROB-11 Resolver 统计 FFI 数值未校验：weight 线性循环与时间减法溢出（低中）

**位置**：`diting-resolver-core/src/stats.rs:75-90` `score_at`、`:160-180` `record_failure_weight`、`diting-resolver-core/src/ffi.rs:44-120`

**事实**：

- `diting_resolver_record_failure(handle, weight, now_ns)` 直接透传任意 `u32` weight；`record_failure_weight` 在持有写锁期间执行 `for _ in 0..weight` 逐次更新 `fail_rate`。weight=u32::MAX 时会阻塞该 provider 统计锁并空转约 40 亿次（内部调用只传 1 或 `CIRCUIT_TRIP_THRESHOLD=3`，但 FFI 暴露任意值）；
- `score_at(now_ns)` 中 `let since = now_ns - self.last_failure_ns` 为非饱和减法；`record_failure`/`score` 均可通过 FFI 传入任意 `i64`，组合极端值会在 debug 构建溢出 panic（且这些 FFI 未包 `catch_unwind`，跨 FFI panic 属 UB），release 下回绕为错误衰减；
- `record_success(rtt_ns, now_ns)` 未拒绝负 `rtt_ns`，可写入负 EWMA；`record_censored(elapsed_ns)` 对负值也可能进入 `observe_rtt`。

**影响**：宿主/FFI 调用方（或模糊测试）可用异常数值让 resolver 统计线程长时间占用 CPU 或触发 panic；正常调用路径不受影响。

**建议**：限制 `weight` 上限（或改为闭式计算 `fail_rate`，避免 O(weight) 循环）；`since` 使用 `saturating_sub`，对 `rtt_ns`/`elapsed_ns` 做非负校验；FFI 统一 `catch_unwind`。

**置信度**：高（源码已核对）。

> **核验标注（2026-12-30）**：weight 线性循环、非饱和减法、任意 `now_ns`/`rtt_ns` 溢出与负 EWMA 风险均属实（内部调用仅传 1 或 3，`stats.rs:152-158`）。需补充两点：1) `record_censored(elapsed_ns)`（`stats.rs:195-205`）在 `sample_count==0` 或 `elapsed_ns <= ewma_rtt_ns` 时直接返回，负值只有在已存在负的 `ewma_rtt_ns`（即先前 `record_success` 传入负 RTT）且 `elapsed_ns > ewma_rtt_ns` 时才会进入 `observe_rtt`，并非任意负值都可写入；2) 行号修正：`diting-resolver-core/src/ffi.rs` 的 `record_success` 在 `:39-51`，`:109` 是 `score`。

---

## ROB-12 TrafficTracker 的 UID 表无上限，FFI 可无限插入（低）

**位置**：`diting-telemetry-core/src/traffic.rs:46-105`、`diting-telemetry-core/src/ffi.rs:118-130` `diting_telemetry_traffic_record`

**事实**：`TrafficTracker` 的 `State.uids` 为 `HashMap<i32, Counters>`；`record` 对任意 `uid > 0` 插入新条目，`tick` 只清零 delta、不移除无流量条目，也没有容量上限/淘汰；FFI `diting_telemetry_traffic_record` 直接接受任意 `uid` 与 `tx/rx`。运行时 UID 来自系统应用，数量有限，但 FFI 调用方或异常输入可插入大量 UID。

**影响**：每个 UID 常驻一个 `Counters`（4 个 AtomicU64）并进入每次 `tick` 的全表遍历，内存与 CPU 随 UID 数量线性增长；`unique_uids()` 以 `u32` 截断（理论）。

**建议**：为 UID 表设置上限/淘汰（如保留最近活跃 UID 或清理全零条目）；FFI 限制 UID 范围或单次调用增量；`unique_uids` 使用饱和转换。

**置信度**：高。

> **核验标注（2026-12-30）**：核心事实属实（`uids` 为无上限 `HashMap<i32, Counters>`，`tick` 只清零 delta 不移除条目，FFI `:118-129` 原样透传）。补充细节：`record` 仅在 `uid > 0 && (tx > 0 || rx > 0)` 时插入条目（`traffic.rs:64-67`），非正 `tx/rx` 或 `uid <= 0` 不会增长表；正数任意 `uid` 仍可无限插入。

---

## ROB-13 MITM Session 的 JoinSet/upgrades 在长连接期间不回收（低）

**位置**：`diting-runtime/src/mitm/session.rs:352-365` `spawn_driver`、`:367-400` `spawn_upgrade`、`:254`/`:871` 清理路径

**事实**：

- `Session::spawn_driver` 为每个上游 HTTP/1.1/HTTP/2 连接向 `self.tasks: JoinSet<()>` `spawn` 一个驱动任务；`serve_inner`/`handle` 期间没有调用 `try_join_next` 回收，只有 `shutdown_async` 才 `abort_all` + 等待；
- `spawn_upgrade` 把每个 101 升级中继任务 `tokio::spawn` 后 push 到 `self.upgrades: Vec<JoinHandle<()>>`，同样只在 `serve_inner` 结束或 `shutdown_async` 时统一 abort/await，完成的任务不会提前移出 Vec。

**影响**：长寿命的客户端连接（尤其 HTTP/2 复用）在反复上游重连或大量 WebSocket 升级时，已完成任务的 JoinHandle/JoinSet 槽位持续累积，直到会话结束才释放；属有界但随会话时长增长的资源占用。

**建议**：在请求处理/连接循环中周期性 `try_join_next` 回收 `tasks`；升级任务改用带回收的 `JoinSet` 或记录完成状态并在下一次升级时清理已结束句柄；限制单会话升级数量。

**置信度**：高（源码结构）。

---

## ROB-14 多个有界缓存/去重表满时整表清空而非淘汰（低）

**位置**：

- `diting-telemetry-core/src/uidcache.rs:99-113` `FlowUidCache::store`、`:160-170` `UidPackageCache::store`
- `diting-connlog-core/src/dedup.rs:41-54` `ConnLogDedup::mark_key`
- `diting-runtime/src/dns/negative.rs:44-55` `NegativeCache::put`（满 4096 后 clear）

**事实**：这些结构在达到上限时采用整表清空策略：`FlowUidCache` 先 retain 过期项，仍满则 `entries.clear()`；`UidPackageCache` 直接 `entries.clear()`；`ConnLogDedup` 用新 `HashSet` 替换并 `cleared+=1`；`NegativeCache` 在 retain 后仍满则 clear。高基数流量（大量短连接四元组、大量目标地址、大量不同包名）下会周期性整体失效。

**影响**：清空后短期内同一条连接日志可能重复记录（去重失效）、UID/包名查询全部 miss 并重新调用解析器、负缓存同时丢失全部失败记忆；表现为突发日志重复/解析抖动，而非内存无限增长。`ConnLogDedup::build_key` 在 prefix 与 app 之间也无分隔符，若 app 含 `|` 可能与其他字段组合碰撞（Android 包名通常不含）。

**建议**：改为固定容量 LRU/时钟淘汰（或分批删除最旧条目），避免整表清空；key 构造加明确分隔符或长度前缀。

**置信度**：高（源码逻辑）；严重性低，属设计取舍。

> **核验标注（2026-12-30）**：行为均属实（FlowUidCache 先 retain 后 clear；UidPackageCache 直接 clear；ConnLogDedup 替换新 HashSet；NegativeCache 先 retain 后 clear；`build_key` 的 `prefix+app` 无分隔符且字段以 `|` 拼接）。仅行号需修正：`FlowUidCache::store` 在 `uidcache.rs:78-98`，`UidPackageCache::store` 在 `:145-160`；`ConnLogDedup::mark_key` 在 `dedup.rs:44-55`；`NegativeCache::put` 在 `negative.rs:33-49`。

---

## ROB-15 Logs 的 sink 被移除/切换时 flusher 会 drain 并丢弃待发送日志（低）

**位置**：`diting-engine-core/src/logs.rs:113-124` `set_sink`、`:197-243` `flush_loop`/`emit`

**事实**：`emit` 先从 `LogAggregator` 执行 `drain(max)`，之后才读取 `sink`；当 `set_sink(None)` 或 sink 写入失败/为 `None` 时，`target` 为 `None`，已 drain 的 rows 直接被丢弃且不计入 dropped；`flush_loop` 在收到 `Stop` 后仍会继续 `emit` 直到排空。若宿主在停止或切换日志 sink 前仍有 pending 行，这些日志会静默丢失。

**影响**：日志丢失/审计缺口，且不体现在 `dropped()` 统计中；属边界生命周期问题。

**建议**：`emit` 先获取 sink 再 drain；无 sink 时不要 drain（保留 pending 或显式计入 dropped）；`set_sink(None)` 前可先 flush；停止路径在 sink 为 `None` 时明确处理。

**置信度**：高。

> **核验标注（2026-12-30）**：`emit` 先 `drain` 再读取 sink、sink 为 `None` 时丢弃且不计入 `dropped`、`Stop` 后继续排空均属实（`logs.rs:224-226,229-243`）。措辞需修正：`EventSink::batch` 返回 `()`，不存在“写入失败”分支；丢弃仅发生在 sink 为 `None`（`set_sink(None)` 或 `RwLock` 中毒导致读取失败）时，`Some`→`Some` 切换不会丢行而是交给新 sink；公开 `flush()`（`:121-134`）则先取 sink 再 drain。

---

## ROB-16 Resolver StatsStore 按 provider key 无限增长（低）

**位置**：`diting-engine-core/src/resolver/mod.rs:32-46` `StatsStore`、`:225-275` `build_provider`

**事实**：`StatsStore::get` 以字符串 key 为键在全局 `Mutex<HashMap<String, Arc<ProviderStats>>>` 中 `entry(...).or_insert_with(...)`，从不移除；key 在 provider.id 为空时由 `protocol:server:url` 组成，非空时直接使用配置的 `provider.id`。`Resolver::configured` 每次重建 resolver 都复用同一个 `StatsStore`，但不会清理已删除 provider 的条目。反复应用包含新 provider id 的 DNS 配置会使 map 与 `ProviderStats` 持续累积。

**影响**：配置热更新/FFI 反复下发不同 provider id 时内存缓慢增长；每个条目包含统计原子量，数量可达配置更新次数。属低严重性资源泄漏。

**建议**：在 `Resolver::configured` 重建后对 StatsStore 做保留当前 provider key 的裁剪（或按 resolver 生命周期隔离 StatsStore），并为 key 数量设上限。

**置信度**：高。

---

## ROB-17 隧道 UDP DNS 查询在 dns_permits 耗尽时静默丢弃（低）

**位置**：`diting-runtime/src/tunnel/session/udp.rs:43-59`、`diting-runtime/src/tunnel/session/mod.rs:22-23`

**事实**：`dispatch_udp` 的 `FlowAction::HandleDns` 分支先通过查询速率限制并记录上行流量，然后执行 `dns_permits.clone().try_acquire_owned()`；池上限 `MAX_DNS_INFLIGHT = 256`，获取失败时直接 `return`，既不回送响应也不记录丢弃计数/日志。与 standalone 的 256 permit 问题（ROB-01）类似，但这是隧道内 UDP DNS 路径。

**影响**：上游 DNS 变慢或并发查询突发超过 256 时，新的 UDP DNS 查询被静默丢弃，客户端超时重试；流量计数已增加但无任何可观测性。

**建议**：对获取失败计数并记录日志/指标，或等待 permit（带超时）而不是立即丢弃；评估把 DNS 处理与通用流控解耦。

**置信度**：高。

---

## ROB-18 MITM 上游 HTTP 响应头/响应体无超时，慢上游可长期占用会话许可（中）

**位置**：`diting-runtime/src/mitm/limits.rs:13-18`、`:67-72` `MitmLimits`、`diting-runtime/src/mitm/session.rs:514-600` `handle`、`:626-712` `send`、`diting-runtime/src/mitm/activity.rs:71-90` `idle_watch`、`diting-runtime/src/mitm/handler.rs:460-530` `tls_dialer`

**事实**：

- `MitmLimits` 只定义 firstByte/clientHello/requestHeader/tlsHandshake/upstreamConnect/sessionIdle 超时，没有上游响应头或响应体读取超时；
- `Session::send` 中 `sender.ready().await`、`try_send_request(request).await` 以及等待上游响应头均无 `tokio::time::timeout` 包裹；`connection_for`/`dial` 只在建连/TLS 握手阶段受 `upstream_connect_timeout`/`tls_handshake_timeout` 约束；
- `handle` 开头通过 `begin_request()` 获取 `ActivityGuard`，在等待上游响应头和响应体流式返回期间 `Activity.inflight > 0`；`idle_watch` 在 `inflight > 0` 时只等待 `done.notified()`，不会按 `session_idle_timeout` 超时；
- 响应体虽然受 `max_response_body_bytes` 字节上限，但上游可每几十秒滴流一个字节，直到 64MB 或 flow 级空闲/取消（依赖上层 flow 生命周期），持续占用一个 session permit 与客户端连接。

**影响**：恶意或故障上游在完成 TLS 握手后不返回响应/缓慢滴流，可让大量 MITM 会话长期占用 `SessionLimiter`（默认 `max_sessions=4096`），耗尽后所有新连接只能降级为 `relay_peeked` 透传（绕过 MITM 过滤），或造成连接堆积/资源耗尽；客户端也长期等待。

**建议**：为上游响应头增加超时（如复用 requestHeader/upstream 超时或新增 upstreamResponseHeaderTimeout），为响应体读取增加读空闲超时（与 `session_idle_timeout` 独立，需在流式 body poll 中实现）；超时后返回 504/关闭并释放 permit，且让 `idle_watch`/取消能及时终止等待。

**置信度**：高（超时配置与 `send`/`idle_watch` 路径明确；实际持续时间受上层 flow idle/cancel 影响）。

> **核验标注（2026-12-30）**：核心事实属实：`MitmLimits` 无上游响应头/响应体超时，`Session::send`（`session.rs:626-707`）对 `try_send_request`/`sender.ready()`/等待响应头无超时包裹，`idle_watch`（`activity.rs:71-89`）在 `inflight > 0` 时只等待 `done.notified()`，`tls_dialer` 在 `handler.rs:471-525`。位置微调：`begin_request()` 不是在 `handle` 开头调用，而是在 `carry` 的 `service_fn` 闭包中（`session.rs:290-297`）为每个请求调用，并将 `ActivityGuard` 通过 `guarded(body, guard)` 绑定到响应体生命周期。补充：由于 flow 300s idle 过期不会发送 cancel（ROB-22），响应体滴流实际只受 64MB 上限与 cancel/AbortAll/会话关闭约束，没有 300s 上界。

---

## ROB-19 DTRI 头中的 sources 数量未与文件大小校验，可触发巨量内存分配（中）

**位置**：`diting-policy-core/src/dtri_read.rs:66`、`:83-99` `DtriReader::open`

**事实**：`open` 从文件头读取 `sources = be_u32(data, 16)`，随后只对 `node_offset`/`edge_offset`/`label_offset`/`source_offset`/`source_end` 做加法溢出与 `source_end > data.len()` 检查，没有校验 `sources` 与 `sources_bytes`、`data.len()` 的关系；紧接着执行 `let mut source_names = vec![String::new(); sources];`。构造一个 36 字节以上、`bloom_bytes=0`、`nodes=edges=labels=sources_bytes=0`、`sources=0xFFFFFFFF` 的 DTRI 文件即可通过 `source_end <= data.len()` 校验，并尝试分配约 4.29e9 个 `String`（24 字节/元素，约 96GB），在 Windows/受限环境直接分配失败 abort，在 overcommit 系统也会初始化/触碰巨量内存；32 位平台容量溢出还会 panic。`source_names` 遍历时即使很快因读不到名字而 `break`，分配已经发生。此外循环从 `source_offset` 开始，但 `be_u32(data, cursor)`/`data.get(cursor..end)` 都以整个 mmap 为边界，未限制在 `source_offset..source_end`；当 `sources_bytes` 小于实际尾部数据或文件带尾随字节时，会把 source 区域之后的字节当作 source name 读取（畸形头下越界读取声明区域）。

**影响**：策略快照加载损坏或被篡改的 DTRI 规则文件（过滤列表/规则文件可能来自下载或外部更新）时可导致进程 OOM/abort，属于本地/供应链 DoS。

**建议**：分配前校验 `sources <= sources_bytes / 4`（或 `sources <= data.len() / 4`）并设置合理上限；`source_names` 读取循环使用 `checked_add` 并严格限制在 `source_offset..source_end` 内；对 `sources_bytes`/`labels_bytes`/`bloom_bytes` 与文件实际长度一致性做完整校验；补充畸形头测试。

**置信度**：高（分配语句与校验缺口明确）。

---

## ROB-20 BootstrapKernel 的 health/cache 表无容量上限，过期缓存不清理（低）

**位置**：`diting-bootstrap-core/src/engine.rs:25-36` `State`、`:126-145` `health_for/cache_put/cache_get`、`diting-bootstrap-core/src/ffi.rs:70-160`、`diting-engine-core/src/resolver/bootstrap.rs:64-83` `Bootstrap::update`

**事实**：

- `State` 使用两个无上限 `HashMap<String, Health>` 与 `HashMap<String, CacheEntry>`；`health_for` 对任意 id 插入新 `Health`，`cache_put` 对任意 host 插入，`cache_get` 遇到过期条目只返回 `None` 而不删除；
- FFI 暴露 `diting_bootstrap_record_result`、`score`、`plan`（entries 中每个 id）与 `cache_put`，调用方传入任意 id/host 可无限增长；`health_count` 仅用于观测，没有容量上限或淘汰；
- 运行时 `Bootstrap::resolve_host` 只缓存上游 provider 主机名，正常规模有限；但 `Bootstrap::update` 只调用 `clear_cache()`，不清 `health`，反复热更新 provider 配置会累积旧 provider id 的 Health（除非调用 `reset()`）；长期不更新配置时，不同 host 的过期缓存条目也不会被删除。

**影响**：长寿命进程、频繁配置热更新或直接 FFI 调用时内存持续增长；可能造成低概率 OOM 或观测计数膨胀。

**建议**：为 health/cache 设置容量上限和淘汰策略，或定期清理过期 cache；`cache_get` 发现过期条目时删除（写锁或后台清理）；`Bootstrap::update` 时清理不再存在的 provider id 或重置对应 health；补充容量/过期清理测试。

**置信度**：高（代码路径明确；正常运行时 host 来源有限，故定低）。

> **核验标注（2026-12-30）**：行为均属实（`State` 两个无上限 HashMap、`health_for` 任意 id 插入、`cache_get` 过期只返回 None 不删除、`Bootstrap::update` 只 `clear_cache()` 不清 health、FFI 暴露的接口均可触发增长）。仅行号需修正：`State` 在 `engine.rs:24-33`，`cache_get`/`cache_put` 在 `:128-146`，`health_for` 在 `:173-178`；`ffi.rs` 相关导出覆盖 `:61-177`；`Bootstrap::update` 在 `resolver/bootstrap.rs:59-76`。

---

## ROB-21 diting_mitm_blacklist 失败路径不初始化输出 payload 指针（低）

**位置**：`diting-mitm-core/src/ffi.rs:194-215` `diting_mitm_blacklist`

**事实**：函数在 `payload_out`/`payload_len` 非空时，若 handle/host/reason 无效（空指针或非 UTF-8 等），或 `filter.blacklist(...)` 返回 `None`（host 为空、或该 host 已在有效黑名单中），会直接 `return 0`，没有像同文件 `diting_mitm_set_host_list_detailed`、`diting_mitm_diagnostics`、`diting_mitm_record_failure` 那样调用 `write_payload(Vec::new(), payload_out, payload_len)`；调用方若按统一约定在返回 0 时仍读取输出指针/长度，会读到未初始化值（若调用方预先置 null/0 则不受影响）。同类“错误路径不写输出”也出现在 `diting-dns-core/src/ffi.rs`（`diting_dns_query_info`/`diting_dns_extract`/`write_plan`/`diting_dns_rewrite_lookup` 的 `STATUS_BAD_PAYLOAD` 路径）、`diting-cert-core/src/ffi.rs`（`diting_cert_load`/`diting_cert_issue`/`diting_cert_ca_pem` 参数错误路径）与 `diting-dns-cache-core/src/ffi.rs`（`diting_dns_cache_get`/`update_policy` 参数错误路径）。

**影响**：依赖“返回 0 也输出空 payload”约定的 FFI 调用方可能解引用未初始化指针或读取脏长度，造成崩溃或错误解码；属于低概率 FFI 边界健壮性问题。

**建议**：在所有失败 `return 0` 前写入空 payload（或先初始化 `*payload_out = null_mut()`、`*payload_len = 0`），并在 FFI 文档/测试中明确失败时输出为空 payload；补充已黑名单、空 host、非法 UTF-8 测试。

**置信度**：高（源码路径明确；实际影响取决于调用方是否预初始化）。

---

## ROB-22 TCP flow 空闲超时只移除 netstack 条目，不同步清理 session flows/writeback 与任务（中）

**位置**：`diting-runtime/src/tunnel/session/stack.rs:112-119`、`diting-runtime/src/netstack/stack/tcp.rs:150-168` `expire_idle`、`diting-runtime/src/tunnel/session/tcp.rs:190-230` `dispatch_tcp_output`、`diting-runtime/src/tunnel/writeback.rs:100-170`

**事实**：

- `Netstack::expire_idle` 遍历 `self.tcp`，对超过 `tcp_idle`（默认 300s）的 flow 调用 `tcp_remove` 回收 socket 并递增 `stats.tcp_expired`，但只修改 netstack 内部 map；`spawn_stack` 主循环调用 `net.expire_idle(now)` 后没有把过期 key 交给 `flows`/`writes`。
- `flows: HashMap<TcpKey, Flow>` 只在 `dispatch_tcp_output` 收到 `output.closed`、`Event::Abort`、`AbortAll` 或 `Event::Write` 短写失败时移除；过期 flow 已从 `self.tcp` 删除，`collect_tcp_output_into` 不会再产出它的输出，因此 `flows` 中的条目及其 `tx: mpsc::Sender<Inbound>`/`cancel` 永远保留。
- `tx` 保持存活使 relay/MITM/DNS flow 任务在 `rx.recv()` 上不会因通道关闭而退出（除非自身有超时或上游关闭）；MITM handler 若在 keep-alive 等待请求、relay 若在等待 inbound/上游，会继续占用 tokio task 与上游 TCP 连接；`WriteBacklog.entries` 中该 key 的待写数据/credit 也不会被 `forget`。
- 仅在相同四元组后续被复用并覆盖 `flows` 条目、`AbortAll` 或 Session shutdown 时才可能清理；大量空闲连接（如 HTTP keep-alive 超过 300s 或半开连接）会持续累积。

**影响**：正常长连接空闲超时后残留 `flows` 条目、flow 任务与上游连接，长期运行导致任务/内存/上游连接泄漏；同时客户端在旧连接上再发数据时 netstack 已无 flow，不会收到 RST，连接表现为挂起（与 COR-09 的退出路径问题相互放大）。

**建议**：让 `expire_idle` 返回过期 key 列表（或提供 drain 接口），在 stack 主循环中对每个过期 key 发送 cancel、从 `flows` 移除并 `writes.forget`；统一 `net.tcp_remove` 与 session 状态清理；补充 `tcp_idle` 过期后 active_sessions/task/upstream 清理测试。

**置信度**：高（调用链明确；实际泄漏时长取决于 flow 任务是否因其他条件退出）。

> **核验标注（2026-12-30）**：核心清理缺失属实（`expire_idle` 只从 `self.tcp` 移除并回收 socket，不返回过期 key；`flows` 中的条目与 `tx`/`cancel`、`WriteBacklog` 条目仅在 Abort/AbortAll/short write/`try_send` 失败/复用或关闭时清理）。但影响中两处需修正：1) “客户端再发数据不会收到 RST、连接挂起”不属实：`ingress` 在 `dispatch` 后仍把合法包推入 smoltcp 设备（`stack.rs:149-155`），过期时 `tcp_remove` 已从 `SocketSet` 移除 socket（`netstack/stack/tcp.rs:12-26,109-115`），smoltcp 0.14.0 对无匹配 socket 的非 RST TCP 包会回复 RST（`iface/interface/tcp.rs:46-58`），因此客户端再发数据会收到 RST；2) MITM 侧若处于空闲 keep-alive，会话的 `idle_watch` 会在默认 30s 后关闭（`session.rs:299`、`activity.rs:71-89`），并非都会持续到 300s；但等待上游响应（ROB-18）时无超时，仍会长期占用。位置修正：`dispatch_tcp_output` 在 `tunnel/session/tcp.rs:142-185`（并会在 `flow.tx.try_send` 返回 `Err` 时移除 flow，`:167-173`）；`WriteBacklog::forget` 在 `writeback.rs:108-118`。

---

## ROB-23 Tunnel Session::start 线程创建部分失败时未回滚，已启动线程泄漏（低）

**位置**：`diting-runtime/src/tunnel/session/mod.rs:37-70` `Session::start`、`diting-runtime/src/tunnel/session/io.rs:15-73` `spawn_reader`/`spawn_writer`

**事实**：`Session::start` 依次执行 `io::spawn_reader(...)?`、`io::spawn_writer(...)?`、`stack::spawn_stack(...)?`；若后两次线程创建失败，前面已启动的 reader/writer 线程的 `JoinHandle` 被直接 drop，`stop` 仍为 false，且未关闭 `link`/`events`/`egress`，线程继续运行并持有 link 等 Arc；`Session` 未构造成功，调用方无法 stop。若 `spawn_reader` 成功而 `spawn_writer` 失败，reader 线程可能永久阻塞在 `link.recv`；若 `spawn_stack` 失败，reader/writer 都残留。

**影响**：OS 线程创建失败（资源耗尽/权限限制）时留下不可回收线程与文件描述符/TUN link，重试启动会进一步累积；属低概率健壮性问题。

**建议**：记录已启动 JoinHandle/stop flag，任一 spawn 失败时设置 stop、close link/events/egress、join 已启动线程后再返回 Err；或先完成所有 fallible 资源准备再启动线程；补充故障注入测试。

**置信度**：高（代码路径明确；触发依赖线程创建失败）。

---

## ROB-24 StatusDispatcher 替换 sink 后不重放最后状态，新接收方可能漏掉当前代理状态（低）

**位置**：`diting-engine-core/src/outbound/mod.rs:175-203` `StatusDispatcher`、`diting-runtime/src/engine/mod.rs:278-280` `set_outbound_status_sink`、`diting-runtime/src/engine/full.rs:58-62`

**事实**：`StatusDispatcher::report` 先用 `last` 去重（state/message 相同则直接 return），再调用当前 sink；`set` 只替换 `sink`，既不清理 `last` 也不向新 sink 重放最后状态。`Engine::start_full_with_link` 在启动时 report(`"connecting"`)/report(`"disabled"`)；若 sink 在此之后设置或中途替换，而代理状态未再变化（如 disabled 或已有 ready 连接不再 dial），新 sink 永远收不到当前状态；重启时若状态与上次相同也会被去重。

**影响**：host/UI 的状态回调可能缺失或显示旧状态，直到下一次状态变化；不影响转发功能，属可观测性/契约健壮性问题。

**建议**：`set` 保存并立即向新 sink 发送 last 状态（或清空 last 并在设置后主动查询/报告当前状态）；对 sink 替换场景增加测试；考虑 `set(None)` 后重设时重放。

**置信度**：高（代码路径明确；实际影响取决于调用方设置 sink 的时机与是否依赖初始状态）。

> **核验标注（2026-12-30）**：核心事实属实（`StatusDispatcher::report` 先按 `last` 去重再读当前 sink，`set` 不重放/不清 `last`；`start_full_with_link` 在 `full.rs:58-62` 上报 connecting/disabled，后续 `report("ready")` 若与 `last` 相同也会被去重）。补充：`restart_full_with_link`（`full.rs:67-87`）本身完全不调用 `report`，因此经该入口重启时即使状态变化也不会主动上报，需等下一次 dial/error 触发；这与 `start_full_with_link` 的重复上报去重是两个不同缺口。

---

## ROB-25 Attribution 清除/替换解析器时不清 UID/包名缓存（低）

**位置**：`diting-runtime/src/attribution.rs:49-68`、`:85-130` `uid_for`/`package_for`、`diting-telemetry-core/src/uidcache.rs:9-12`

**事实**：`clear()`/`clear_uid_resolver()`/`clear_app_resolver()` 只把 resolver 槽置 None，不清 `flows: FlowUidCache` 与 `packages: UidPackageCache`；`install_uid_resolver`/`install_app_resolver` 替换解析器时也不清缓存。`uid_for` 在调用 resolver 前先查 `flows.lookup`（正缓存 TTL 2s，负缓存 0.5s），`package_for` 先查 `packages.lookup`（TTL 60s）；因此调用 `clear()` 后已缓存 flow 仍返回旧 UID/旧包名直到 TTL 过期，替换解析器后同一 flow 在 TTL 内仍命中旧值。

**影响**：宿主在运行时切换/清空 UID 或应用名解析器（如重装回调、切用户/包管理器变化）时，新解析结果被旧缓存延迟，清空后仍显示旧归属，可能影响按应用维度的策略与日志；属低概率公开 API 语义问题。

**建议**：`clear*` 与 `install_*` 同时清空对应缓存（至少 `clear()` 清空两者），或为缓存记录解析器 generation 并在替换时失效；补充替换解析器后立即生效的测试。

**置信度**：高（代码路径明确；当前仓库内 `clear*` 无调用方，影响限于宿主调用公开 API）。

> **核验标注（2026-12-30）**：行为属实（`clear*`/`install_*` 均不清 `flows`/`packages`，`uid_for`/`package_for` 先查缓存再查 resolver，TTL 2s/0.5s/60s 正确；仓库内确实没有 `clear*` 调用方）。仅行号需修正：`attribution.rs` 的 `uid_for`/`package_for` 在 `:70-112`（`:49-68` 是 install/clear）；TTL 常量在 `uidcache.rs:4-8`，`FlowUidCache` 在 `:59-113`，`UidPackageCache` 在 `:126-175`（`:9-12` 是 `Addr` 枚举附近，不是缓存定义）。

---

## ROB-26 Engine full 启动/重启失败路径不保留旧会话与状态（低）

**位置**：`diting-runtime/src/engine/full.rs:37-83` `start_full_with_link`/`restart_full_with_link`、`diting-runtime/src/tunnel/session/mod.rs:37-70` `Session::start`

**事实**：`start_full_with_link` 在调用 `Session::start` 前就执行 `connlog.reset()`、`flows.reset()`、`total_queries.store(0)`、`blocked_queries.store(0)`；若 `Session::start` 返回 Err（线程创建失败等，见 ROB-23），这些统计/流表已被清空且没有新会话。`restart_full_with_link` 先用 `slot.take()` 取出旧会话并 `session.stop()`，再 `Session::start(...)?`；若启动失败，旧会话已被停止并移除，`full` 槽为 None，服务中断且无法回滚。

**影响**：瞬时线程/资源错误会导致重启失败并丢失正在运行的隧道会话与统计状态，需要调用方再次启动；属低概率健壮性问题。

**建议**：先完成 `Session::start` 成功后再重置统计/替换槽；或启动失败时保留旧会话并返回错误（restart 可先启动新会话成功后再停止旧会话，注意资源冲突）；补充失败注入测试。

**置信度**：高（代码路径明确；触发依赖 `Session::start` 失败）。
