# 正确性问题排查：MITM 与运行时（research-correctness-runtime.md）

> 对应索引见 [research.md](research.md)。基于 `main`（5c41712）静态阅读，未动态复现。
> 本文为原 `research-correctness.md` 拆分后的 MITM/HTTP、隧道/Netstack、注入与运行时组件部分；其余内容见 [research-correctness-dns.md](research-correctness-dns.md)。

---

## COR-30 Netstack TCP EOF 在通道满时静默丢弃（中）

**位置**：`diting-runtime/src/netstack/stack/tcp.rs:59` `collect_tcp_output_into`、`diting-runtime/src/tunnel/session/tcp.rs:142` `dispatch_tcp_output`

**事实**：`collect_tcp_output_into` 在 `flow.recv_closed && !flow.eof_reported` 时生成 `FlowOutput { eof: true }` 并立即置 `flow.eof_reported = true`。`dispatch_tcp_output` 在 `output.data.is_empty() && output.eof` 时执行 `let _ = flow.tx.try_send(Inbound::Eof);`。当 tx 通道已满（容量 64 个 chunk）时发送失败被忽略，且没有回退 `eof_reported` 或 requeue。

**影响**：高吞吐/小包场景下通道满时 FIN/EOF 事件丢失，relay 侧永远收不到 `Inbound::Eof`，不会向上游半关闭，连接可能一直挂到 idle 超时；对要求半关闭的协议或长连接是正确性问题。

**建议**：EOF 投递失败时保留待发送状态（例如 `eof_pending` 标志），下轮 poll 重试；或为 EOF 使用可靠队列/合并到数据事件；补充通道满场景测试。

**置信度**：中高（源码逻辑清晰；需确认 tx 容量与 try_send 路径）。

> **核验标注（2026-12-30）**：核心事实（`eof_reported` 在生成输出时即置位、通道满时 `Inbound::Eof` 的 `try_send` 失败被忽略且不回退/重排、`FLOW_CHANNEL = 64`）属实；需修正一处条件：`Inbound::Eof` 的 `try_send` 在 `output.eof` 为真时都会执行（`session/tcp.rs:176-178`），并非仅 `output.data.is_empty() && output.eof`；只有数据分支 `try_send(Data)` 返回 `Full` 时才会先 `tcp_requeue(data, output.eof)` 并 `continue`（若 `eof` 为真会重置 `eof_reported`）。因此通道满时 EOF 丢失除 data 为空外，也会在 Data 发送成功但占满最后一个槽位后发生。

---

## COR-31 full_response 对重定向 Location 使用 expect 可 panic（中）

**位置**：`diting-runtime/src/mitm/http.rs:302` `.expect("the response is well formed")`、`diting-runtime/src/mitm/local.rs` `LocalMode::Redirect`

**事实**：`full_response`（`diting-runtime/src/mitm/http.rs:302`）对 `Response::builder().header(...).body(...)` 使用 `.expect("the response is well formed")`。`LocalMode::Redirect`（`diting-runtime/src/mitm/local.rs:160`）的 `Location` 为 `format!("https://{target}")` 拼接请求 `path_and_query`。`target` 来自 `rewrite_target()` → `RewriteTable`，由 `diting-config-core/src/rewrite.rs:18` 的 `classify` 生成：它只做 `go_lower_trim_dot(target)`，不校验域名/头值合法性（测试明确接受 `"not a host?"`）。因此配置中 rewrite 目标若包含控制字符（`\r`/`\n`）或非 ASCII 字符（如中文域名），`HeaderValue` 构造失败，`full_response` 直接 panic；请求 path 由 `http::Uri` 保证 ASCII 合法性，但 target 来自配置不受此保护。

**影响**：错误或含国际化域名的 rewrite 配置会导致访问被重写域时 MITM 任务 panic（连接中断；若 panic 在共享线程/未捕获任务中可能影响稳定性）。该 panic 发生在 tokio 任务内时不会发送 `Abort`/`CloseWrite` 事件，netstack flow 可能一直保留到 300s 空闲超时（与 COR-33 同类）。

**建议**：`full_response` 返回 `Result` 并在 header 非法时生成 500/502；`classify`/rewrite 配置校验目标为合法 host（ASCII/punycode，禁止控制字符）；`Location` 构造使用 `HeaderValue::from_str` 并显式处理错误。

**置信度**：高（配置分类与响应构造路径已逐行核对）。

> **核验标注（2026-12-30）**：控制字符（内部 `\r`/`\n`/NUL 等，首尾空白会被 `go_trim_space` 裁掉）确实会使 `HeaderValue` 构造失败并触发 `.expect` panic，该核心路径属实。但“非 ASCII 字符（如中文域名）”不属实：项目使用的 `http 1.5.0` 中 `HeaderValue::from_str`/`from_bytes` 的校验是 `is_valid(b) = b >= 32 && b != 127 || b == b'\t'`（`header/value.rs:563-565`），允许 0x80–0xFF 字节，中文域名的 UTF-8 字节不会导致构造失败或 panic，只会生成含非 ASCII/obs-text 字节的 `Location` 头（客户端兼容性另论）。此外 `classify` 还会先 `go_trim_space` 并尝试 `parse_ip`，仅非 IP 目标进入 `cname`。

---

## COR-32 CA 保存 marker 从未读取，Windows 替换非原子（中低）

**位置**：`diting-runtime/src/mitm/cert.rs` `save()`、`load_or_generate()`、`atomic_replace()`

**事实**：`save()`（`diting-runtime/src/mitm/cert.rs:385`）写 `.ca-save.txn` marker，但 `load_or_generate`（`:110`）只在加载成功后 `remove_file(&marker)`，从不检查 marker 做恢复/回滚；`save()` 仅在进程内失败时用内存 `old_cert`/`old_key` 回滚。`atomic_replace`（`:445`）在 Windows 上 rename 失败后先 `remove_file` 再 rename，非原子。若在替换 key 与 cert 之间崩溃（或 marker 写入后崩溃），磁盘可能留下 cert/key 不匹配或缺失；下次启动 `load` 失败 → `CaStatus::Regenerated` 重新生成 CA，已安装到系统的根证书失效。

**影响**：异常断电/崩溃后 MITM 根证书被重新生成，用户需重新安装；旧叶证书/信任链失效。

**建议**：启动时处理 txn marker（回滚/恢复备份）；Windows 使用 `ReplaceFile`/`MoveFileEx(MOVEFILE_REPLACE_EXISTING)` 原子替换，或先写临时文件并保留备份。

**置信度**：高（源码逻辑与 marker 处理已核对）。

> **核验标注（2026-12-30）**：核心事实（`.ca-save.txn` 只写不读、仅加载成功后删除；`save()` 仅进程内失败回滚；cert/key 两次替换非事务）属实。需修正两点：1) 仅写入 marker 后尚未替换任何文件就崩溃不会损坏旧证书，下次启动会正常 `load` 成功并返回 `CaStatus::Loaded`、随后删除 marker；只有替换 key/cert 过程中崩溃才会不匹配或缺失。2) 若崩溃使 cert 或 key 任一文件缺失，`load_or_generate` 因 `cert_path.is_file() && key_path.is_file()` 不成立而跳过 `load`，返回 `CaStatus::Generated` 而非 `Regenerated`；仅两文件存在但校验失败（如不匹配）时才返回 `Regenerated`。另外 Rust 标准库 `fs::rename` 在 Windows 上也会替换已存在目标（`MoveFileExW` 等），`atomic_replace` 的 `remove_file` 回退分支只在首次 rename 失败时进入，该分支才存在非原子窗口。

---

## COR-33 MITM 多条退出路径不发送 CloseWrite/Abort（中低，待确认）

**位置**：`diting-runtime/src/mitm/handler.rs` `serve_local`、`intercept_tls`、`handle_tcp_cancellable`；`diting-runtime/src/mitm/stream.rs`（`ClientStream` 无 Drop 实现）

**事实**：`serve_local` 返回后仅在 cancel 时推 `Abort`，否则不推 `CloseWrite`；client TLS 握手失败、`prepare_leaf` 失败等路径直接 return，仅 drop `ClientStream`，无 `Abort`/`CloseWrite`。`ClientStream` 的 Drop 不发送事件。若 tx 仍由 flows map 持有，drop stream 不会关闭 netstack flow。

**影响**：连接可能保持半开；即使 300s idle 过期，按 ROB-22 只移除 netstack 条目，不会清理 session `flows` 表、flow 任务或上游连接，因此可能长期占用 flow 配额、tokio task 与上游资源；客户端可能一直等待响应。

**建议**：为 `ClientStream` 实现 Drop 或在所有退出路径显式 `abort()`/`close_write()`；统一用 guard 确保事件发送。

**置信度**：高（已确认 `ClientStream` 无 Drop、`tx` 由 `flows` map 持有；空闲过期不清理见 ROB-22）。

> **核验标注（2026-12-30）**：核心结论（多条退出路径不发 `CloseWrite`/`Abort`，如 `intercept_tls` 的 client TLS 握手失败/超时、`serve_local` 非 cancel 返回及 `TlsAcceptor::accept` 失败/超时；`ClientStream` 无 Drop 实现；`tx` 由 `flows` map 持有）属实。但“`prepare_leaf` 失败直接 return、仅 drop `ClientStream`”不属实：`serve_local` 的 `prepare_leaf` 失败在 `handler.rs:793-795` 调用 `stream.abort()` 发送 `Abort`；`intercept_tls` 的 `prepare_leaf` 失败在 `handler.rs:654-672` 会转 `relay_peeked`（最终发 `CloseWrite` 或 `Abort`），均非无事件直接返回。另外这些早期返回路径的任务已结束且上游连接已 drop，长期残留的是 `flows` map 条目与 netstack flow（netstack 至多 300s 过期，`flows` 条目按 ROB-22 不会清除）；“占用 tokio task 与上游资源”主要对应 ROB-22 的存活 keep-alive/等待任务，而非这些已返回路径。

---

## COR-34 writeback 完成/半关闭路径可能残留 entry 与 credit（中低，待确认）

**位置**：`diting-runtime/src/tunnel/writeback.rs:101` `flush_all`、`:108` `forget`、`:133` `flush`

**事实**：`flush` 完成后 `entry.credit` 不清空、entry 留在 map，依赖 `forget`/`clear`/`close` 清理。正常 relay 结束只发 `CloseWrite`，需等客户端关闭产生 `output.closed` 才 `forget`；若 flow 因异常只 CloseWrite 不 closed，entry 与 credit 残留。

**影响**：entry 残留占用内存与信号量许可，可能影响背压/资源上限。

**建议**：梳理所有终止路径确保 `forget` 被调用（RAII guard）；flush 完成后清空 credit 或显式释放。

**置信度**：中（需核对 session/tcp.rs 所有分支）。

> **核验标注（2026-12-30）**：核心事实（`flush` 完成后保留 `entry.credit` 且不移除 entry；正常结束需后续 `output.closed`/`Abort`/`AbortAll` 触发 `forget`/`clear`）属实。需修正表述：`close()` 本身并不清理 entry/credit，它只设置 `close_after_pending = true` 并 `flush`，flush 完成后仍保留 entry 直到 `forget`。补充影响：残留 entry 使同一 `TcpKey` 复用时 `entry_with_credit`（`writeback.rs:82-87`）继续复用旧 `credit`，新流传入的 credit 不会被采用，旧 credit 恢复的 permit 不会唤醒等待新 credit 的流，可能导致新流写满 `MAX_PENDING_WRITE` 后卡住。

---

## COR-35 TCP relay 取消竞态：TcpKey 无 generation（中低，待确认）

**位置**：`diting-runtime/src/tunnel/relay.rs`、`diting-runtime/src/tunnel/session/tcp.rs`、`diting-runtime/src/tunnel/session/stack.rs`

**事实**：UDP relay 带 generation 防止旧任务误删/误推新条目；TCP flow 仅以 `TcpKey` 标识，无 generation。取消后 `select!` 随机选择就绪分支，旧 relay 仍可能在新 flow 复用同一四元组时推送 `Event::Write/CloseWrite/Abort`，影响新 flow。netstack 侧快速复用同一四元组的概率取决于端口分配与 TIME_WAIT 处理（smoltcp）。

**影响**：理论上旧连接事件污染新连接，导致新连接被提前关闭或数据错位。

**建议**：为 TCP flow 增加 generation/唯一 id，事件携带 id 并由 netstack 校验；或取消时等待 relay 完全退出再允许复用 key。

**置信度**：中低（竞态窗口需动态验证）。

> **核验标注（2026-12-30）**：TCP 侧核心竞态属实：`TcpKey`/`Event` 无 generation，`AbortAll` 只发 cancel 并 drain `flows`，不等待旧任务退出；`relay_peeked` 取消分支会推 `Abort`，`handle_tcp_cancellable` 多处 cancel 分支调用 `stream.abort()`，`relay_tcp` 在循环顶部可推 `CloseWrite` 且 `select!` 的 permit 分支可能与 cancel 竞态推 `Write`，因此新 flow 复用同一四元组后可能收到旧任务事件。但对比句“UDP relay 带 generation 防止旧任务误删/误推新条目”不准确：generation 仅在 `Event::UdpExpire` 删除时校验（`session/stack.rs:203-209`），`Event::Datagram` 不带 generation；且 `dispatch_udp` 对 `sender.try_send` 任意错误（含 `Full`）都会移除 `udp_relays` 条目（`session/udp.rs:97-99`），旧 relay 任务可与新 relay 并存并继续推送旧 `Datagram`，generation 不能防止此类误推。

---

## COR-36 Events 队列满时静默丢弃控制事件（低）

**位置**：`diting-runtime/src/tunnel/queue.rs` `Events::try_push_command`

**事实**：命令队列满时溢出队列再满（`COMMAND_OVERFLOW_LIMIT`）会调用 `reject_overflow_event`：`Event::Write(_, _, Some(credit))` 会 `credit.close()` 并计数 `command_aborts`，`Write`/`CloseWrite`/`Abort` 计数 `command_aborts` 后丢弃，`Datagram` 计数 `dropped`；但 `AbortAll` 与 `UdpExpire` 在该路径被静默丢弃且不计任何计数。`Event::Datagram` 在总长度 ≥ `COMMAND_HIGH_WATER` 时也会被直接丢弃并计入 `dropped`。

**影响**：极端拥塞下控制事件丢失，可能导致半关闭/中止未及时生效，连接挂起或状态不一致；`AbortAll` 丢失会使 `reset_data_plane` 失效，`UdpExpire` 丢失会延迟 UDP relay 清理。

**建议**：为控制事件预留独立高优先级通道或保证 CloseWrite/Abort/AbortAll 不丢（可合并覆盖）；Datagram/UdpExpire 丢弃应有可观测计数与日志。

**置信度**：中。

> **核验标注（2026-12-30）**：核心问题（溢出队列满时 `CloseWrite`/`Abort`/`AbortAll`/`UdpExpire` 等被丢弃，`AbortAll` 丢失会使 `reset_data_plane` 失效）属实。但“`AbortAll` 与 `UdpExpire` 不计任何计数”不属实：`reject_overflow_event` 开头对所有被拒事件执行 `command_dropped.fetch_add(1)`（`queue.rs:114`），并汇总到 `TunnelCounters.command_dropped`；只是它们不增加 `command_aborts`/`dropped` 且无专门处理/日志。另 `Write`/`CloseWrite`/`Abort` 也会同时计入 `command_dropped`；`Datagram` 在 `self.len() >= COMMAND_HIGH_WATER` 时已在 `try_push_command` 入口被拒（`queue.rs:88-90`），不会进入 `reject_overflow_event`，该分支中的 `Datagram` 计数实际不可达。

---

## COR-37 请求规则规范化剥掉首个 `*`，导致前导通配模式失配（中）

**位置**：`diting-request-core/src/rules.rs:47` `normalize`、`:70` `pattern_matches`、`diting-request-core/src/rule_index.rs:94`

**事实**

`normalize` 对非 URL/路径模式执行：

`<`<`rust
let stripped = lowered.strip_prefix('*').unwrap_or(&lowered);
(scope, stripped.to_string())
`<`<`

它只删除一个前导 `*`，并未处理随后的 `.`，也没有保留通配语义。结果：

- `*.ads.test/a*b.js` 被规范化为 `.ads.test/a*b.js`，而 `host_path` 形如 `x.ads.test/a/b.js`，`pattern_matches` 首段 `.ads.test/a` 无法匹配；
- `*pixel*` 被规范化为 `pixel*`，只能匹配以 `pixel` 开头的 `host_path`，无法匹配 `ads.test/pixel.gif`；
- `RuleIndex::new` 以规范化后的 pattern 构建 trie（首段为 `.ads.test/a` / `pixel`），查询时同样永远到不了对应节点。

现有 `rule_index.rs` 测试虽包含 `*.ads.test/a*b.js`、`*pixel*`，但只断言索引实现与线性 `decide` 结果一致（两者都返回不匹配），没有断言期望匹配。`diting-services-core/src/expand.rs:44` 生成的规则正是 `domain` 与 `*.domain` 两种；若这些规则被送入 `SetRequestRules`，子域规则全部失效。

**影响**

依赖 `*.domain/path` 或 `*keyword*` 的请求级阻断/放行规则静默失效，可被用于绕过 URL/路径过滤；服务化阻断（按服务展开 `*.domain`）在请求规则路径上只拦截根域。

**建议**

- 明确通配语法：若 `*.` 表示任意子域，应在规范化时转为可匹配 `host_path` 的形式（例如保留 `*` 或转成 `.domain/` 后缀匹配逻辑），不要删除 `*`；
- 修复后为 `*.domain/path`、`*keyword*`、`*domain/path` 添加“期望匹配为 true”的测试，并验证 RuleIndex 与线性实现同时正确；
- 检查 `expand` 生成规则在 DNS 策略与请求规则两处的语义一致性。

**置信度**：高（逻辑推演 + 现有测试缺口已核对）。

---

## COR-38 Safe Browsing 缓存按 2 字节前缀去重，前缀碰撞时漏判命中（中低）

**位置**：`diting-safebrowsing-core/src/cache.rs:75` `HashCache::lookup`

**事实**

`lookup` 对每个 hash 计算 2 字节 `prefix`；若该 prefix 已在本次查询的 `seen` 列表中则直接 `continue`，不再检查该 hash 是否在缓存条目的完整 hash 列表 `entry.hashes` 中。当同一主机的两个后缀 hash 共享 2 字节前缀时：

- 若条目已缓存且 `entry.hashes` 包含第二个 hash（被列入黑名单），但循环先处理第一个 hash 且不在列表中，第二个 hash 被 `seen` 跳过 → `blocked = false` 且 `found = true`（不发起查询）→ 漏判；
- 若缓存未命中，`need_query` 只包含第一个 hash；虽然服务器按 prefix 返回所有匹配完整 hash，但下一次查询仍会因去重漏判第二个 hash。

2 字节前缀仅 16 bit，攻击者可对同一域名下的多个后缀标签（如 `a.b.c.attacker.com` 的 4 个后缀）构造前缀碰撞（约 65k 量级尝试）以提高触发概率；对普通用户也存在约 1/65536 的随机碰撞概率。

**影响**

Safe Browsing / 家长控制对命中黑名单的域名漏报（尤其攻击者构造碰撞后缀时）。

**建议**

- 去掉 `seen` 去重，或仅对 `need_query` 去重、对 `blocked` 检查遍历全部 hash 与 `entry.hashes` 比对；
- 若需要减少查询，`need_query` 按 prefix 去重时保留该 prefix 下所有 hash 的列表以便后续匹配；
- 增加前缀碰撞测试用例。

**置信度**：高（源码逻辑明确）。

> **核验标注（2026-12-30）**：核心漏判属实（`seen` 按 2 字节 prefix 去重后直接 `continue`，跳过完整 hash 比对与 `need_query`）。但示例数量有误：`hostname_to_hashes` 先按 `HASH_SUB_DOMAIN_NUM = 4` 截取最后 4 个标签，再在遇到 ICANN public suffix 时停止（`hash.rs:26-38`、`:85-96`）；对 `a.b.c.attacker.com` 实际生成 3 个 hash（`b.c.attacker.com`、`c.attacker.com`、`attacker.com`），不是 4 个；只有非 ICANN 后缀才可能生成 4 个（如 `bar.foo.dyndns.org`，见 `hash/tests.rs:80-99`）。碰撞攻击的可行性结论不受影响。

---

## COR-39 MITM 内部地址判定漏掉 IPv6 ULA 与 CGNAT（低）

**位置**：`diting-gate-core/src/ipclass.rs:17` `is_private_ip`、`:26` `is_loopback_or_internal`、`diting-gate-core/src/admit.rs:123`

**事实**

`is_private_ip` 仅处理 IPv4（`to4(bytes)` 只识别 4 字节或 IPv4-mapped），覆盖 10/8、172.16/12、192.168/16；`is_loopback_or_internal` 另外包含 loopback、unspecified、link-local（含 IPv6 fe80::/10）。但 IPv6 ULA `fc00::/7` 与 CGNAT `100.64.0.0/10` 未包含（`privacy.rs` 覆盖了 CGNAT，二者不一致）。`mitm_tcp` 对 `is_loopback_or_internal` 为 false 的地址继续走 80/443 → `ACTION_INTERCEPT`。

**影响**

访问局域网 IPv6 ULA 地址上的 HTTP/HTTPS 服务时会被 MITM 拦截解密，而非按内网流量直接透传；CGNAT 地址同理。可能违反“内网不拦截”的预期并带来隐私/兼容性问题。

**建议**

- `is_private_ip` 增加 IPv6 `fc00::/7` 判断；`is_loopback_or_internal` 增加 IPv4 `100.64.0.0/10`；
- 与 `privacy.rs` 的私网/保留段列表统一维护，避免两处不一致。

**置信度**：高（源码明确）。

---

## COR-40 Safe Browsing FFI 输出指针校验不全与 configure 缓存重建（低）

**位置**：`diting-safebrowsing-core/src/ffi.rs:88` `diting_sb_plan`、`diting-safebrowsing-core/src/engine.rs:42` `configure`

**事实**

- `diting_sb_plan` 允许 `out_ptr` 或 `out_len` 为 null：若 `out_ptr` 为 null 而 `out_len` 非 null，仍返回 `PLAN_OK` 并把 `out_len` 设为 payload 长度，但 payload 已被 drop，调用方拿到长度却无指针；若 `out_ptr` 非 null 而 `out_len` 为 null，返回指针但调用方无法获取长度/正确释放，造成泄漏。应在两者任一为 null 时返回错误（或 `PLAN_SKIP`）。
- `Engine::configure` 比较原始参数与已规范化存储值：`if state.safe_browsing.size as i64 != cache_size || state.safe_browsing.ttl_ms != cache_ttl_ms`。当调用方传入 `0` 或负数（`HashCache::new` 会规范化为默认值 10000/600000）时，每次 `configure` 都判定不等并重建两个缓存，清空已有缓存条目。

**影响**

FFI 契约漏洞/泄漏；重复下发默认配置时 Safe Browsing 缓存被反复清空，查询量放大。

**建议**

- `plan` 开头校验 `out_ptr.is_null() || out_len.is_null()` 返回错误；
- `configure` 先规范化参数再比较，或在 `HashCache::new` 暴露归一化后的值比较。

**置信度**：高。

> **核验标注（2026-12-30）**：两点行为均属实：`diting_sb_plan` 允许任一输出指针为 null 并返回 `PLAN_OK`（`out_ptr` 为空时 payload 被释放但写入 `out_len`；`out_len` 为空时返回指针但调用方缺少长度/释放信息）；`Engine::configure` 用原始参数与规范化后的 `size/ttl` 比较，传入 0/负数会每次重建两个缓存。补充：零值重建行为已被现有单测 `a_zero_sized_configuration_rebuilds_every_time`（`engine/tests.rs:132-143`）显式断言为预期；若这是为兼容参考实现保留的语义，则更接近已知行为而非意外回归，但重复清空缓存的副作用仍存在。

---

## COR-41 本地资源响应重复 Content-Type 头（低）

**位置**：`diting-cosmetic-core/src/local.rs:69` `text_response`、`diting-runtime/src/mitm/local.rs:52` `asset_response_with_snapshot`

**事实**

`text_response` 返回的 `headers` 已包含 `("Content-Type", content_type)`；`asset_response_with_snapshot` 将这些 headers 传给 `full_response(status, response.content_type, &headers, body)`，而 `full_response` 先 `.header(CONTENT_TYPE, content_type)` 再逐个追加 headers，最终响应包含两个 `Content-Type` 头。`Cache-Control` 在 CSS 分支由 `set_header` 替换为 private，非 CSS 分支仍是一条 public，但 Content-Type 恒为两条。

**影响**

不符合 HTTP 语义（重复 Content-Type 可能被严格客户端拒绝或取第一个），且浪费响应头字节。

**建议**

`text_response` 不再放入 `Content-Type`，或 `full_response` 不额外添加；统一由一处生成。

**置信度**：高。

> **核验标注（2026-12-30）**：重复 `Content-Type` 对 `diting_cosmetic_core::local::respond` 生成的 CSS/health/404 响应属实（`text_response` 已含 `Content-Type`，`full_response` 的 `.header` 使用 `HeaderMap::try_append`，`http 1.5.0` 中为追加而非覆盖）。但“Content-Type 恒为两条”不准确：`asset_response_with_snapshot` 的 `/scriptlets.js` 分支（`local.rs:34-43`）提前返回，传入 headers 不含 `Content-Type`，最终只有 `full_response` 添加的一条；应限定为走 `respond` 的响应。

---

## COR-42 HTML 注入改写响应后残留校验头（低）

**位置**：`diting-runtime/src/mitm/inject.rs:129` `inject_html_limited`

**事实**

注入路径移除 `Content-Length`、`Content-Encoding`、`Transfer-Encoding` 与 CSP 头，但未移除 `ETag`、`Content-MD5`、`Digest`、`Last-Modified` 等表示体校验/缓存头。响应体已被修改，这些校验值不再匹配。

**影响**

缓存/代理可能基于 ETag 返回未注入版本或判定完整性错误；客户端条件请求可能得到 304 而未注入脚本。

**建议**

注入时移除 `ETag`、`Content-MD5`、`Digest`（或重算），必要时对 `Last-Modified`/缓存策略做处理。

**置信度**：中（取决于上游响应头）。

---

## COR-43 remove_param 的 glob/路径匹配边界过宽（低）

**位置**：`diting-runtime/src/mitm/privacy.rs:128` `pattern_matches`、`:139` `glob_matches`

**事实**

- `glob_matches` 只要求首段前缀与中间段按序出现，不要求尾部锚定：如 `a*b` 会匹配 `axbzzz`；
- `pattern_matches` 对含 `/` 的模式用 `host_path.starts_with(pattern)`，未检查 host 边界：如 `ample.com/ads` 可匹配 `example.com/ads`（若配置未写完整域名）；
- 匹配使用原始 query key，不进行 URL 解码，编码过的参数名不会被移除。

**影响**

可能过度移除本不应移除的查询参数（破坏功能）；编码参数名则漏移除（隐私清理不完整）。

**建议**

- glob 模式补充尾部锚定或按完整参数名匹配；
- 路径模式要求 `host == pattern_host || host.ends_with(.pattern_host)` 的边界；
- 按需对 key 做 percent-decode 后匹配。

**置信度**：中。

---

## COR-44 外观规则 domain key 未规范化（低）

**位置**：`diting-runtime/src/mitm/settings.rs:344` `compile_cosmetic`、`diting-cosmetic-core/src/rules.rs:44` `Rules::render`

**事实**

`compile_cosmetic` 将 JSON 中 `domains` 的 key 原样存入 `Rules.domains`；`Rules::render` 通过 `host_suffixes(host)` 生成规范化（小写、去尾点）的后缀后查表。若配置 key 含大写（`Example.COM`）或尾点（`example.com.`），查询永远不命中。

**影响**

配置中大小写/尾点形式的外观隐藏规则静默失效。

**建议**

编译时对 domain key 调用 `normalize_host`（并校验非空）；查询保持规范化。

同类配置规范化缺口：`ScriptletStore::from_json` 的 domains 仅 `trim+lowercase`（不去尾点），`RemoveParamStore::from_json` 的 pattern 也仅 `trim+lowercase`（不去尾点），配置写成 `Example.COM.` 时同样无法命中规范化后的 host。

**置信度**：高。

---

## COR-45 Go 正则翻译在字符类内保留 Unicode 语义的否定简写（低）

**位置**：`diting-go-compat/src/regex.rs:19-29` `translate`

**事实**：`translate` 对 `\d`/`\w`/`\s` 在字符类内展开为 ASCII 范围，但对 `\D`/`\W`/`\S` 在字符类内原样输出 `\D`/`\W`/`\S`；Rust `regex` 默认 Unicode 模式，`\D` 表示“非 Unicode 十进制数字”，而 Go `regexp` 的 `\D` 是 ASCII `[^0-9]`。字符类外路径已正确展开为 ASCII 否定类，只有 `[...]` 内不一致。

**影响**：从 Go/adblock 规则编译的含 `[\D]`、`[\W]`、`[\S]` 的正则对非 ASCII 字符（如阿拉伯数字、全角字符）匹配结果与 Go 不同，可能误杀或漏匹配规则。

**建议**：在字符类内把否定简写按 ASCII 语义展开为显式范围（必要时拆分字符类），或对整个类做等价改写；补充 Unicode 字符的回归测试。

**置信度**：高（源码逻辑明确）。

---

## COR-46 DomainMap 按 IP 覆盖式记录并用于代理目标回退，共享 IP 场景可能错配域名（低中）

**位置**：`diting-runtime/src/dns/mod.rs:26-54` `remember_answers`、`diting-runtime/src/domain_map.rs:25-66`、`diting-runtime/src/mitm/handler.rs:840-850`、`diting-runtime/src/tunnel/relay.rs:174-185`、`:511`

**事实**：

- `remember_answers` 取查询的第一个 question 名，把响应中每个 A/AAAA 地址以 `IP -> host` 写入 `DomainMap`，TTL 截断在 30s..3600s；`DomainMap` 以 IP 为唯一 key，后写入覆盖先写入，不做多域名候选或冲突处理；
- 多个消费方在无法嗅探到 host 时用该映射决定代理拨号目标：MITM `dial_upstream` 在 `Route::Proxy` 且 `hostname=None` 时查询 `domains().lookup(ip)`；非 MITM `relay_tcp` 的 `proxy_target` 在无 sniffed host 时同样回退；`relay_udp` 对非 53 端口也调用 `proxy_target(..., None)`；
- 共享 IP/CDN 场景下多个域名映射到同一 IP，最后一次 DNS 响应覆盖之前的映射；攻击者也可让自有域名解析到目标 IP（或反之）来改写该 IP 的映射。

**影响**：后续对同一 IP 的无 SNI/无 Host 连接（或 UDP relay）可能被代理以无关域名拨号，代理侧重新解析该域名后可能连到不同地址（结合 DNS 重绑定/动态解析），造成连接错路由；日志/归属也会显示错误域名。对直连模式不生效，仅在 Route::Proxy 且缺少 sniffed hostname 时触发。

**建议**：代理拨号回退优先使用目标 IP 而非 DNS 反查映射；如保留映射，按 IP 保存候选集合/最近 TTL 并校验与当前连接一致性；`relay_peeked` 等调用方应传入已知 hostname（见 COR-47）；补充共享 IP 与无 Host/SNI 的测试。

**置信度**：高（代码逻辑）；实际影响取决于是否使用出站代理与域名解析行为。

---

## COR-47 relay_peeked 在已知 hostname 时仍以 None 拨号，代理域名透传丢失目标（低）

**位置**：`diting-runtime/src/mitm/handler.rs:877-905` `relay_peeked`、`:830-875` `dial_upstream`、调用点 `:117`/`:142`/`:155`/`:205`/`:289`/`:594`/`:612`/`:638`/`:669`

**事实**：`relay_peeked` 固定调用 `dial_upstream(..., hostname: None, ...)`，即使 handler 此时已经通过 SNI/Host 嗅探得到 `hostname`（例如 ALPN 不支持/不完整、`allowed=false` 的 bypass/敏感域、`max_sessions` 耗尽、上游 TLS/证书失败等分支）。在 `Route::Proxy` 下，`dial_upstream` 只有收到 `Some(host)` 才会用 `Target::domain(host, port)` 透传域名；传 `None` 会退回 `DomainMap` 或 `Target::Ip`。

**影响**：本应透传原域名的代理连接可能改为按 IP 或错误映射域名拨号（见 COR-46），在远程代理/按域名出站路由场景造成连接目标不一致或失败；日志也无法反映实际域名。

**建议**：给 `relay_peeked` 增加 `hostname: Option<&str>` 参数，调用点传入已知嗅探结果（Unknown 协议/无 host 时才为 `None`）；与 COR-46 的回退策略一起调整。

**置信度**：高。

> **核验标注（2026-12-30）**：核心事实（`relay_peeked` 固定传 `hostname: None`，`dial_upstream` 仅在 `Some` 时用 `Target::domain` 透传，否则回退 `DomainMap`/`Target::Ip`）属实。仅位置列表遗漏一个调用点：`handler.rs:330`（HTTPS 上游拨号失败分支）也以已知 `hostname` 调用 `relay_peeked(..., None, ...)`；完整调用点为 `:117/:142/:155/:205/:289/:330/:594/:612/:638/:669`。

---

## COR-48 deflate 响应仅嗅探一次 fill_buf，首块不足 2 字节会误判编码（低）

**位置**：`diting-runtime/src/mitm/inject.rs:108-121`、`:204-212` `is_zlib_stream`

**事实**：处理 `Content-Encoding: deflate` 时，代码把 body 包成 `BufReader` 后只调用一次 `fill_buf()` 取头部；若第一个数据块只有 1 字节（如分块传输的首个 chunk 为 1 字节、或网络分片），`head.len() < 2`，`is_zlib_stream` 返回 `false`，于是选择 raw `DeflateDecoder`；如果实际是 zlib 流（带 2 字节头）则解码失败，反之 raw deflate 也可能被误判。`fill_buf` 出错时也被吞掉当作空头。

**影响**：首块极小的 deflate 响应可能解压失败，HTML 注入/改写中断或返回错误，客户端收到损坏响应；属边界输入问题。

**建议**：循环读取直到缓冲至少 2 字节或 EOF 再判断 zlib 头；或使用可回退/自动识别 zlib/raw 的解码策略；`fill_buf` 错误应显式传播。

**置信度**：中高（代码路径明确，需特定分块触发）。

---

## COR-49 FlowTable 的 collect_since 不报告淘汰缺口，total_bytes 非饱和相加（低）

**位置**：`diting-flow-core/src/session.rs:143-145` `total_bytes`、`:342-356` `collect_since`、`:331-333` `reset`

**事实**：

- `FlowSession::total_bytes` 使用 `self.up_bytes + self.down_bytes`，而 `record` 用 `saturating_add` 累加；通过 FFI/公共 API 构造接近 `u64::MAX` 的 upDelta/downDelta 时，debug 构建调用 `total_bytes` 会溢出 panic，release 构建回绕（仓库内当前无调用方，属公共 API 缺陷）；
- `FlowTable::collect_since` 只返回当前表中 `seq > since_seq` 的条目并返回最新 `next_seq`；容量满淘汰的条目不会出现在结果中，且返回结构没有 truncated/evicted 标记（`snapshot`/`OwnedSnapshot::from_collected` 的 truncated 只基于本次返回总数与 limit 比较）；轮询方按 `sinceSeq` 拉取时可能永久漏掉在两次轮询之间被淘汰的会话；
- `reset` 清空 `by_key` 但不重置 `next_seq`（保持单调递增，客户端若携带旧 sinceSeq 仍能工作，但语义未文档化）。

**影响**：低概率溢出 panic；流监控轮询可能丢失已淘汰会话且无从得知，统计不完整。

**建议**：`total_bytes` 改为 `saturating_add`；`collect_since` 返回是否发生淘汰（如记录被淘汰的最大 seq 或最小存活 seq），超出窗口时让调用方重置；明确 `reset` 后 seq 语义。

**置信度**：高。

---

## COR-50 Injector 的 scanned 统计重复计入 carry，跨块 `<head>` 注入会被提前放弃（中低）

**位置**：`diting-cosmetic-core/src/inject.rs:140-165` `Injector::process`、`:189-230` `do_inject`、`diting-runtime/src/mitm/inject.rs:290-325` `InjectingReader::poll_read`

**事实**：

- `Injector::process` 每次把上一轮保存的 `self.carry` 与新读到的 `n` 字节拼成 `data`，然后执行 `self.scanned += data.len()`，`self.carry` 中的字节会在后续每次调用中被重复计数；
- 当 `scanned > SCAN_LIMIT (16KB)` 时直接 `self.injected = true; return self.deliver(buf, &data, upstream)`，不再查找/注入 `<head>`；
- 典型触发：首个读取块末尾出现 `<head` 或部分标记且 `>> 在下一块（或 `<head ...>` 属性跨块），本轮 `find_ignore_ascii_case` 找不到 `>> 会把 `data[index..]` 存入 `carry`；下一轮 `data.len()` 至少是 16KB+carry，`scanned` 立即超过 16KB，`<head>` 注入被放弃，页面原样返回且 `injected=true`（后续不再尝试）；小分块（如 4KB/1KB）流式读取下 carry 被反复累计，也会在远小于实际 16KB 内容时提前达到上限。

**影响**：HTML 页面 `<head>` 标签跨读取块（含大标签/慢速分块）时，外观规则 CSS 或 scriptlet 注入静默失效；且因 `injected=true` 后续块也不再注入。对依赖注入过滤广告/脚本的页面造成漏过滤。

**建议**：`scanned` 只累计新读取字节（`n`）或按实际已扫描的唯一字节数计算；carry 重放不计入，或把 `scanned` 改为在 `find` 后按实际消费长度递增；补充 `<head>` 跨 16KB 块边界/超长标签的测试。

**置信度**：高（计数与分支逻辑明确）。

> **核验标注（2026-12-30）**：核心 bug 属实（`scanned += data.len()` 重复计入 carry；`scanned > SCAN_LIMIT` 时置 `injected = true` 并原样输出，不再注入）。但触发机制表述有两处不准确：1) 下一轮 `data.len() = carry.len() + n`，其中 `n` 至多 `READ_CHUNK = 16KB` 且底层解码器可能返回更小块，并非“至少 16KB + carry”；真正变成超限的是 `scanned = 上一轮 scanned + carry.len() + n`。首块恰为 16KB 时下一轮任意 `n > 0` 即超限；首块较小则需累计（含重复计入的 carry）超过 16KB，跨块 `<head ...>` 属性使 carry 持续增长时仍可能远早于实际 16KB 内容触发。2) 查找结束符用的是 `data[index..].iter().position(|b| *b == b'>')`，`find_ignore_ascii_case` 只用于查找 `<head`。

---

## COR-51 ScriptletStore::matches 在多域名规则命中同一 host 时重复返回同一规则（低）

**位置**：`diting-runtime/src/mitm/scriptlets.rs:139-172` `ScriptletStore::new`、`:221-258` `matches`

**事实**：`ScriptletStore::new` 把同一条 `ScriptletRule` 的每个正向 domain 分别 clone 后插入 `by_host`（异常规则插入 `exceptions_by_host`）；`matches(host)` 遍历 `by_host` 所有 key，只要 `domain_matches(host, domain)` 为真就 push 该规则，没有按规则身份/去重集合去重。若一条规则配置 `domains: ["example.com", "www.example.com"]`（或重复域名），访问 `www.example.com` 时两个 key 都匹配，同一规则被输出两次；`from_json` 也未对 domains 去重。

**影响**：`invocations_js` 生成重复的 `window.__diting_filter.invoke(...)` 调用：`set-constant`/`noeval` 等因 `configurable:false` 第二次抛错被吞，`prevent-fetch`/`prevent-xhr` 等会重复包裹原生 API，造成行为异常/额外开销；异常规则也可能重复加入 `exceptions`（虽 suppressed 幂等）。HashMap 遍历顺序还使生成脚本顺序不稳定。

**建议**：`new` 中按规则去重（例如用规则索引/`HashSet<usize>` 或按 `(name,args,exception)` 去重 domains），`matches` 用索引集合去重并稳定排序；`from_json` 对 domains 去重。

**置信度**：高。

---

## COR-52 HTTP CONNECT 响应读取丢弃同包中 `\r\n\r\n` 之后的字节（低中）

**位置**：`diting-engine-core/src/outbound/handshake.rs:131-153` `read_status`

**事实**：`read_status` 每次 `stream.read(&mut chunk)` 读最多 512 字节并追加到 `head`，循环仅用 `head.windows(4)` 检测 `\r\n\r\n`；找到后直接解析首行返回，`head` 中位于响应头结束标记之后的任何字节（同一 TCP 包/同一次 read 中到达的隧道侧数据）被丢弃且未返回给调用方。`http_connect` 调用后直接把 `stream` 交给上层（如 TCP relay 或 TLS 握手）。另外大小检查在读取前执行，单次读取最多可使 `head` 超过 `HTTP_HEAD_MAX` 512 字节，且超限检查在检测到结束标记之后不会执行。

**影响**：对 server-speaks-first 的 TCP 目标（SSH/SMTP/数据库 banner 等）或代理与后端响应合并发送的场景，代理 200 响应后的首批应用数据可能被吞掉，导致协议握手失败/连接挂起；TLS 目标通常等待 ClientHello 故影响较小，但任意 TCP relay 路径会受影响。超长头边界检查也略宽松。

**建议**：使用 `read_until`/`BufReader` 按字节读到 `\r\n\r\n` 并保留/返回剩余字节（例如返回 `(Status, Vec<u8>)` 并让调用方用 `Chain`/缓冲预读）；将长度检查放在每次读取后并拒绝超过上限的头；补充同一包内 200 响应+首段数据测试。

**置信度**：高（代码直接丢弃 `head` 尾部）；实际触发取决于代理是否合并发送。

---

## COR-53 RateLimiter 令牌桶未处理时间回退，负 elapsed 会扣减令牌并延长限流（低）

**位置**：`diting-ratelimit-core/src/limiter.rs:79-95` `Bucket::allow/is_idle`

**事实**：`Bucket::allow` 计算 `elapsed = (now_ns - self.last_refill_ns) as f64 / 1e9`，未对负值 clamp，并把 `last_refill_ns` 更新为当前 `now_ns`；当系统时钟回拨或调用方传入非单调时间戳（`now_ns < last_refill_ns`）时，`elapsed` 为负，`tokens += elapsed * rate` 会减少令牌甚至变为负数；`is_idle` 同样用 `now_ns - last_refill_ns > IDLE_AFTER_NS`，时钟回退期间不会清理桶。对比 `diting-engine-core/src/connection_limit.rs:67-73` 的同类实现使用 `saturating_sub(...).max(0)`。

**影响**：时钟回退（NTP/手动校时）或非单调时间源可导致被限流地址的令牌被错误扣减、长时间无法通过（严重回退时接近永久拒绝），并延迟空闲桶回收；属低概率健壮性问题。

**建议**：与 `connection_limit` 对齐，使用 `let elapsed = (now_ns - last).max(0) as f64 / 1e9`（或在时间回退时保持 `last_refill_ns` 不回退），并在 `is_idle` 中对负差值视为 0；补充时间回退测试。

**置信度**：高（数学路径明确）；实际影响取决于 `now_ns` 来源与校时频率。

---

## COR-54 RateLimiter 配置未拒绝 NaN/Infinity rate，令牌计算被污染后永久拒绝（低）

**位置**：`diting-ratelimit-core/src/limiter.rs:23-33` `Config::normalized`、`diting-ratelimit-core/src/payload.rs:20-30` `decode_config`、`diting-ratelimit-core/src/ffi.rs` configure 路径

**事实**：

- `Config::normalized` 只在 `self.rate <= 0.0` 时回退默认值；`f64::NAN <= 0.0` 与 `f64::INFINITY <= 0.0` 都为 false，因此 NaN/正无穷会原样进入 `Normalized.rate`；
- `decode_config` 直接从二进制读取 `f64::from_bits(reader.u64("rate")?)`，没有校验 `is_finite()` 或范围；JSON 配置通常无法表示 NaN/Inf，但 FFI 二进制 payload 或损坏输入可以构造；
- `Bucket::allow` 执行 `self.tokens += elapsed * self.rate`：rate 为 NaN 时 `tokens` 立即变为 NaN，之后 `tokens > burst` 与 `tokens >= 1.0` 都为 false，所有请求被拒绝且桶不会进入 idle；rate 为 +Inf 时首次 `elapsed == 0` 产生 `0.0 * inf = NaN`，同样永久拒绝。

**影响**：配置错误、损坏的 FFI payload 或直接调用 API 可使某个 IP 段的限流桶永久拒绝所有请求，且 `info` 仍显示限流已启用；需要重新配置或重启进程才能恢复。属低概率配置/FFI 健壮性问题。

**建议**：`Config::normalized` 改为 `if !self.rate.is_finite() || self.rate <= 0.0` 回退默认值或返回配置错误；`decode_config` 对 rate 做有限性与范围校验；`Bucket::allow` 对非有限 rate 做兜底；补充 NaN/Infinity rate 的测试。

**置信度**：高（数学路径明确；正常 JSON 配置通常不会产生 NaN/Inf，主要影响 FFI/损坏输入）。

---

## COR-55 MITM 对多行 Content-Encoding / Accept 头只读取首个值，可能错误解码或跳过注入（低）

**位置**：`diting-runtime/src/mitm/inject.rs:91-114` `inject_html_limited`、`:40-47` `strip_accept_encoding`、`diting-runtime/src/mitm/session.rs:922-934` `response_encoding_is_identity`

**事实**：

- `inject_html_limited` 通过 `parts.headers.get(CONTENT_ENCODING)` 只取首个 `Content-Encoding` 值并精确匹配 `gzip`/`deflate`，随后用 `parts.headers.remove(CONTENT_ENCODING)` 删除所有同名头。若上游发送多个 `Content-Encoding` 字段（HTTP 允许，等价于逗号列表），如 `gzip` + `br` 或 `identity` + `gzip`，代码只解码首个编码（或按 identity 原样透传）却删除全部头，客户端会收到未正确解码的字节流；若首个为 `br`/`zstd` 则走 passthrough 并保留原头，安全但跳过注入。
- `response_encoding_is_identity` 同样只检查首个 `Content-Encoding` 来决定 `max_decompressed_bytes` 判断，多行时可能判断错误。
- `strip_accept_encoding` 通过 `headers.get(ACCEPT)` 只检查首个 `Accept` 头；若客户端使用多个 `Accept` 字段且 `text/html` 在后续字段，函数不会移除 `Accept-Encoding`，上游可能返回 `br`/`zstd` 等不支持的编码，后续 `inject_html_limited` 只能 passthrough，cosmetic/scriptlet 注入被跳过。

**影响**：多字段头虽不常见但合法；一旦出现，可能使 MITM 的 HTML 响应体被错误解码（页面损坏），或使注入功能静默失效；单字段逗号列表会安全 passthrough，不影响安全策略。

**建议**：用 `headers.get_all(CONTENT_ENCODING)` 合并解析编码列表，仅当恰好为单个受支持编码时解码，否则原样 passthrough 且保留所有头；`response_encoding_is_identity` 与 `strip_accept_encoding` 同样遍历所有字段值；补充多字段 `Content-Encoding`/`Accept` 测试。

**置信度**：高（`HeaderMap::get` 只取首个值且移除全部同名头的代码路径明确；实际触发取决于上游/客户端是否发送多行头）。
