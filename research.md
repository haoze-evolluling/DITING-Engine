# DITING-Engine 代码排查记录

> 排查对象：`C:\Users\leeha\DITING-Engine`（分支 `main`，基线提交 `5c41712 feat(proxy): 出站代理支持域名透传`）
> 排查方式：多轮静态代码阅读（尚未运行 cargo 测试/构建做动态复现；每条结论均给出源码位置与置信度）
> 维护方式：每轮新增发现后更新本索引，详情按类型拆分到同目录的 `research-*.md`。

## 文档结构

| 文档 | 内容 |
| --- | --- |
| [research.md](research.md) | 总览、问题索引、已排查模块、待排查清单、轮次记录 |
| [research-security.md](research-security.md) | 策略绕过、DNS/MITM 安全、证书与隐私、FFI 边界 |
| [research-correctness-dns.md](research-correctness-dns.md) | DNS 协议、解析器、缓存、策略规则与独立服务 |
| [research-correctness-runtime.md](research-correctness-runtime.md) | MITM/HTTP、隧道/Netstack、注入与运行时组件 |
| [research-performance.md](research-performance.md) | 热路径分配、锁竞争、缓存与扫描开销 |
| [research-robustness.md](research-robustness.md) | 资源上限、错误处理、崩溃/竞态、配置健壮性 |

严重级别定义：

- **高**：可被远程/本地攻击者稳定利用绕过安全策略，或导致大范围功能失效/崩溃。
- **中**：在特定配置或输入下产生错误行为、资源耗尽、策略不一致，或需要一定前置条件才能触发。
- **低**：边界语义不一致、异常路径瑕疵、难以触发的理论问题、性能优化项。

## 问题索引

### 安全（research-security.md）

| ID | 级别 | 标题 | 位置 | 置信度 |
| --- | --- | --- | --- | --- |
| SEC-01 | 高 | DNS64 合成路径绕过 IP 规则、上游封禁与 CNAME 链检查 | `diting-runtime/src/dns/dns64.rs:9`, `diting-runtime/src/dns/forward.rs:215` | 高 |
| SEC-02 | 高 | MITM 请求目标与 Host/SNI 不一致导致策略检查对象与上游实际 Host 脱节 | `diting-runtime/src/mitm/http.rs:184`, `diting-runtime/src/mitm/http.rs:201`, `diting-runtime/src/mitm/session.rs:713` | 中高 |
| SEC-03 | 中 | 连接层策略阻断未受 `filter_dns` 控制，与 DNS 层开关语义不一致 | `diting-runtime/src/tunnel/relay.rs:185`, `diting-runtime/src/mitm/handler.rs:979`, `diting-runtime/src/mitm/http.rs` | 待确认（语义） |
| SEC-04 | 中 | Bootstrap DNS 响应未校验事务 ID 与问题匹配 | `diting-engine-core/src/resolver/bootstrap.rs:244` | 高 |
| SEC-05 | 中高 | 客户端可故意使 TLS 握手失败，将目标域推入 MITM 失败黑名单 | `diting-runtime/src/mitm/handler.rs:582`, `diting-runtime/src/mitm/handler.rs:694`, `diting-runtime/src/mitm/handler.rs:950`, `diting-mitm-core/src/filter.rs:341` | 高（已复核） |
| SEC-06 | 中 | 私网/回环判定未覆盖 NAT64、6to4、IPv4-compatible 等表示 | `diting-runtime/src/privacy.rs:3` | 中 |
| SEC-07 | 中 | PinnedVerifier 命中 pin 后跳过有效期/主机名校验 | `diting-engine-core/src/resolver/pin.rs` | 中高 |
| SEC-08 | 低中 | 叶证书额外签发父域通配 SAN 且共享同一私钥 | `diting-cert-core/src/ca.rs` | 高 |
| SEC-09 | 低 | `strip_hop_by_hop` 未移除 `Proxy-Authorization`/`Proxy-Authenticate`/`Trailer` | `diting-runtime/src/mitm/http.rs:255` | 高 |
| SEC-10 | 待确认 | 多问题查询/并发去重按第一问题作 key，存在响应混淆面 | `diting-runtime/src/dns/flight.rs`, `diting-runtime/src/dns/mod.rs:83` | 中 |
| SEC-11 | 高 | MITM 透传路径绕过连接层域名阻断（ALPN 不支持/不完整、host scope 排除、敏感域等直接 relay_peeked） | `diting-runtime/src/mitm/handler.rs:126`, `:142`, `:155`, `:205`, `:289`, `:877` | 高 |
| SEC-12 | 中 | HTTP MITM 仅按首个候选 host 做拦截范围/敏感域判定，忽略重复 Host/绝对 URI 的其余候选 | `diting-runtime/src/mitm/handler.rs:200`, `:220` | 高 |
| SEC-13 | 中低 | filter_http3 的 QUIC 阻断仅对 MITM 白名单 UID 生效，全局语义待确认 | `diting-gate-core/src/admit.rs:86`, `diting-runtime/src/tunnel/gate.rs:78` | 中（语义待确认） |
| SEC-14 | 中 | MITM 请求规则与参数移除未规范化 Host 尾点，可用尾点绕过 | `diting-request-core/src/match_rule.rs:14`, `rule_index.rs:126`, `diting-runtime/src/mitm/privacy.rs:92` | 高 |
| SEC-15 | 中 | HTTP MITM 重新解析原始 Host，与 sniffer 清洗规则不一致可被装饰 Host 绕过 | `diting-runtime/src/mitm/http.rs:184`, `local.rs:198`, `diting-sniffer-core/src/name.rs:84` | 中高 |
| SEC-16 | 中 | DoT 连接池按解析后 IP:port 复用，跨 host 共享 TLS 连接可绕过按 host 证书/pin 校验 | `diting-engine-core/src/resolver/dot.rs:48`, `:82`, `:107` | 高 |
| SEC-17 | 中高 | 别名链去重把重复目标误判为环并提前终止，可跳过后续被阻断目标 | `diting-response-core/src/chain.rs:23`, `diting-runtime/src/dns/forward.rs:282`, `diting-dns-wire/src/chain.rs:44` | 高 |
| SEC-18 | 中低 | MITM 上游 TLS 忽略 UpstreamTrust 的证书 pin 配置 | `diting-runtime/src/mitm/upstream.rs:31`, `diting-engine-core/src/resolver/trust.rs:87`, `diting-runtime/src/engine/mod.rs:282` | 中高（语义待确认） |

### 正确性：DNS 与解析器（research-correctness-dns.md）

| ID | 级别 | 标题 | 位置 | 置信度 |
| --- | --- | --- | --- | --- |
| COR-01 | 中 | UDP DNS 响应不截断、不处理 EDNS UDP size，大响应在 netstack/standalone 丢失 | `diting-runtime/src/standalone.rs:276`, `diting-runtime/src/tunnel/dnsflow.rs:24`, `diting-dns-wire/src/build/edns.rs:301` | 高 |
| COR-02 | 中 | DoH 响应先全量 `collect().await` 再截断；DoT 响应硬上限 4096 与 DoH 不一致 | `diting-engine-core/src/resolver/doh.rs:90`, `diting-upstream-core/src/framing.rs:3` | 高 |
| COR-03 | 低中 | `blocked_chain` 只要任一 qname 显式 allow 就跳过整条链检查 | `diting-runtime/src/dns/forward.rs:261` | 高 |
| COR-04 | 中低 | 并发去重（flight）仅以第一个问题作 key，多问题查询会共享错误响应 | `diting-runtime/src/dns/flight.rs` | 高 |
| COR-05 | 低 | 多问题查询阻断响应按第一问题构造答案名 | `diting-runtime/src/dns/mod.rs:83`, `diting-runtime/src/dns/forward.rs` | 中 |
| COR-06 | 低中 | `DynamicBlocks` 在 `request_threshold=0` 时 entries 无界增长 | `diting-dns-core/src/block.rs:47` | 中 |
| COR-07 | 低 | DNS 缓存 NXDOMAIN+CNAME 时 TTL 偏移取 answer，SOA TTL 不衰减；导入/写入不校验 key 一致性 | `diting-dns-cache-core/src/cache.rs`, `diting-dns-wire/src/response.rs` | 中 |
| COR-08 | 低 | `strip_ipv6_hints` 在解析失败时原样返回，可能保留 ipv6hint | `diting-runtime/src/dns/forward.rs` | 高 |
| COR-09 | 低 | `parse_question`/部分解析路径宽松，接受截断或异常 question | `diting-dns-wire/src/build/parse.rs` | 中 |
| COR-10 | 低 | SVCB/CAA 解析细节不一致（rd_length=2、CAA tag 字符集、重复 SVC key） | `diting-dns-wire/src/build/parse_rdata.rs` | 中 |
| COR-11 | 低 | DoT 空闲连接无后台清理，仅在 acquire/close_all 时回收 | `diting-engine-core/src/resolver/dot.rs` | 中 |
| COR-12 | 低 | `system_lookup` 的 UDP→TCP fallback 路径未在返回前 validate | `diting-engine-core/src/resolver/schedule.rs:114`, `diting-engine-core/src/resolver/plain.rs:30` | 中 |
| COR-13 | 低 | `ParsedMessage::truncate_to` 去掉所有记录后仍可能超长却返回 true | `diting-dns-wire/src/build/parse.rs:224` | 中 |
| COR-14 | 低 | `reply::rewrite_cname` 复制所有同 qtype 记录，不校验 owner 归属与响应 question | `diting-dns-core/src/reply.rs` | 中 |
| COR-15 | 低 | `extract` 与 `response_chain` 对名称规范化/转义不一致 | `diting-dns-core/src/message.rs`, `diting-dns-wire/src/chain.rs` | 中 |
| COR-16 | 低 | `schedule::finish` 在上游全失败且错误为空时返回空响应 | `diting-engine-core/src/resolver/schedule.rs` | 中 |
| COR-17 | 低 | `resolve_domain` 未做 rebinding 防护与 CNAME 链策略检查，与 forward 行为不一致 | `diting-runtime/src/engine/resolve.rs:52` | 高 |
| COR-18 | 低 | Standalone TCP 查询读错误被当作成功处理；未套用查询速率限制 | `diting-runtime/src/standalone.rs:307`, `:325` | 高 |
| COR-19 | 低 | `set_rewrite_rules("")` 提前返回，无法清空既有重写规则 | `diting-runtime/src/engine/config.rs:70` | 中 |
| COR-20 | 低 | upstream 长度前缀对 >65535 的查询静默截断 | `diting-upstream-core/src/framing.rs:8`, `ffi.rs:89` | 高 |
| COR-21 | 低 | 缓存命中路径丢失 `upstream_dns blocked` 分类 | `diting-runtime/src/dns/forward.rs:28`, `flight.rs:80` | 高 |
| COR-22 | 低 | `build_query/validate_domain` 接受空白、控制字符与非 ASCII 字节 | `diting-engine-core/src/resolver/mod.rs:280` | 高 |
| COR-23 | 中 | validate/extract/parse_response 静默接受声明记录数多于实际字节的截断响应 | `diting-dns-core/src/message.rs:121`, `:328`, `:356`, `diting-dns-wire/src/response.rs:101` | 高 |
| COR-24 | 低 | 策略路由规则以 `.` 开头的后缀模式未校验标签边界，误匹配非子域主机 | `diting-policy-core/src/route.rs:40` | 高 |
| COR-25 | 低 | 策略规则与禁用规则模式未去除尾部根点，带尾点规则不生效 | `diting-policy-core/src/snapshot.rs:89`, `:458`, `tables.rs:73`, `special.rs:38` | 高 |
| COR-26 | 低 | 多问题查询仍命中本地资源/DDR/CNAME 重写的单问题分支 | `diting-runtime/src/dns/mod.rs:78` | 高 |
| COR-27 | 低 | DNAME 可达性闭包每轮只重写一个匹配名，多 QNAME/后缀场景可能提前终止漏判 | `diting-dns-wire/src/chain.rs:391` | 中高 |
| COR-28 | 中低 | DNS extract 将 authority 段 A/AAAA/CNAME 等记录当作 answer 处理 | `diting-dns-core/src/message.rs:193` | 高 |
| COR-29 | 低 | remember_answers 多问题响应把所有地址归属到首个 QNAME | `diting-runtime/src/dns/mod.rs:26` | 高 |

### 正确性：MITM 与运行时（research-correctness-runtime.md）

| ID | 级别 | 标题 | 位置 | 置信度 |
| --- | --- | --- | --- | --- |
| COR-30 | 中 | Netstack TCP EOF 在通道满时被静默丢弃，连接可能挂到超时 | `diting-runtime/src/netstack/stack/tcp.rs:59`, `diting-runtime/src/tunnel/session/tcp.rs:142` | 中高 |
| COR-31 | 低 | `full_response` 对重定向 Location 使用 `.expect`，配置含非法头字符可 panic | `diting-runtime/src/mitm/http.rs:302`, `diting-runtime/src/mitm/local.rs` | 中 |
| COR-32 | 中低 | CA 保存事务 marker 从未被读取；Windows 替换非原子，崩溃可致证书/私钥不匹配并重新生成 CA | `diting-runtime/src/mitm/cert.rs` | 中高 |
| COR-33 | 中低 | MITM 多条退出路径不发送 CloseWrite/Abort，依赖 flow 空闲超时回收 | `diting-runtime/src/mitm/handler.rs`, `diting-runtime/src/mitm/stream.rs` | 高（另见 ROB-22） |
| COR-34 | 中低 | writeback 完成/半关闭路径可能残留 entry 与 credit | `diting-runtime/src/tunnel/writeback.rs:101` | 待确认 |
| COR-35 | 中低 | TCP relay 取消竞态：TcpKey 无 generation，旧任务可能向复用四元组推送事件 | `diting-runtime/src/tunnel/relay.rs`, `diting-runtime/src/tunnel/session/tcp.rs` | 待确认 |
| COR-36 | 低 | `Events` 队列满时静默丢弃 CloseWrite/Abort 控制事件 | `diting-runtime/src/tunnel/queue.rs` | 中 |
| COR-37 | 中 | 请求规则规范化剥掉首个 `*` 导致 `*.domain/path`、`*keyword*` 模式失配 | `diting-request-core/src/rules.rs:47`, `diting-request-core/src/rule_index.rs:94` | 高 |
| COR-38 | 中低 | Safe Browsing 缓存按 2 字节前缀去重，前缀碰撞时漏判命中 | `diting-safebrowsing-core/src/cache.rs:75` | 高 |
| COR-39 | 低 | MITM 内部地址判定漏掉 IPv6 ULA/CGNAT，导致内网 IPv6 被拦截解密 | `diting-gate-core/src/ipclass.rs:17`, `:26` | 高 |
| COR-40 | 低 | Safe Browsing FFI `plan` 输出指针校验不全；configure 对非正值重复重建缓存 | `diting-safebrowsing-core/src/ffi.rs:88`, `diting-safebrowsing-core/src/engine.rs:42` | 高 |
| COR-41 | 低 | 本地资源响应重复 Content-Type 头 | `diting-cosmetic-core/src/local.rs:69`, `diting-runtime/src/mitm/local.rs:52` | 高 |
| COR-42 | 低 | HTML 注入改写响应后残留 ETag/Content-MD5/Digest 等校验头 | `diting-runtime/src/mitm/inject.rs:129` | 中 |
| COR-43 | 低 | remove_param 的 glob 匹配未锚定尾部，路径模式未按 host 边界匹配 | `diting-runtime/src/mitm/privacy.rs:128` | 中 |
| COR-44 | 低 | 外观规则 domain key 未规范化，大小写/尾点配置无法匹配 | `diting-runtime/src/mitm/settings.rs:344`, `diting-cosmetic-core/src/rules.rs:44` | 中 |
| COR-45 | 低 | Go 正则翻译在字符类内保留 Unicode 语义的否定简写 | `diting-go-compat/src/regex.rs:19` | 中 |
| COR-46 | 低中 | DomainMap 按 IP 覆盖式记录并用于代理目标回退，共享 IP 场景可能错配域名 | `diting-runtime/src/dns/mod.rs:26`, `domain_map.rs`, `mitm/handler.rs:840`, `tunnel/relay.rs:174` | 高 |
| COR-47 | 低 | `relay_peeked` 在已知 hostname 时仍以 None 拨号，代理域名透传丢失目标 | `diting-runtime/src/mitm/handler.rs:877` | 高 |
| COR-48 | 低 | deflate 响应仅嗅探一次 `fill_buf`，首块不足 2 字节会误判编码 | `diting-runtime/src/mitm/inject.rs:108`, `:204` | 中高 |
| COR-49 | 低 | FlowTable 的 `collect_since` 不报告淘汰缺口，`total_bytes` 非饱和相加 | `diting-flow-core/src/session.rs:143`, `:331`, `:342` | 高 |
| COR-50 | 中低 | Injector 的 scanned 统计重复计入 carry，跨块 `<head>` 注入会被提前放弃 | `diting-cosmetic-core/src/inject.rs:145`, `diting-runtime/src/mitm/inject.rs:290` | 高 |
| COR-51 | 低 | ScriptletStore::matches 多域名规则命中同一 host 时重复返回同一规则 | `diting-runtime/src/mitm/scriptlets.rs:139`, `:221` | 高 |
| COR-52 | 低中 | HTTP CONNECT 响应读取丢弃同包中 `\r\n\r\n` 之后的字节 | `diting-engine-core/src/outbound/handshake.rs:131` | 高 |
| COR-53 | 低 | RateLimiter 令牌桶未处理时间回退，负 elapsed 会扣减令牌并延长限流 | `diting-ratelimit-core/src/limiter.rs:79` | 高 |
| COR-54 | 低 | RateLimiter 配置未拒绝 NaN/Infinity rate，令牌计算被污染后永久拒绝 | `diting-ratelimit-core/src/limiter.rs:23`, `diting-ratelimit-core/src/payload.rs:20` | 高 |
| COR-55 | 低 | MITM 对多行 Content-Encoding / Accept 头只读取首个值，可能错误解码或跳过注入 | `diting-runtime/src/mitm/inject.rs:91`, `:40`, `diting-runtime/src/mitm/session.rs:922` | 高 |

### 性能（research-performance.md）

| ID | 级别 | 标题 | 位置 | 置信度 |
| --- | --- | --- | --- | --- |
| PERF-01 | 中低 | `BufferPool::release_into` 每次归还都 `clear + resize` 零填充整块缓冲区 | `diting-runtime/src/tunnel/buffer_pool.rs` | 高 |
| PERF-02 | 中低 | Netstack 每轮 poll 全量扫描 TCP flows / UDP bindings（上限 2048） | `diting-runtime/src/netstack/stack/tcp.rs`, `diting-runtime/src/netstack/stack.rs` | 高 |
| PERF-03 | 低 | 规则快照 `prewarm_from` 未在 runtime 应用规则时调用，热缓存每次失效 | `diting-policy-core/src/snapshot.rs`, `diting-runtime/src/policy.rs` | 高 |
| PERF-04 | 低 | `IpRuleStore::blocked` 线性扫描，规则多时每条 IP O(n) | `diting-runtime/src/engine/ip_rules.rs` | 高 |
| PERF-05 | 低 | MITM 每 host 维护 256 会话缓存，host 上限 1024，最坏约 26 万会话 | `diting-runtime/src/mitm/cert.rs` | 中 |
| PERF-06 | 低 | 负缓存每次 put 全表 retain；缓存命中路径重复 parse/编码 | `diting-runtime/src/dns/negative.rs`, `diting-runtime/src/dns/forward.rs` | 中 |
| PERF-07 | 低 | DoH 连接池总空闲数调优字段未接入 builder | `diting-engine-core/src/resolver/doh.rs`, `diting-upstream-core/src/tuning.rs` | 中 |
| PERF-08 | 低 | 每请求/每查询的临时分配与全表扫描（remove_param、scriptlet、cosmetic、SafeBrowsing 缓存） | 见 research-performance.md | 中 |
| PERF-09 | 低中 | 开启 DNS64 后所有 AAAA 查询跳过 DNS 缓存 | `diting-runtime/src/dns/forward.rs:28`, `:215` | 高 |
| PERF-10 | 低 | Netstack 对每个入站 TCP/UDP 包重复解析 | `diting-runtime/src/netstack/stack.rs:126`, `device.rs` | 高 |

### 健壮性（research-robustness.md）

| ID | 级别 | 标题 | 位置 | 置信度 |
| --- | --- | --- | --- | --- |
| ROB-01 | 中 | Standalone 全局 256 permit 被空闲 TCP 连接占满，UDP DNS 查询静默丢弃 | `diting-runtime/src/standalone.rs:20`, `diting-runtime/src/standalone.rs:89` | 高 |
| ROB-02 | 中低 | 本地资源/重定向服务不受 max_sessions 限制且无请求头/空闲超时 | `diting-runtime/src/mitm/handler.rs`, `diting-runtime/src/mitm/local.rs` | 中高 |
| ROB-03 | 低中 | UDP 绑定按目的端口全局共享且永不回收，上限 2048 | `diting-runtime/src/tunnel/session/udp.rs` | 中 |
| ROB-04 | 低 | FFI 函数普遍未包 `catch_unwind`，panic 跨 FFI 属 UB | 各 crate `ffi.rs` | 中（需逐 crate 复核） |
| ROB-05 | 低 | mmap 快照存在并发截断 SIGBUS / 32 位偏移溢出理论风险 | `diting-policy-core/src/dtri_read.rs` | 低 |
| ROB-06 | 低 | Standalone TCP accept 出错 `continue` 可能忙循环；shutdown 忙等最多 250ms | `diting-runtime/src/standalone.rs` | 中 |
| ROB-07 | 低 | DNS 独立服务响应长度 `as u16` 截断；TCP 查询长度上限 65535 无独立保护 | `diting-runtime/src/standalone.rs` | 中 |
| ROB-08 | 低 | 配置应用部分失败时旧状态保留、其余配置仍生效，缺少原子性 | `diting-runtime/src/engine/config.rs` | 中 |
| ROB-09 | 中低 | Standalone TCP 单连接无查询速率限制，读错误路径处理不当 | `diting-runtime/src/standalone.rs:307` | 高 |
| ROB-10 | 低 | 配置校验宽松：plain/DoT 端口字符串不校验、DoH 端口空/越界、非法 CIDR 静默丢弃、rewrite 目标不校验 | `diting-config-core/src/endpoint.rs:20`, `diting-config-core/src/rewrite.rs:18`, `diting-runtime/src/engine/ip_rules.rs:34` | 高 |
| ROB-11 | 低中 | Resolver 统计 FFI 数值未校验：weight 线性循环与时间减法溢出 | `diting-resolver-core/src/stats.rs:75`, `:160`, `ffi.rs:44` | 高 |
| ROB-12 | 低 | TrafficTracker 的 UID 表无上限，FFI 可无限插入 | `diting-telemetry-core/src/traffic.rs:46`, `ffi.rs:118` | 高 |
| ROB-13 | 低 | MITM Session 的 JoinSet/upgrades 在长连接期间不回收 | `diting-runtime/src/mitm/session.rs:352`, `:367` | 高 |
| ROB-14 | 低 | 多个有界缓存/去重表满时整表清空而非淘汰 | `diting-telemetry-core/src/uidcache.rs`, `diting-connlog-core/src/dedup.rs`, `diting-runtime/src/dns/negative.rs` | 高 |
| ROB-15 | 低 | Logs 的 sink 被移除/切换时 flusher 会 drain 并丢弃待发送日志 | `diting-engine-core/src/logs.rs:113`, `:197`, `:229` | 高 |
| ROB-16 | 低 | Resolver StatsStore 按 provider key 无限增长 | `diting-engine-core/src/resolver/mod.rs:32`, `:225` | 高 |
| ROB-17 | 低 | 隧道 UDP DNS 查询在 dns_permits 耗尽时静默丢弃 | `diting-runtime/src/tunnel/session/udp.rs:43`, `session/mod.rs:22` | 高 |
| ROB-18 | 中 | MITM 上游 HTTP 响应头/响应体无超时，慢上游可长期占用会话许可 | `diting-runtime/src/mitm/limits.rs:13`, `session.rs:514`, `:626`, `activity.rs:71` | 高 |
| ROB-19 | 中 | DTRI 头中的 sources 数量未与文件大小校验，可触发巨量内存分配 | `diting-policy-core/src/dtri_read.rs:66`, `:83` | 高 |
| ROB-20 | 低 | BootstrapKernel 的 health/cache 表无容量上限，过期缓存不清理 | `diting-bootstrap-core/src/engine.rs:25`, `:126`, `diting-engine-core/src/resolver/bootstrap.rs:64` | 高 |
| ROB-21 | 低 | `diting_mitm_blacklist` 失败路径不初始化输出 payload 指针 | `diting-mitm-core/src/ffi.rs:194` | 高 |
| ROB-22 | 中 | TCP flow 空闲超时只移除 netstack 条目，不同步清理 session flows/writeback 与任务 | `diting-runtime/src/tunnel/session/stack.rs:112`, `diting-runtime/src/netstack/stack/tcp.rs:150`, `diting-runtime/src/tunnel/session/tcp.rs:190` | 高 |
| ROB-23 | 低 | Tunnel Session::start 线程创建部分失败时未回滚，已启动线程泄漏 | `diting-runtime/src/tunnel/session/mod.rs:37`, `diting-runtime/src/tunnel/session/io.rs:15` | 高 |
| ROB-24 | 低 | StatusDispatcher 替换 sink 后不重放最后状态，新接收方可能漏掉当前代理状态 | `diting-engine-core/src/outbound/mod.rs:175`, `diting-runtime/src/engine/mod.rs:278` | 高 |
| ROB-25 | 低 | Attribution 清除/替换解析器时不清 UID/包名缓存，旧结果延迟生效 | `diting-runtime/src/attribution.rs:49`, `:85` | 高 |
| ROB-26 | 低 | Engine full 启动/重启失败路径丢失旧会话与统计状态，restart 无回滚 | `diting-runtime/src/engine/full.rs:37`, `:67` | 高 |

## 已排查模块（暂无高置信问题）

- `diting-ffi-core`：`input_at/bytes_argument/text_argument/write_owned/free_owned/respond` 的空指针与长度契约；`HandleRegistry` 句柄不复用、poison 恢复。
- `diting-dns-wire/src/name.rs`：压缩指针跳数/长度预算、标签转义、循环防护。
- `diting-runtime/src/tunnel/queue.rs`：`BoundedRing` 内存序与容量逻辑；唤醒协议（控制事件丢弃另见 COR-36）。
- `diting-policy-core`：`DecisionCache` CLOCK 淘汰、分片与原因池；`dtri_read` 边界检查（mmap 风险见 ROB-05）。
- `diting-dns-cache-core`：CLOCK 淘汰、分片、cleaner 生命周期。
- `diting-engine-core`：resolver 调度/竞速/DoH/DoT 主体结构（细节见 COR-02/11/12/16）。
- `diting-runtime/src/mitm`：session/handler/http/local/stream/limits/upstream 主体（发现见上表）。
- `diting-dns-core`：message/reply/block/answer/rewrite_table/ffi 主体。
- `smoltcp 0.14.0`：`SocketSet::add/remove`、`listen()` 重置缓冲区的行为核对。
- 第 2 轮新增：`diting-mitm-core`（filter/hosts/pattern/sensitive/payload/ffi）、`diting-runtime/src/mitm`（filter/inject/privacy/scriptlets/settings/local/cert/handler 关键路径）、`diting-sniffer-core` 全部、`diting-proxy-core`、`diting-request-core`、`diting-response-core`、`diting-gate-core`、`diting-ratelimit-core`、`diting-config-core`、`diting-name-core`、`diting-dns64-core`、`diting-safebrowsing-core`、`diting-services-core`、`diting-cosmetic-core`、`diting-bootstrap-core`、`diting-resolver-core`（policy_group/schedule 部分）、`diting-engine-core`（config/outbound/connection_limit/protect/system）、`diting-runtime/src/engine`（config/filters/resolve/ip_rules）、`diting-runtime/src/standalone.rs`、`diting-runtime/src/tunnel/dnsflow`、`diting-runtime/src/mitm/cert.rs`、`diting-runtime/src/mitm/local.rs`、`diting-policy-core/src/snapshot/query.rs`、FFI 空指针/panic 覆盖抽查。
- 第 4 轮新增：`diting-runtime/src/tunnel` link/io/writeback/stats/dnsflow/frames、relay/session udp+tcp+dnsflow 复核；`diting-engine-core/src/resolver` trust/pin/bootstrap/dial/doh/dot/plain/system/schedule/mod 复核；`diting-policy-core` cache/snapshot/query/glob/special/wildcard_index/route/tables；`diting-dns-core` message/reply/block/rewrite_table；`diting-dns-wire` build/parse/response/edns；`diting-dns-cache-core` cache/maintenance/persist/policy；`diting-proxy-core` http/socks5/config；`diting-runtime/src/mitm` handler/http/local/session/inject 关键路径；`diting-sniffer-core` http/name；`diting-engine-core/src/logs.rs`；新增 SEC-16、COR-23~26、ROB-15~17，并补充 PERF-06。
- 第 3 轮新增：`diting-runtime` 的 attribution/cache/policy/engine（mod/flows/full/report/runtime）、mitm（mod/activity/cancel/filter/limits/inject/upstream/cert/handler/session/stream/http/settings/privacy/scriptlets/local）、dns（mod/forward/flight/negative/dns64）、tunnel（gate/queue/relay/dnsflow/session mod+tcp+udp+stack+tasks/netstack mod+flow+stack+device+stack tcp/udp）、standalone/privacy/domain_map/buffer_pool/stats/pause；`diting-engine-core` logs/resolver（mod/trust/dial/bootstrap/schedule/doh/dot/pin/plain/system）；`diting-resolver-core` 全量（schedule/sequential+concurrent、stats、payload、ffi）；`diting-upstream-core` 全量（lib/endpoint/tuning/plan/pool/framing/doh/payload/ffi）；`diting-go-compat`（netaddr/ip/text/regex/dns_type）；`diting-telemetry-core`（traffic/uidcache/logagg/ffi）；`diting-connlog-core`（dedup/key）；`diting-flow-core`（session/ffi）；`diting-name-core`、`diting-sniffer-core/src/name.rs`、`diting-mitm-core`（filter/hosts/pattern/sensitive）、`diting-request-core`（rules/match_rule/rule_index）、`diting-cert-core/src/ca.rs`、`diting-dns-cache-core`（cache/keys）、`diting-dns-core`（message/answer）、tests（mitm_matrix/mitm_stability/mitm_stress/relay_alloc 主体）。
- 第 5 轮新增：`diting-policy-core`（ffi/dtri_read/json）、`diting-config-core`（quote/protocol/dynamic/ffi）、`diting-mitm-core`（hosts/pattern/sensitive/filter）、`diting-cosmetic-core`（host/local/rules/inject）、`diting-safebrowsing-core`（cache/engine/hash/ffi）、`diting-ratelimit-core`（limiter/cidr/ip/ffi）、`diting-gate-core`（blocked/route/ipclass/admit）、`diting-engine-core`（outbound mod/handshake/udp、connection_limit、resolver bootstrap/dial）、`diting-runtime/src/mitm`（upstream/activity/stream/session/scriptlets/settings/privacy/cert/local/inject/handler/mod）、`diting-runtime/src/engine`（flows/full/report）、`diting-sniffer-core/src/tls.rs`；新增 SEC-18、COR-50~53、ROB-18~19。

- 第 6 轮新增：`diting-config-core`（payload/dns_config/endpoint/rewrite/mode）、`diting-runtime/src/engine/runtime.rs`、`diting-dns-wire`（build/name/message/rdata、name/message）、`diting-cosmetic-core`（ffi/payload）、`diting-mitm-core`（ffi/payload）、`diting-safebrowsing-core`/`diting-ratelimit-core` payload、`diting-flow-core`/`diting-response-core` ffi、`diting-ffi-core`/`diting-payload-core`、`diting-engine-core`（resolver/doh、logs）、`diting-bootstrap-core`（engine/ffi）、`diting-sniffer-core/http.rs`、`diting-go-compat/regex.rs`、`diting-upstream-core/framing.rs`；新增 COR-54、ROB-20~21，并补充 ROB-10 的 DoH 括号 authority 校验细节。
- 第 7 轮新增：`diting-runtime`（tunnel/session mod+io+stack+tcp+udp、netstack/stack tcp+udp+flow+stack、mitm session/handler/http/inject/stream/activity/settings/scriptlets/local/cert/upstream、tunnel/relay、tunnel/writeback、engine/full/runtime/mod、dns/forward、standalone、cache）、`diting-engine-core`（outbound mod+handshake、resolver schedule/dial/plain/bootstrap/mod、connection_limit、logs）、`diting-gate-core`（admit/ffi）、`diting-dns-core`/`diting-dns-cache-core`/`diting-cert-core`/`diting-dns64-core`/`diting-proxy-core`/`diting-request-core`/`diting-services-core`/`diting-sniffer-core` ffi、`diting-services-core`（catalog/expand）、`diting-name-core`（hostname/punycode）、`diting-upstream-core`（plan/pool/doh）、runtime tests（mitm_protocols/mitm_matrix/mitm_stability/mitm_stress/mitm_alloc/relay_alloc）；新增 COR-55、ROB-22~24，并补充 ROB-21 的同类 FFI 错误路径示例。
- 第 8 轮新增：`diting-policy-core`（dtri_read/snapshot/query/route/glob/wildcard_index/json/cache）、`diting-config-core`（dns_config/endpoint/protocol/dynamic/rewrite）、`diting-runtime`（mitm/scriptlets/privacy/settings/cert/upstream/handler/session/activity/limits/cancel/filter/inject/local/stream、engine/full/mod/filters/ip_rules/resolve/flows、dns/mod/forward/flight/negative、tunnel/relay/dnsflow/frames/session tcp+udp+stack+tasks、writeback、standalone、attribution、domain_map、cache）、`diting-dns-wire`（name/key/response/chain/build parse）、`diting-dns-core`（message/reply/answer）、`diting-sniffer-core`（http/tls/name）、`diting-upstream-core`（endpoint/plan/pool/doh）、`diting-engine-core`（resolver system/plain/schedule、outbound/udp）、`diting-mitm-core`（filter）、`diting-cert-core`（ca）、`diting-proxy-core`（socks5/http）、`diting-go-compat`（regex）；新增 COR-28~29、ROB-25~26，补充 ROB-19 的 source_names 越界读取细节，并同步 SEC-05 索引置信度。

## 待深入模块（后续轮次）

- 各 crate `ffi.rs` 剩余契约细节与 panic 路径（第 3 轮已覆盖 upstream/resolver/telemetry/flow/connlog 等主要 FFI，仍需抽查剩余 crate 与输出指针所有权/错误码约定）。
- `tests/` 与 `examples/` 剩余语料与设计意图核对（mitm_protocols/mitm_alloc/mitm_stability/mitm_stress/relay_alloc/corpus、各 crate corpus）。
- `diting-response-core` / `diting-bootstrap-core` / `diting-services-core` / `diting-cosmetic-core` 低风险复核（第 2 轮已读，剩余 FFI/边界）。
- `diting-dns-wire` 剩余 build/rdata/chain/name/message；`diting-policy-core` ffi/dtri_read/json/cache 细节；`diting-sniffer-core` tls/http 细节；`diting-config-core` quote/protocol/dynamic/ffi。
- `diting-runtime` 剩余边界：mitm/settings/scriptlets/privacy/cert 复核、engine runtime/flows/full/report 细节、netstack/stack 细节。
- 第 5 轮已覆盖 policy-core ffi/dtri_read/json、config-core quote/protocol/dynamic/ffi、mitm-core hosts/pattern/sensitive/filter、cosmetic-core host/local/rules/inject、safebrowsing-core cache/engine/hash/ffi、ratelimit-core limiter/cidr/ip/ffi、gate-core blocked/route/ipclass/admit、engine-core outbound mod/handshake/udp + connection_limit + resolver bootstrap/dial、runtime mitm upstream/activity/stream/session/scriptlets/settings/privacy/cert/local/inject/handler/mod、engine flows/full/report、sniffer-core tls；剩余重点为各 crate `payload.rs` 编解码与 FFI 输出所有权/错误码约定、`diting-dns-wire` 剩余 build/name/rdata/message 细节、`diting-config-core` 的 dns_config/endpoint/mode/rewrite/payload、`diting-cosmetic-core`/`diting-mitm-core`/`diting-safebrowsing-core`/`diting-ratelimit-core` 的 ffi/payload、runtime 剩余 `engine/runtime.rs`/`netstack` 细节与 tests/examples 语料，并复核旧条目中低置信度项。
- 第 8 轮复核后剩余重点：各 crate 其余 `ffi.rs` 契约与 panic 路径、`tests/`/`examples/` 语料与设计意图、`diting-response-core`/`diting-bootstrap-core`/`diting-services-core`/`diting-cosmetic-core` 低风险边界、`diting-dns-wire` 剩余 rdata/edns、旧条目中 COR-34/COR-35 等待动态/竞态确认项。
- 可选：`C:\Users\leeha\DITING` 为另一套较早/相邻工作区（crate 命名不同，未直接对应本仓库模块），仅在语义有疑问时抽查其文档/实现。

## 轮次记录

- 第 1 轮：项目基线、DNS/策略/解析器/缓存核心模块静态阅读；建立问题清单与分类文档。
- 第 2 轮：完成 MITM 核心（filter/hosts/pattern/sensitive）、sniffer-core、proxy/request/response/gate/ratelimit/config/name/dns64/safebrowsing/services/cosmetic/bootstrap、engine-core 配置/出站/连接限制、runtime standalone/dnsflow/engine 配置与本地服务、FFI 抽查；新增 SEC-11~13、COR-17~19、COR-37~44、PERF-08、ROB-09~10。
- 第 4 轮（已完成）：复核 tunnel link/io/writeback/stats/frames、resolver trust/pin/bootstrap/dial/doh/dot/plain/system/schedule/mod、policy cache/snapshot/query/glob/special/wildcard/route/tables、dns-core message/reply/block/rewrite_table、dns-wire parse/response/edns/chain、dns-cache maintenance/persist/policy、proxy-core http/socks5/config、mitm handler/http/local/session/inject、sniffer http/name、engine logs、response-core chain、config-core quote/protocol/dynamic/endpoint、bootstrap/services 复核；新增 SEC-16~17、COR-23~27、ROB-15~17，补充 PERF-06；核实 C:\Users\leeha\DITING 参考工作区与当前仓库 crate 结构不同，不能直接对照语义。
- 第 3 轮（已完成）：telemetry/connlog/flow/runtime 其余模块（dns/forward/flight/negative/dns64、mitm 全量、tunnel/relay/gate/queue/ring/dnsflow/session、netstack 全量、attribution/cache/policy/engine、privacy/domain_map/buffer_pool/stats/pause）、engine-core logs/resolver 细节、resolver-core 全量、upstream-core 全量、go-compat/name/sniffer/mitm-core/request-core/cert-core/dns-cache-core/dns-core 复核、部分 tests 语料；新增 SEC-14~15、COR-20~22、COR-45~49、PERF-09~10、ROB-11~14，并补充 SEC-03/06/11、COR-04/31/36/44、ROB-04/07 的细节。
- 第 5 轮（已完成）：细读 policy-core ffi/dtri_read/json、config-core quote/protocol/dynamic/ffi、mitm-core hosts/pattern/sensitive/filter、cosmetic-core host/local/rules/inject、safebrowsing-core cache/engine/hash/ffi、ratelimit-core limiter/cidr/ip/ffi、gate-core blocked/route/ipclass/admit、engine-core outbound mod/handshake/udp + connection_limit + resolver bootstrap/dial、runtime mitm upstream/activity/stream/session/scriptlets/settings/privacy/cert/local/inject/handler/mod、engine flows/full/report、sniffer-core tls；新增 SEC-18、COR-50~53、ROB-18~19；核实 `parse_allowed_uid` 的数字提取为测试明确要求的 Go CSV 兼容语义，未记为缺陷。
- 第 6 轮（已完成）：细读 config-core payload/dns_config/endpoint/rewrite/mode、runtime engine/runtime、dns-wire build/name/message/rdata 与 name/message、cosmetic-core ffi/payload、mitm-core ffi/payload、safebrowsing-core/ratelimit-core payload、flow-core/response-core ffi、ffi-core/payload-core、engine-core resolver/doh 与 logs、bootstrap-core engine/ffi、sniffer-core http、go-compat regex、upstream-core framing；新增 COR-54（RateLimiter NaN/Infinity rate）、ROB-20（BootstrapKernel 无界表/过期缓存）、ROB-21（diting_mitm_blacklist 失败路径输出未初始化），并补充 ROB-10 的 DoH bracket authority 校验；核实 diting-go-compat regex 的 panic! 仅测试、logs/framing 相关 unwrap/expect 安全。
- 第 7 轮（已完成）：复核 runtime tunnel/session/netstack/relay/writeback/engine/full/runtime、mitm session/handler/http/inject/stream/activity/settings/scriptlets/local/cert/upstream、dns/forward、standalone、engine-core outbound mod/handshake + resolver schedule/dial/plain/bootstrap/mod + connection_limit/logs、各 crate 剩余 ffi（cert/dns-cache/dns-core/dns64/gate/proxy/request/services/sniffer）与 services/name/upstream plan/pool/doh，以及 runtime 集成/压力/分配测试；新增 COR-55（MITM 多行 Content-Encoding/Accept 只读首个）、ROB-22（TCP 空闲过期不清理 session flows/writeback/task）、ROB-23（Session::start 线程部分失败泄漏）、ROB-24（StatusDispatcher 替换 sink 不重放状态），并补充 ROB-21 同类 FFI 错误路径。
- 第 8 轮（已完成）：复核 policy-core dtri_read/snapshot/query/route/glob/wildcard_index/json/cache、config-core dns_config/endpoint/protocol/dynamic/rewrite、runtime mitm scriptlets/privacy/settings/cert/upstream/handler/session/activity/limits/cancel/filter/inject/local/stream、engine full/mod/filters/ip_rules/resolve/flows、dns mod/forward/flight/negative、tunnel relay/dnsflow frames/session tcp+udp+stack+tasks、writeback、standalone、attribution、domain_map/cache、dns-wire name/key/response/chain/build parse、dns-core message/reply/answer、sniffer http/tls/name、upstream endpoint/plan/pool/doh、engine-core resolver system/plain/schedule/outbound udp、mitm-core filter、cert-core ca、proxy-core socks5/http、go-compat regex；新增 COR-28（extract 将 authority 段当作 answer）、COR-29（remember_answers 多问题地址归属首问题）、ROB-25（Attribution 清缓存缺口）、ROB-26（full 启动/重启失败无回滚），补充 ROB-19 的 source_names 越界读取，并同步 SEC-05 索引置信度。
