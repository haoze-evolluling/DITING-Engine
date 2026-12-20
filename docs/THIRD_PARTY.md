# 第三方代码来源

本仓库为 GPL-3.0-or-later。以下文件包含从其他 GPL-3.0 项目移植的代码；
各文件头部同时写明了来源、版本与修改点。

## nora-adblock 1.7.0

- 仓库：<https://github.com/ZhangAnAn0106/nora-adblock>
- 许可：GPL-3.0
- 移植范围：

| 本仓库文件 | 来源文件 | 修改点 |
|---|---|---|
| `diting-name-core`（`src/hostname.rs`、`src/punycode.rs`、`src/lib.rs`） | `rust/packet/src/name.rs`、`rust/packet/src/tls.rs` | 从 `diting-sniffer-core/src/name.rs` 抽出 hostname 校验、punycode、SNI 归一与 ECH 公开名表，供 DNS 与嗅探共用；行为不变 |
| `diting-sniffer-core/src/name.rs` | `rust/packet/src/name.rs` | 候选集与 Host 归一保留；hostname/punycode/SNI 归一改为转调 `diting-name-core` |
| `diting-dns-wire/src/name.rs`（`read_name`、`scan_name_wire`） | `rust/packet/src/dns.rs`（`read_dns_name`、`scan_name_wire`） | 新增严格 hostname 读取（IDN 转 punycode、根名返回空串）与结构扫描；复用本仓库 `unpack_name` 的指针/长度守卫 |
| `diting-dns-wire/src/chain.rs` | `rust/packet/src/dns.rs`（`parse_dns_response`、`ech_public_names`、`parse_svc_params`） | lenient 部分解析 + QNAME 可达闭包 + DNAME 后缀改写 + SVCB `ech=`/hints；已知 ECH 公开名不入目标表（缓存载荷仍是两种 kind） |
| `diting-dns-wire/src/response.rs`（链目标部分） | `rust/packet/src/dns.rs`（可达性过滤） | 缓存元数据的链目标改为同一套可达闭包，注释与 `push_chain_target` 旧逻辑移除 |
| `diting-dns-wire/tests/chain_corpus.rs`、`tests/fixtures/chain.tsv` | — | 用独立 Python 编码器生成响应，覆盖可达链、无关 owner、DNAME、ECH、坏记录跳过 |
| `diting-sniffer-core/src/tls.rs` | `rust/packet/src/tls.rs`、`rust/packet/src/fresh.rs` | 保留三态/候选/ECH/跨 record 重组；本仓库原有的 ALPN 提取继续保留，两者共用同一套长度校验 |
| `diting-sniffer-core/src/tls/incomplete.rs` | `diting-sniffer-core/src/tls/tests.rs`（本仓库旧测试） | 旧测试原样保留并拆分为独立文件 |
| `diting-sniffer-core/src/tls/candidates.rs` | `rust/packet/tests/packet.rs`、`rust/engine/tests/engine_test.rs` 中 TLS/归一相关用例 | 改为直接构造 hello；新增 ECH/CCS/双 ClientHello/候选上限用例 |
| `diting-sniffer-core/src/http.rs` | `rust/packet/src/http.rs` | 三态/候选/差分容忍/流水线判定照搬；保留旧的 `looks_like_http_request`、`parse_http_host`、`go_trim_space_bytes` 作为 FFI 单名接口；Host 归一改用共享的 `name::clean_http_host` |
| `diting-sniffer-core/tests/http_state.rs` | `rust/packet/tests/packet.rs`（HTTP 段）与 3000 轮垃圾输入循环 | 拆成独立测试文件；补三态/h2c/泛方法用例 |
| `diting-sniffer-core/src/ports.rs` | `rust/packet/src/fresh.rs`（`SNI_PORTS`、`PROBE_MAX_BYTES`） | 只取端口表与探针上限；DoT/DoQ 端口仍由本仓库端点策略处理，不进通用嗅探 |
| `diting-runtime/src/tunnel/dnsflow/frames.rs` | `rust/packet/src/dns.rs`（`split_tcp_frames`）、`rust/packet/src/reassembly.rs`（超限帧跳过） | 帧解析改为借用+游标、跳过计数跨批次保存、每批 16 帧上限；上限沿用参考实现的 16384 字节 |
| `diting-runtime/src/tunnel/dnsflow/frames_tests.rs` | `rust/packet/src/reassembly.rs` 语义说明 | 以字节模型逐边界比对，新增超限跨批跳过、批上限与随机流用例 |

`diting-sniffer-core/src/lib.rs` 的 `Sniffed` 增加了 `candidates`、`ech`、
`incomplete` 与 `h2c` 字段，FFI 载荷格式不变（仍只携带首个 host 与 kind）。

DITING 侧的行为差异（非参考实现独有）：

- DNS 查询逐个 question 判定（最多 64 个），block 回复回显全部 question。
- 显式放行的 QNAME（`__ALLOW__`）不再被 CNAME/SVCB 目标连坐。
- authority/additional 段只有从 QNAME 可达的记录参与拦截；缓存元数据同样只存可达目标。
- 无 question 的响应不产生任何可达目标（闭包起点为空）。