# Rust → 现代 C++ 迁移排查与首批功能单元评估

本文记录对 DITING-Engine 全部 Rust 代码与依赖的排查结果，并筛选出 3 个最适合优先用现代 C++ 替代的功能单元，给出改造价值、可行性、设计约束与全量迁移路线。本文只做分析与方案，不包含 C++ 实现改动。

## 1. 结论摘要

- 仓库共 **29 个 workspace crate、412 个 `.rs` 文件**；`Cargo.lock` 锁定 **185 个包**（29 个内部 crate + 156 个外部 crate）。
- 代码规模约 8.6 万行 `.rs`（含测试与示例）；按 `#[cfg(test)]` 剥离后，**生产代码约 45,654 行，测试代码约 39,129 行**，另有示例/基准约 1.2 千行；共 **1,435 个 `#[test]`**。
- 架构分三层：
  1. **纯库层**：`diting-name-core`、`diting-dns-wire`、`diting-payload-core`、`diting-go-compat`、`diting-ffi-core`，无外部依赖或仅依赖 `regex`。
  2. **C ABI 内核层**：21 个 `core` crate 以 `cdylib/staticlib` 导出 **231 个 `diting_*` C 符号**，供 Android/宿主直接调用；多数同时被 `diting-runtime` 以 Rust API 方式直接引用。
  3. **重运行时层**：`diting-engine-core`（4,365 行生产代码）与 `diting-runtime`（14,625 行生产代码），依赖 `tokio`、`hyper`、`rustls`、`smoltcp`、`async-compression` 等异步/TLS/HTTP/TCP-IP 生态。
- **推荐首批 3 个功能单元**（合计 6,531 行生产代码，占工作区生产代码 14.3%；164 个测试；单元 C 另需附带 `diting-go-compat` 约 200 行生产代码的 `text`/`netaddr` 子集）：
  - **单元 A：DNS 线格式与主机名规范化** —— `diting-dns-wire` + `diting-name-core`（3,528 行生产代码，零外部依赖，53 个测试 + 独立编码器语料）。
  - **单元 B：TLS/HTTP 流量嗅探** —— `diting-sniffer-core`（2,359 行生产代码，已有 C ABI v1，75 个测试 + SNI/HTTP 语料 + 随机分片/变异测试）。
  - **单元 C：HTTP 请求规则匹配** —— `diting-request-core`（644 行生产代码，已有 C ABI v1，36 个测试 + 语料 + 性能基准；仅需附带迁移 `diting-go-compat` 的 `text`/`netaddr` 小子集）。
- 三者共同点：**外部 Rust crate 依赖为零**（仅内部 crate）、输入输出边界清晰、已有可直接复用为差分验收基线的语料/属性测试/基准，适合作为 C++ 基础设施与方法论的试点。
- **全量替换的最大难点不在这些内核**，而在 `diting-runtime` / `diting-engine-core` 的异步运行时、TLS/HTTP/2 与用户态 TCP/IP 栈（`tokio`/`hyper`/`rustls`/`smoltcp`），以及 `diting-cert-core` 的密码学与 X.509 依赖。建议按 4 个波次推进，最后才移除 Cargo workspace。
- **2027-01-02 修订**：结合安卓端 `C:\Users\leeha\DITING` 已完成 24 个 Android crate 的 C++ 迁移与 `cpp/common` 公共层建设，推荐方向调整为“先做 `diting-services-core` 收尾，再按分模块替换推进 3 个引擎单元，运行时暂留 Rust”，详见第 8 节。

## 2. 排查方法与口径

- 代码规模：`wc -l` 统计全部 `.rs`；生产/测试拆分通过剥离 `#[cfg(test)]` 块以及 `tests.rs`、`*_tests.rs`、`tests/` 目录得到（脚本口径，误差在少量注释/属性行以内）。
- 依赖：解析各 crate `Cargo.toml` 的 `[dependencies]` 与 `Cargo.lock`。
- FFI：检索 `#[no_mangle]` 与 `extern "C"` 导出符号，统计 `ABI_VERSION`。
- 验证基线：运行 `cargo test -p diting-name-core -p diting-dns-wire -p diting-sniffer-core -p diting-request-core`，全部通过（exit 0，12.8 秒）。
- 工具链现状：`rustc 1.100.1`；本机可用 `g++ 16.2.0`（MinGW-W64 UCRT）、`cmake 4.4.4`、`ninja 1.13.2`；无 MSVC `cl`。Android 侧目标需以 NDK Clang 为准。

## 3. 现状总览

### 3.1 29 个 crate 清单

`生产行` 为剥离 `#[cfg(test)]` 后的 `src` 行数；`测试行` 含 `src` 内测试与 `tests/`；`外部依赖` 仅列直接依赖；`FFI` 为导出的 `diting_*` 符号数；`被依赖` 为 workspace 内引用它的 crate 数。

| crate | 职责 | 生产行 | 测试行 | 外部依赖 | FFI | 被依赖 | 迁移难度 | 波次 |
| --- | --- | ---: | ---: | --- | ---: | ---: | --- | --- |
| diting-name-core | 主机名校验/规范化、punycode、ECH 公开名 | 308 | 118 | 无 | 0 | 3 | 低 | 1（单元 A） |
| diting-dns-wire | DNS 线格式解析/构建、EDNS、别名链、响应修补 | 3,220 | 2,404 | 无 | 0 | 4 | 中 | 1（单元 A） |
| diting-sniffer-core | TLS ClientHello（SNI/ALPN/ECH）与明文 HTTP 嗅探 | 2,359 | 783 | 无 | 3 | 1 | 中 | 1（单元 B） |
| diting-request-core | HTTP 请求规则表、URL 前缀匹配、字节 trie 索引 | 644 | 841 | 无 | 5 | 1 | 中 | 1（单元 C） |
| diting-payload-core | 小端长度前缀载荷读写 | 137 | 33 | 无 | 0 | 14 | 低 | 0（基础设施） |
| diting-ffi-core | panic 防护、字节参数、所有权缓冲、句柄注册表 | 325 | 347 | 无 | 0 | 21 | 低 | 0（基础设施） |
| diting-go-compat | Go 语义兼容：text/ip/netaddr/dns_type/regex | 680 | 408 | regex | 0 | 13 | 中 | 0/2 |
| diting-bootstrap-core | 上游引导缓存、健康评分与计划 | 715 | 767 | 无 | 11 | 2 | 中 | 2 |
| diting-cert-core | 根 CA 生命周期、叶证书签发、EV 表 | 822 | 993 | base64, const-oid, der, ecdsa, p256, rand, sec1, sha2, x509-cert | 8 | 2 | 高 | 3 |
| diting-config-core | DNS/重写配置归一化与校验（call 型 FFI） | 713 | 1,020 | 无 | 3 | 3 | 中 | 2 |
| diting-connlog-core | 连接日志去重与 key 构造 | 257 | 309 | 无 | 7 | 1 | 低 | 2 |
| diting-cosmetic-core | 广告净化 HTML 注入、本地资源响应、规则渲染 | 987 | 1,335 | 无 | 14 | 1 | 中 | 2 |
| diting-dns-cache-core | DNS 缓存、策略、持久化、维护（ABI v3） | 1,525 | 1,581 | 无 | 14 | 2 | 中 | 2 |
| diting-dns-core | DNS 查询解析、拦截、回复构造、重写（ABI v3） | 1,642 | 1,993 | 无 | 18 | 2 | 中 | 2 |
| diting-dns64-core | DNS64 前缀、地址映射与合成引擎 | 731 | 838 | 无 | 10 | 1 | 低 | 2 |
| diting-engine-core | 解析器、配置、日志、出站核心 | 4,365 | 2,415 | tokio, rustls, tokio-rustls, hyper-util, http, bytes, socket2, der, x509-cert, sha2, getrandom, serde, serde_json 等 17 项 | 0 | 1 | 很高 | 3 |
| diting-flow-core | 流会话表与快照 | 714 | 383 | serde_json | 8 | 1 | 中 | 2 |
| diting-gate-core | 准入判定、IP 分类、路由 | 458 | 492 | 无 | 8 | 2 | 低 | 2 |
| diting-mitm-core | MITM 过滤、HostList、glob、敏感域名 | 2,148 | 1,500 | 无 | 18 | 1 | 中 | 2 |
| diting-policy-core | DNS 策略快照、DTRI、通配/正则/缓存（ABI v4） | 2,177 | 1,179 | regex, serde, serde_json | 7 | 1 | 中高 | 2 |
| diting-proxy-core | SOCKS5 / HTTP CONNECT 编解码与配置 | 692 | 967 | base64 | 3 | 2 | 低 | 2 |
| diting-ratelimit-core | 令牌桶限流与 CIDR | 704 | 939 | 无 | 8 | 2 | 低 | 2 |
| diting-resolver-core | 解析器策略组、调度、统计 | 1,532 | 1,223 | 无 | 22 | 2 | 中 | 2 |
| diting-response-core | CNAME/HTTPS 别名链重检计划 | 150 | 101 | serde_json | 4 | 1 | 低 | 2 |
| diting-safebrowsing-core | 安全浏览/家长控制哈希与缓存（仅 FFI） | 822 | 860 | psl, sha2 | 7 | 0 | 中 | 2 |
| diting-services-core | 内置拦截服务目录（仅 FFI） | 303 | 85 | serde_json | 4 | 0 | 低 | 2 |
| diting-telemetry-core | DNS 日志聚合、流量计数、UID/包缓存 | 1,087 | 971 | 无 | 27 | 2 | 中 | 2 |
| diting-upstream-core | 上游目标/帧长度/DoH 分类/DoT 池/调优 | 812 | 931 | 无 | 22 | 2 | 中 | 2 |
| diting-runtime | 可嵌入网络运行时：DNS、隧道中继、Netstack、MITM、独立服务 | 14,625 | 13,313 | tokio, hyper, hyper-util, rustls, tokio-rustls, rustls-pemfile, smoltcp, async-compression, futures-util, tokio-util, bytes, http, http-body-util, tower-service, socket2, regex, serde, serde_json, const-oid, der, x509-cert, sha2 等 26 项 | 0 | 0 | 很高 | 4 |

### 3.2 外部依赖版图与 C++ 对应方向

`Cargo.lock` 共 156 个外部包，按功能归类：

| 领域 | 主要 crate | 使用位置 | C++ 替代方向 |
| --- | --- | --- | --- |
| 异步/运行时 | tokio, tokio-util, futures-util, mio, socket2, parking_lot | engine-core, runtime | C++20/23 协程 + Asio（或 libuv / io_uring + IOCP 抽象） |
| HTTP/1.1 & HTTP/2 | hyper, hyper-util, h2, http, http-body-util, tower-service, httparse, httpdate | engine-core, runtime | Boost.Beast / nghttp2 / llhttp |
| TLS 与证书 | rustls, rustls-webpki, rustls-pemfile, ring, tokio-rustls, x509-cert, der, const-oid, p256, ecdsa, sha2, rand, zeroize | cert-core, engine-core, runtime | OpenSSL 3 或 BoringSSL（P-256、X.509 签发、PEM、SHA-256、系统根） |
| 用户态 TCP/IP | smoltcp | runtime netstack | 最大风险项：评估 lwIP 或自研/裁剪 C++ 栈，需单独论证 |
| 压缩 | async-compression, flate2, miniz_oxide, zlib-rs | runtime MITM 注入 | zlib-ng / libdeflate |
| JSON | serde, serde_json | engine-core, runtime, policy-core, flow/response/services | simdjson 或 nlohmann/json（需对齐 serde 字段重命名/缺省/未知字段语义） |
| 正则 | regex, regex-automata, regex-syntax, aho-corasick | go-compat（policy-core 等 13 个依赖方） | RE2（语法与 Go regexp 最接近）或 PCRE2；`std::regex` 语义与性能均不匹配 |
| 域名后缀 | psl | safebrowsing-core | libpsl |
| 编码/基础 | base64, bytes, bitflags, smallvec, libc, windows-sys | 多个 crate | 自实现或标准库/平台 API |

### 3.3 FFI / ABI 边界

- 21 个 crate 导出 C ABI，共 231 个符号；命名统一为 `diting_<域>_<动作>`，绝大多数 `ABI_VERSION = 1`，例外：`diting-policy-core` 为 4，`diting-dns-core` 与 `diting-dns-cache-core` 为 3。
- 典型约定：
  - 输入：`pointer + length`；空长度容忍空指针；非法参数返回 `STATUS_BAD_ARGUMENT`。
  - 输出：字节缓冲所有权转移给调用方，由同一库的 `diting_*_free_bytes(ptr, len)` 释放；载荷多为小端 `[layout/version][kind][u32 len][bytes]` 或 `diting-payload-core` 的 `u64/i64 + u32 长度前缀字符串` 格式。
  - 对象：`new` 返回不透明句柄，`close/free` 释放；`diting-ffi-core` 提供 `HandleRegistry`（`u64` 句柄、防伪造、毒锁恢复）与 `guard`（`catch_unwind` 防 panic 跨 ABI）。
- `diting-runtime` 与 `diting-engine-core` 没有 C ABI，只提供 Rust 嵌入 API；`diting-dns-wire`、`diting-name-core`、`diting-payload-core`、`diting-go-compat` 是纯 Rust 库，没有现成 C ABI。
- **迁移含义**：对已有 C ABI 的内核（如 sniffer/request），C++ 可以按原符号名、原载荷格式、原版本号原地替换，Android 侧无需改动；对纯库（dns-wire/name-core），需要新增 C ABI 或同步迁移调用方，过渡期可由薄 Rust 包装层转发到 C++ 静态库。

### 3.4 内存安全与 `unsafe` 排查

- `diting-runtime` 仅有 5 处 `unsafe`：`tunnel/ring.rs` 的无锁环形队列（`Send/Sync` 与 `MaybeUninit` 读写）和 `buffer_pool.rs` 的 `set_len`；`diting-engine-core`、`diting-dns-wire`、`diting-name-core`、`diting-go-compat` 为 0。
- 其余 `unsafe` 集中在 FFI 入口：原始指针转切片、输出指针写入、`Box::from_raw` 释放句柄、`catch_unwind` 边界。
- 真正解析不可信网络输入的位置：`diting-dns-wire`（DNS 压缩指针/记录/EDNS/SVCB）、`diting-sniffer-core`（ClientHello 分片、HTTP Host 解析）、`diting-policy-core`（DTRI/JSON/正则）、`diting-mitm-core`（HostList/glob）、`diting-dns-core`、`diting-runtime` netstack/MITM。
- **风险提示**：Rust 现状在内存安全上有天然优势；改用 C++ 会把上述解析器暴露在越界、悬垂、生命周期错误的风险下。因此 C++ 方案必须把边界检查、所有权模型、sanitizer/fuzz 门禁作为一等要求（见第 5 节各单元设计与第 6 节验收门禁），否则会抵消迁移收益。

### 3.5 测试、语料与基准资产

- 1,435 个测试函数，覆盖单元/集成/属性/随机/压力测试；多个 crate 带独立 TSV/DTRI 语料与 `tests/corpus.rs`。
- 关键语料：
  - `diting-dns-wire/tests/fixtures/chain.tsv`：独立 Python 编码器生成的 DNS 响应（可达链、无关 owner、DNAME、ECH、坏记录跳过）。
  - `diting-sniffer-core/tests/fixtures/sni.tsv`（126 行数据）与 `http.tsv`（93 行数据）。
  - `diting-request-core/tests/fixtures/rules.tsv`（14 行）与 `match.tsv`（63 行）。
  - `diting-policy-core/tests/fixtures/*.dtri`、`*.pack`、`*.rules.txt`。
  - 其余 16 个 crate 也有各自 `tests/fixtures`。
- 基准与分配探针：
  - `diting-request-core/examples/rule_index_bench.rs`：4000 规则/10000 查询，线性 744.0 ms（74,401.8 ns/查询、15.75 次分配/查询）→ trie 索引 5.609 ms（560.9 ns/查询、1.75 次分配/查询）。
  - `diting-mitm-core/examples/hostlist_bench.rs`：11,000 规则/100,000 查询，约 194.3 ns/查询。
  - `diting-policy-core/examples/policy_bench.rs`：50,000 规则快照构建与查询。
  - `diting-runtime` 的 `mitm_alloc`、`relay_alloc`、`mitm_bench`、`dns_tcp_frame_bench` 与 `docs/performance.md` 的回归规则（任一主指标回退 >10% 或分配次数上升即视为回归）。

## 4. 筛选标准与评分

评分维度（每项 1–5 分，分值越高越适合优先迁移）：

1. **边界自包含**：外部 crate 依赖越少、API 面越窄越高。
2. **验证资产**：现有测试、语料、属性测试、基准越充分越高。
3. **改造价值**：是否处于热路径/安全关键路径、是否解锁下游 crate、是否消除 FFI 或依赖。
4. **迁移成本**（反向计分）：语义复杂度、跨 crate 耦合、ABI/平台约束。
5. **模板复用**：沉淀的构建、FFI、测试、fuzz、性能门禁能否直接复用于后续单元。

| 候选单元 | 边界 | 验证 | 价值 | 成本 | 模板 | 结论 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| diting-dns-wire + diting-name-core | 5 | 4 | 5 | 4 | 5 | **入选（单元 A）** |
| diting-sniffer-core | 5 | 5 | 5 | 4 | 5 | **入选（单元 B）** |
| diting-request-core | 4 | 5 | 4 | 5 | 4 | **入选（单元 C）** |
| diting-policy-core | 2 | 4 | 5 | 2 | 3 | 次优先（需先定 RE2/JSON 方案） |
| diting-dns-core | 3 | 4 | 5 | 3 | 4 | 次优先（依赖 config-core 与单元 A） |
| diting-dns-cache-core | 3 | 4 | 4 | 3 | 4 | 次优先（依赖单元 A） |
| diting-mitm-core | 4 | 4 | 4 | 3 | 4 | 次优先 |
| diting-dns64-core / gate-core / proxy-core / ratelimit-core / upstream-core / resolver-core | 4 | 4 | 3 | 4 | 4 | 第二批 |
| diting-cert-core | 2 | 3 | 4 | 1 | 2 | 第三波（密码学依赖） |
| diting-engine-core / diting-runtime | 1 | 3 | 5 | 1 | 1 | 最后一波（异步/TLS/TCP-IP） |

**未入选但值得说明的候选**：

- `diting-policy-core`：价值很高（2,177 行、7 个 FFI、DNS 策略主路径、DTRI 二进制 + JSON + Go 正则），但同时依赖 `regex`（Go regexp 语义）、`serde_json`、`diting-go-compat` 的 `regex/text/dns_type`，且 `ABI_VERSION = 4` 的 JSON 快照契约较宽；作为首批单元会引入过多外部决策，建议在 C++ 侧确定 RE2/PCRE2 与 JSON 库后列入第二波。
- `diting-dns-core` / `diting-dns-cache-core`：与单元 A 高度耦合，单元 A 落地后可直接复用 C++ wire/name 实现，届时迁移成本显著下降。
- `diting-cert-core`：依赖 `p256`/`x509-cert`/`sha2`/`rand` 等 9 个密码学 crate，需先确定 OpenSSL 3 或 BoringSSL 及证书行为等价验证方案。
- `diting-runtime` / `diting-engine-core`：占生产代码 41.6%，是“全面取代 Rust”的决定性部分，但依赖 `tokio`/`hyper`/`rustls`/`smoltcp` 的异步与协议栈语义，必须在前三波沉淀 C++ 基础设施与验证体系后单独规划。

## 5. 三个推荐功能单元详析

### 5.1 单元 A：DNS 线格式与主机名规范化（`diting-dns-wire` + `diting-name-core`）

**范围与现状**

- `diting-name-core`（308 行生产 / 118 行测试，6 个测试）：`valid_parsed_name`、`dns_label_class`、`clean_validated_name`、`clean_server_name`、`to_punycode_name`（RFC 3492、UTS46 非过渡）、`is_ech_public_name`。
- `diting-dns-wire`（3,220 行生产 / 2,404 行测试，47 个测试 + `chain_corpus`）：头部/问题解析、名称读取（压缩指针、转义、IDN→punycode）、记录解析、`MessageBuilder`/EDNS/OPT/padding/截断、`response_chain`（QNAME 可达闭包、DNAME、SVCB/ECH、坏记录跳过）、`question_key`、`patch_response`、`parse_response`。
- 依赖：仅 `diting-dns-wire → diting-name-core`，**零外部 crate**。被 `diting-dns-cache-core`、`diting-dns-core`、`diting-engine-core`、`diting-runtime` 直接引用；`diting-name-core` 另被 `diting-sniffer-core` 引用。
- 无现成 C ABI；对外是约 50 个 Rust 公开项（结构体、枚举、`Option`/`Vec<String>`）。

**改造价值**

1. 最底层的协议数据面：DNS 转发、缓存、拦截、引擎解析都经过它；先迁移可同时解锁 `dns-core`、`dns-cache-core` 与 runtime DNS 路径。
2. 零外部依赖、纯函数为主，是验证 C++ 基础设施（字节 span、错误处理、FFI 所有权、fuzz、差分测试）的最佳载体。
3. 不可信报文解析的安全价值高：压缩指针环、伪造计数、截断/畸形记录、IDN 边界都是典型越界/死循环来源；C++ 侧用受检 `Reader` + 显式上限可把风险压到可控。
4. 可沉淀 DNS/主机名黄金向量与差分 fuzz 资产，直接服务后续 `dns-core`、`policy-core`、`mitm-core`。

**可行性分析**

- 优势：逻辑确定、无 I/O、无并发、无语义依赖外部库；已有 53 个测试、独立 Python 编码器语料，以及下游 crate 的大量测试可作为额外差分 oracle。
- 主要风险与对策：
  - **API 面宽且无 C ABI**：过渡期新增 `diting_dns_wire_*` / `diting_name_*` C ABI，用薄 Rust 包装 crate 保持现有 Rust API 不变（内部转发 C++ 静态库）；待 runtime 迁移后直接使用 C++ API。首批只需覆盖被调用方实际使用的公开项，其余按需补齐。
  - **压缩指针与上限语义**：需逐项保留 `MAX_READ_POINTERS = 8`、`MAX_READ_LABELS = 127`、`MAX_READ_JOINED = 768`、`MAX_COMPRESSION_POINTERS = 126`、`MAX_NAME_WIRE_OCTETS = 255` 等常量与失败路径；`response_chain` 的 fail-open、64 问题/256 记录上限、坏记录跳过、可达闭包、目标顺序与 `complete` 标志必须逐字节等价。
  - **IDN/UTS46 与 punycode**：保留非过渡处理与溢出检查（`checked_add`/`checked_mul` 对应 C++ 显式检查或 `std::expected`），并用语料与随机 Unicode 输入差分验证。
  - **所有权与字符串**：C++ 内部用 `std::string`/`std::vector` 值语义与 `std::string_view`/`std::span` 输入；跨 ABI 的输出缓冲沿用“库分配、库释放”或调用方预分配缓冲。
- 估算：约 2–3 人周（含 C ABI、差分测试与 fuzz 接入），风险中等偏低。

**现代 C++ 设计要点**

- 命名空间 `diting::name`、`diting::dns_wire`；标准基线 C++23（`std::span`、`std::string_view`、`std::expected`、`std::optional`、`std::variant`、`std::byteswap`、`consteval`）。
- 解析入口全部基于 `std::span<const std::byte>`；内部 `Reader` 只持有 span 与偏移，`take(n)` 返回 `std::optional<span>`，禁止裸指针算术与未检查下标。
- 失败返回 `std::expected<T, ParseError>`（内部）或 `std::optional`（与 Rust `Option` 对应的公开 API）；不跨 C ABI 抛异常，`extern "C"` 边界统一 `try/catch (...)` 转状态码。
- 输出所有权：内部值类型（`std::vector`/`std::string`）；FFI 层使用 `std::unique_ptr` 管句柄、`malloc`/库内分配器 + `diting_*_free_bytes` 转移缓冲；禁止裸 `new/delete` 与跨模块释放。
- 解析器上限、迭代而非递归、固定容量候选列表；`std::string_view` 仅在调用方缓冲生命周期内借用，返回拥有值统一用 `std::string`，避免悬垂。
- 安全工程：ASan/UBSan/LSan CI，libFuzzer 覆盖 `read_name`、`unpack_name`、`response_chain`、`parse_rdata`、`build::parse`；`-D_GLIBCXX_ASSERTIONS` / libc++ hardening；clang-tidy 规则禁用危险 API。

**验证与验收**

- 移植全部现有测试与 `chain.tsv` 语料；新增从 Rust 实现导出的随机报文黄金向量，做 C++ vs Rust 差分 fuzz（至少百万级变异输入零差异）。
- 过渡期跑全量 workspace 测试（`dns-core`、`dns-cache-core`、`engine-core`、`runtime` 的 DNS 测试作为下游差分）。
- 性能门禁：与 Rust 版本在 `dns_tcp_frame_bench` 等相关路径对比，吞吐/延迟回退不超过 `docs/performance.md` 的 10% 阈值，分配次数不得上升。

### 5.2 单元 B：TLS/HTTP 流量嗅探（`diting-sniffer-core`）

**范围与现状**

- `diting-sniffer-core`（2,359 行生产 / 783 行测试，75 个测试）：TLS ClientHello 增量解析（跨 TLS record 重组、SNI/ALPN 候选、ECH、上限 64 KiB、三态 `NeedAtLeast/Complete/Invalid` 与 `SniState::NeedMore/None/Found/Ech`）、明文 HTTP 请求识别与 Host 候选（三态、h2c、差分容忍、流水线）、端口表与 `PROBE_MAX_BYTES`、`classify`。
- 依赖：仅 `diting-ffi-core` 与 `diting-name-core`（单元 A 已覆盖）；被 `diting-runtime` 的 `tunnel/relay.rs`、`mitm/stream.rs`、`mitm/handler.rs` 直接引用。
- 已有 C ABI v1：`diting_sniffer_abi_version`、`diting_sniffer_classify(data,len,out,out_len)`、`diting_sniffer_free_bytes(ptr,len)`；载荷格式 `[layout=1][kind(0/1/2)][u32 le host_len][host]`；状态码 0/1。
- 测试资产：126 行 SNI 数据（文件共 127 行，100+ 用例）、93 行 HTTP 数据（文件共 94 行，80+ 用例）、11 个 HTTP 状态测试、3 个候选/ECH 测试、随机分片/截断/变异与 3000 轮垃圾输入不 panic 测试。

**改造价值**

1. 安全关键路径：每个可嗅探连接首包都会经过 `classify`，直接处理攻击者可控字节；C++ 迁移必须以更强的边界检查与 fuzz 门禁保证等价安全。
2. 已有完整 C ABI 与载荷契约，可实现“同符号、同版本、同载荷”的原地替换，Android 侧零改动即可受益，是验证 ABI 兼容替换流程的最佳样本。
3. 与单元 A 共享 `diting-name-core`，两者合并迁移可避免同一主机名规范化逻辑存在 Rust/C++ 两套实现。
4. 75 个测试与语料可直接作为差分基线，迁移确定性高。

**可行性分析**

- 优势：纯解析、无 I/O、无外部依赖、输入输出小；已有 C ABI 与详细载荷/状态码契约。
- 主要风险与对策：
  - **三态/增量语义**：`NeedAtLeast`、`NeedMore`、`Incomplete` 与候选收集上限（最多 8 个）必须与 Rust 完全一致；不得把分片误判为 `Invalid` 或提前完成。对策：移植随机分片属性测试，并对所有前缀长度做穷举差分。
  - **Rust runtime 使用超出 FFI 的内部 API**：`parse_client_hello`、`parse_tls_server_names_state`、`SniState`、`Kind`、`is_ech_public_name`、`PROBE_MAX_BYTES`、`MAX_CLIENT_HELLO_SIZE` 等被 runtime 直接调用。过渡期在 C++ 侧提供扩展 C ABI（或独立 `diting_sniffer_internal_*` 符号）并由薄 Rust 包装层转发，保持既有 v1 符号不变；不要把新字段塞进 v1 载荷。
  - **名称规范化与 ECH**：依赖单元 A 的 `clean_server_name`/`to_punycode_name`/`is_ech_public_name`，必须同步迁移或复用同一 C++ 模块。
  - **字符串/缓冲生命周期**：`Sniffed` 的 `host`/`candidates`/`incomplete`/`h2c`/`ech` 需完整保留；FFI 仍只编码首个 host 与 kind，避免破坏 v1。
- 估算：约 2 人周（在单元 A 的 name 模块可用后），风险中等偏低。

**现代 C++ 设计要点**

- 公开 C++ API：`diting::sniffer::classify(std::span<const std::byte>) -> Sniffed`；`parse_client_hello` 返回 `std::variant<ClientHelloInfo, NeedAtLeast, Invalid>`（或带枚举的聚合类型），避免用异常表示“继续等待”。
- `Sniffed` 使用值类型（`std::string host`、`std::vector<std::string> candidates`、bool 标志）；`std::span` 解析不复制整包；重组缓冲用有界 `std::vector<std::byte>` 并在 64 KiB 上限处拒绝。
- FFI：`extern "C"` 导出与现有一致的 3 个符号；入口 `try { ... } catch (...) { return STATUS_BAD_ARGUMENT; }`；返回缓冲由库分配并由 `diting_sniffer_free_bytes` 释放；空指针/零长度/超长输入行为与现有测试一致。
- 安全：禁用未检查下标，标签/长度读取统一走受检 `Reader`；无递归；libFuzzer 覆盖 `classify`、`parse_client_hello`、`parse_http_hosts_state`、`parse_tls_server_names_state`，语料种子直接取 `sni.tsv`/`http.tsv` 及 Rust 导出的黄金向量。

**验证与验收**

- 逐项移植 75 个测试与两份 TSV 语料；新增 Rust/C++ 差分 fuzz（随机字节、随机分片、变异）与 ABI 契约测试（符号、版本、状态码、载荷字节、释放函数）。
- 过渡期在 runtime 中通过薄包装替换实现并跑 `mitm_*`、`tunnel` 相关测试；性能对比 `mitm_bench` 与首包窥探路径，确认无 >10% 回退、分配不增加。

### 5.3 单元 C：HTTP 请求规则匹配（`diting-request-core` + `diting-go-compat` 子集）

**范围与现状**

- `diting-request-core`（644 行生产 / 841 行测试，36 个测试）：规则归一化（`block/allow`、URL/host+path/path 作用域、尾部点/端口/大小写/通配符）、线性判定 `decide`、字节 trie 索引 `RuleIndex`、载荷编解码、5 个 C ABI 符号（`abi_version`、`new`、`match`、`close`、`free_bytes`）。
- 依赖：`diting-payload-core`、`diting-ffi-core`，以及 `diting-go-compat` 的 `text`（`go_lower`/`go_trim_space`/`normalize_domain`）与 `netaddr`（`split_host_port`/`join_host_port_text`）子集；不涉及 `regex`。
- 调用方：`diting-runtime/src/mitm/settings.rs` 直接使用 `RuleIndex`、`Rule`、`normalize_all`、`match_rule::decide`；是 Cargo.toml 中唯一单独设为 `opt-level = 3` 的 crate。
- 资产：36 个测试、`rules.tsv`（14 行）与 `match.tsv`（63 行）语料、`rule_index_bench` 基准；`rule_index` 测试含线性/索引差分与生成式规则混合测试。

**改造价值**

1. 每请求热路径：MITM 请求改写/拦截前需要判定规则；已有基准证明 trie 索引把 4000 规则查询从 74.4 µs 降到 561 ns、分配从 15.75 次降到 1.75 次，C++ 迁移需守住该性能与分配预算。
2. 代码量小（644 行），是首批中投入产出比最高的“快速胜利”，可尽早验证状态型句柄、trie 数据结构与性能门禁。
3. 已有 C ABI v1，可直接替换 `diting_request_*` 符号；同时可借机补齐 `RuleIndex` 的 C ABI 能力（当前 FFI `match` 走线性 `decide`，而 runtime 走 `RuleIndex::decide`）。

**可行性分析**

- 优势：逻辑短小、语料/基准完整、无外部 crate（仅需迁 `go-compat` 约 200 行生产代码的 `text`/`netaddr` 子集）。
- 主要风险与对策：
  - **Unicode 语义**：`go_lower` 需匹配 Go/Rust 的简单小写映射（含 `U+0130 → i` 特例），`go_trim_space` 需匹配 Unicode 空白；语料与测试含 `例子.example`、`Äpfel` 等非 ASCII。对策：从 Rust/Unicode 数据生成简单大小写映射表（生成式头文件，不引入 ICU），并对 ASCII 走快速路径；用现有语料 + 生成式 Unicode 输入做差分验证。
  - **`split_host_port` 行为**：IPv6 方括号、缺失端口、多冒号、意外括号等错误分类需保持；`decide` 仅区分成功/失败，但错误消息不进入 FFI 输出。保留等价解析逻辑即可。
  - **两套判定路径**：FFI `diting_request_match` 目前调用线性 `decide`，runtime 调用 `RuleIndex::decide`。C++ 侧必须同时实现两者并保持结果完全一致（最长模式优先、等长 allow 优先、其余最早规则序号）；建议新增 `diting_request_index_*` 符号供 runtime 过渡使用，原 v1 符号语义不变。
  - **线程安全与分配**：`RuleIndex` 构建后不可变，可并发读；Rust 用 thread-local scratch 避免每请求分配，C++ 需用栈上缓冲/小缓冲优化或 `thread_local` 复用，确保并发测试（TSan）无数据竞争且分配次数不高于基线。
  - **`go-compat` 边界**：只迁 `text`/`netaddr` 所需函数；`regex`/`ip`/`dns_type` 留待后续，避免扩大首批范围。
- 估算：约 1.5–2 人周，风险低到中。

**现代 C++ 设计要点**

- `diting::request`：`Rule`（`bool allow`、`std::string pattern`、`MatchScope scope`）、`RuleIndex`（不可变 trie，扁平节点数组 + 子节点索引，构建期一次性完成）、`Decision`（`bool matched/blocked`、`std::string pattern/domain_host`）。
- 公开 API 使用 `std::string_view` 入参与值语义输出；`normalize` 返回 `std::optional<Rule>`；`decide` 返回 `Decision`。
- FFI：保留 v1 的 5 个符号、状态码（0/1/2/3）与 `diting-payload-core` 载荷布局（小端 `i64`、`u32` 长度前缀字符串）；`RuleSet` 句柄用 `std::unique_ptr<RuleSet>` 管理，`diting_request_close` 释放；`diting_request_free_bytes` 释放输出缓冲；所有入口捕获异常转 `STATUS_PANIC(3)`。
- 内存安全：无裸指针所有权；trie 用 `std::vector<Node>` 与 `std::array`/内联子节点避免每节点小分配；查询路径尽量零堆分配；并发只读。
- 性能：基准与分配探针对齐 `rule_index_bench`（同机同参对比，目标 ns/query 不回退 >10%，allocations/query ≤ 1.75 或更优）。

**验证与验收**

- 移植 36 个测试与两份 TSV 语料；线性 vs 索引差分、生成式规则混合测试；FFI 契约测试（坏参数/坏载荷/空规则集/句柄生命周期/ABI 版本）。
- Rust/C++ 差分 fuzz：随机规则集 + 随机 scheme/host/path（含 Unicode、端口、尾部点、通配符）比对 `matched/blocked/pattern/domain_host`。
- 基准：`rule_index_bench` 同机对比；runtime 侧 `mitm_matrix`/规则热更新测试通过。

## 6. 全量替换路线图

### 波次 0：C++ 基础设施（与单元 A 并行）

- 构建：CMake（≥3.25）+ Ninja + CMakePresets（Windows MinGW/MSVC、Linux/macOS Clang/GCC、Android NDK）；产物为静态库/共享库；C ABI 符号导出显式控制（Windows `__declspec(dllexport)` / `.def`，Android `-fvisibility=hidden` + 显式导出）。
- 公共组件：`diting::ffi`（异常边界、字节参数、输出缓冲分配/释放、句柄注册表、状态码）；`diting::payload`（对齐 `diting-payload-core` 布局）；`diting::name`；`go_compat` 的 `text`/`netaddr` 子集；测试框架（GoogleTest 或 Catch2）与语料读取器。
- 验证设施：Rust oracle 导出器（把 Rust 实现的输入/输出写成 TSV/JSON 黄金向量）；Rust↔C++ 差分运行器；libFuzzer 目标；ASan/UBSan/LSan/TSan preset；基准对比脚本。
- 过渡期集成：为被替换 crate 建立薄 Rust 包装层（保持原 Rust API，内部 `extern "C"` 调 C++ 静态库），通过 Cargo `build.rs` + `cc`/CMake 链接；Android 侧保持原 `diting_*` 符号与 `ABI_VERSION`。

### 波次 1：三个推荐单元

1. 单元 A（`diting-name-core` + `diting-dns-wire`）—— 先迁 name-core（被 A/B 共用），再迁 dns-wire。
2. 单元 B（`diting-sniffer-core`）—— 复用 name-core C++ 模块，原地替换 3 个 C ABI 符号。
3. 单元 C（`diting-request-core` + `go-compat` 子集）—— 原地替换 5 个 C ABI 符号，并新增 `RuleIndex` 过渡接口。

每个单元的切换门槛：现有测试全绿 + 语料差分零差异 + 差分 fuzz 达标 + sanitizer 无告警 + 基准/分配不回归 + ABI 契约测试通过。

### 波次 2：状态型与策略内核

- DNS 家族：`diting-dns-core`、`diting-dns-cache-core`、`diting-dns64-core`（复用单元 A）。
- 策略与过滤：`diting-policy-core`（先定 RE2/PCRE2 与 JSON 方案）、`diting-mitm-core`、`diting-config-core`、`diting-gate-core`、`diting-upstream-core`、`diting-resolver-core`。
- 其余内核：`diting-proxy-core`、`diting-ratelimit-core`、`diting-cosmetic-core`、`diting-safebrowsing-core`（libpsl + OpenSSL SHA-256）、`diting-telemetry-core`、`diting-flow-core`、`diting-connlog-core`、`diting-bootstrap-core`、`diting-response-core`、`diting-services-core`、`diting-go-compat` 剩余模块（`regex`/`ip`/`dns_type`）。
- 此阶段需补充外部库选型：RE2/PCRE2、simdjson/nlohmann、libpsl、zlib-ng、OpenSSL/BoringSSL，并锁定版本与许可证合规（项目为 GPL-3.0-or-later，注意 `docs/THIRD_PARTY.md` 中来自 nora-adblock 的移植代码需保留来源与许可说明）。

### 波次 3：密码学与共享引擎

- `diting-cert-core`：用 OpenSSL 3 或 BoringSSL 实现 CA 生命周期、P-256 签发、X.509 扩展、PEM、EV 表；重点验证证书字节/扩展/有效期/序列号与现有测试及 Android 宿主兼容；保留 CA 目录持久化格式。
- `diting-engine-core`：解析器（DoH/DoT/plain）、出站、日志、连接限制；用 C++ 协程 + Asio/平台 I/O 替换 `tokio`/`hyper-util`/`tokio-rustls`。

### 波次 4：`diting-runtime` 与 Cargo 退场

- 14,625 行生产代码，覆盖 DNS 转发、独立服务、TUN 会话、隧道中继、Netstack、MITM（HTTP/1.1 + HTTP/2 + WebSocket upgrade + 注入/改写 + 证书缓存/黑名单/限额）。
- 最大技术风险：`smoltcp` 用户态 TCP/IP 栈、`tokio` 取消/背压语义、`hyper` HTTP/2 与 `rustls` 行为等价。需先完成协议栈与异步运行时方案评审（lwIP / 自研栈、Asio 协程模型、OpenSSL/BoringSSL、nghttp2/Beast），并复用 `mitm_*`、`relay_alloc`、`mitm_bench`、`mitm_stress` 作为回归门禁。
- 完成并验证后，才移除 `Cargo.toml`/`Cargo.lock` 与所有 Rust 依赖，达成“全面取代”的最终目标。

## 7. 需要确认的方向与可选方案

以下方向会影响后续实现，按 `AGENTS.md` 约定列出方案与优缺点，待确认后再进入编码：

1. **集成策略**
   - **A. 原地 C ABI 替换 + 薄 Rust 包装（推荐用于波次 1–3）**：C++ 实现保持现有 `diting_*` 符号/载荷/版本，纯库新增 C ABI 并由薄 Rust 包装转发。优点：Android 可平滑替换、可差分验证、风险可控；缺点：过渡期存在双实现与一次 FFI 调用开销。
   - **B. 新建完整 C++ runtime，一次性切换**：优点：终态最干净、无 Rust 桥；缺点：周期长、在 runtime 完成前无法交付价值、风险最高。
   - **C. 纯内核先 C++、Rust runtime 冻结维护，随后并行重写 C++ runtime**：优点：边界清晰、两条线可并行；缺点：过渡期需维护两套运行时。
2. **C++ 标准基线**
   - **C++23（推荐）**：可用 `std::expected`、`std::span`、`std::string_view`、`std::byteswap`、`std::to_underlying`、概念/范围等；需验证 Android NDK 与各平台编译器版本（本机 GCC 16.2、CMake 4.4.4）。
   - **C++20**：工具链兼容性最广，但缺少 `std::expected` 等，需要第三方/自研替代。
   - **C++26 实验特性**：暂不建议作为基线，NDK/MSVC/Apple Clang 支持不完整；可作为可选优化单独评估。
3. **构建与测试栈**
   - **CMake + Ninja + CTest + GoogleTest/Catch2 + libFuzzer/ASan/UBSan/TSan（推荐）**：生态成熟、跨平台/Android 支持好。
   - Meson：配置简洁，但 Windows/Android 工具链生态弱于 CMake。
   - Bazel：大规模多语言强，但引入成本高、与本仓库现状不匹配。
4. **首批实施顺序**
   - **A → B → C（推荐）**：A 先落 `name-core`，B 直接复用；C 可并行作为快速胜利。
   - **C → A → B**：先拿最小单元验证工具链与性能门禁，再攻 A/B。
   - **B → A → C**：先验证已有 C ABI 的原地替换，但 B 依赖 name-core，需先做 name 子集。

## 8. 安卓端最新进展与推荐方向修订（2027-01-02）

### 8.1 安卓端现状（`C:\Users\leeha\DITING`）

- 当时 HEAD 位于阶段 3（已完成阶段 0、1、2a–2g、3；阶段 4.0 随后完成，代码提交 `8d3850cb`）：Android 仓库 24 个 Rust crate 已迁移到 `cpp/kernels/` 并从 Rust 工作区删除；C++ 单元测试 591 个 doctest 用例 / 23,246 个断言；各阶段差分测试合计 19,459 组（1,722 + 487 + 726 + 859 + 2,959 + 1,609 + 888 + 9,003 + 1,206）与迁移前 Rust 参考 DLL 逐字节一致；arm64-v8a 合并库 `libditing_native.so` 497 个动态符号、剥离后 9.50 MB。
- 已确认并落地：方案 A（CMake/NDK clang++ 主导最终链接，Rust staticlib + C++ 静态库合并）、C++23、nlohmann/json、doctest、vendored SQLite 3.49.2、单文件 ≤1000 行。
- 已建成的 C++ 公共层 `cpp/common/`：`json`（serde_json 兼容，含浮点格式/错误文本/BOM 拒绝）、`unicode`（Rust 兼容大小写/空白/UTF-16 比较 + `unicode_case_tables.inc`）、`ffi_abi`、`handle_registry`、`jni_util`、`export`、`ip_address`（IPv4/IPv6/CIDR）。
- 已内联的 DITING-Engine 片段：
  - `probe` 内联 `diting-dns-wire` 的 `walk_name_labels`/`parse_answer_records` 子集；
  - `outbound_proxy` 内联 `diting-proxy-core` 配置归一化与 `diting-go-compat` 的 `go_lower`/Unicode trim；
  - `dns_config` 内联 `diting-config-core` 的 `Protocol` 与模式常量；
  - `rule_core` 移植了规则解析/DTRI/搜索/快照（原 Android `diting-rule-core` 曾依赖 Engine 的 `diting-policy-core`）。
- Android 剩余 Rust：
  - `rust/crates/android/diting-engine`：JNI/TUN 门面，2,778 行源码 + 4,791 行测试，68 个 JNI 导出，直接依赖 `diting-runtime`、`diting-engine-core`、`diting-dns-core`、`diting-policy-core`（`jni/rule_test.rs` 使用 `RewriteTable` 与 `RuleSnapshot`/`Snapshot`）。
  - `rust/crates/android/diting-kernels`：仅 re-export DITING-Engine 的 `diting-services-core`、`diting-response-core` 与 `diting_kernels_abi_version`。
  - `rust/crates/android/diting-native`：staticlib 构建胶水；`rust/crates/dev/*` 4 个开发验证 crate。
  - 外部固定 rev `fb13cd5` 的 DITING-Engine（29 个 crate）。
- 生产调用面：
  - Dart 通过 `KernelCore.load(crate: 'diting-services-core')` 调用 `services.catalog`/`services.expand`（`android/app/lib/data/rust/rust_services_core.dart`）；这是 Android UI 侧最后一个仍由 Rust 提供的 Dart 内核，也是 `verify.py --dart` 仍依赖 Rust debug DLL 的原因。
  - `diting-response-core` 未被 Dart/Kotlin 调用，仅被 `diting-runtime/src/dns/forward.rs` 内部使用（`plan_strs`）；`diting-kernels` 对它的 re-export 冗余，`diting_kernels_abi_version` 仅出现在 `rust/build_android.py` 的 `REQUIRED_NATIVE_EXPORTS`。
- 阶段 4 结论：默认推荐方案 A（保留 `diting-engine` + DITING-Engine Rust，UI 侧收尾）；方案 B 分模块替换；方案 C 全量迁移暂不建议。

### 8.2 对上一版推荐方向的影响

1. **公共 C++ 层不必从零建设**：Android `cpp/common` 已覆盖 DITING-Engine 原先需要自建的 `ffi-core`/`payload-core`/`go-compat` text/JSON/Unicode 能力；引擎侧迁移应复用/上收这些资产，而不是在 DITING-Engine 重建一套。
2. **新增“阶段 4.0 收尾”动作**：`diting-services-core`（303 行生产代码、9 个测试、`DSV1` JSON ABI、4 个导出）复用 `cpp/common/json` + `diting_small_c_api_kernel` 即可迁移；完成后可删除 `diting-kernels`（同时移除 `diting_kernels_abi_version` 导出要求），Android 侧只剩 `diting-engine`（引擎门面）+ `diting-native` 胶水 + dev crate。
3. **单元 C（`diting-request-core`）可行性上调**：其 `go-compat` 依赖仅需 `go_lower`/`go_trim_space`/`normalize_domain`/`split_host_port`/`join_host_port_text`；Android 已有 `common/unicode::to_lower_char`/`to_lower`、`outbound_proxy` 的 `go_lower` 实现与 `common/ip_address`，无需引入 ICU 或新依赖。
4. **单元 A（`diting-dns-wire`）新增“统一实现”价值**：Android `probe` 已内联 dns-wire 子集；C++ dns-wire 落地后可替换该内联副本，消除两套解析逻辑漂移风险。
5. **`diting-policy-core` 成本下降但仍非首批**：Android `rule_core` 已有 DTRI/搜索/快照与 `common/json`/`common/unicode`，但 Go regexp 语义仍需先定 RE2/PCRE2，且 `diting-engine` 的 `RuleTestNative` 直接使用 `RuleSnapshot`/`Snapshot`；建议在 3 个引擎单元之后作为第二批首选。
6. **运行时仍保留 Rust**：`diting-engine` 68 个 JNI、`diting-runtime` 14,625 行生产代码与 `tokio`/`hyper`/`rustls`/`smoltcp` 生态没有变化，方案 C 仍不推荐；方案 A/B 的边界不变。

### 8.3 修订后的推荐路线（推荐 B：收尾 + 分模块替换）

- **阶段 4.0（收尾，Android 仓库）**：迁移 `diting-services-core` 到 `cpp/kernels/services/`（`DSV1`、`services.catalog`/`services.expand`、JSON 键序与 `serde_json` 对齐），新增差分脚本（用迁移前 rev 的 Rust 参考库）；更新 `cpp/CMakeLists.txt`、`rust/build_android.py`（`CPP_ARCHIVES`/`REQUIRED_NATIVE_EXPORTS`）、`rust/verify.py --dart` 环境变量、`diting-kernels`/`diting-native` 依赖并删除 `diting-kernels`；更新 `docs/development/rust-to-cpp-migration.md`。
- **阶段 4.1（DITING-Engine 侧共享 C++ 基础与 3 个引擎单元）**：
  - 公共层：将 Android `cpp/common` 上收/同步到 DITING-Engine `cpp/common`（或独立共享 C++ 库），保留 `common/json`、`common/unicode`、`ffi_abi`、`handle_registry`、`ip_address` 与 `gen_unicode_case.py`。
  - 单元 1：`diting-dns-wire` + `diting-name-core`（同时替换 Android `probe` 的内联子集）。
  - 单元 2：`diting-request-core`（复用 `common/unicode`/`common/ip_address`，MITM 热路径，C ABI v1 + `rule_index_bench`；可与单元 1 并行）。
  - 单元 3：`diting-sniffer-core`（复用单元 1 的 name 模块，C ABI v1 原地替换，安全关键解析器）。
  - 集成方式：DITING-Engine 新增 `cpp/` 与 CMake；Rust runtime 仍在使用这些 crate 时，以薄 Rust 包装 crate（保持原 Rust API/FFI 符号，内部调用 C++ 静态库）过渡；Android 方案 A 链接 C++ 静态库不变。
- **阶段 4.2（第二批）**：`diting-policy-core`（先定 RE2/PCRE2 + 复用 `rule_core`/`common`）、`diting-dns-core`、`diting-dns-cache-core`、`diting-mitm-core`、`diting-proxy-core`/`diting-config-core`（收编 Android 已内联子集）等。
- **阶段 4.3（边界复核）**：完成上述后再评估 `diting-engine` JNI 门面与 `diting-engine-core`/`diting-runtime` 是否继续迁移；在此之前保留 Rust 作为唯一运行时。

### 8.4 需要确认的选项

| 方案 | 范围 | 优点 | 缺点/风险 | 建议 |
| --- | --- | --- | --- | --- |
| A 保守收尾 | 只做阶段 4.0（`diting-services-core` 迁移 + 删除 `diting-kernels`），DITING-Engine 保持 Rust | 1–2 天完成，风险最低，与阶段 4 默认结论一致 | 长期双语言，DITING-Engine 29 个 Rust crate 不减少 | 暂不跨仓时选它 |
| B 分模块替换（推荐） | 4.0 + 共享 `cpp/common` + 3 个引擎单元，Rust runtime 保留 | 渐进降低 Rust 比例，复用 Android 已验证资产，每步可差分验证 | 跨仓协调；需要薄 Rust 包装与新 C ABI；切换前双实现并存 | **推荐** |
| C 全量迁移 | `diting-engine` + DITING-Engine 全部 C++ | 终态单一 C++ 运行时 | tokio/hyper/rustls/smoltcp + 68 JNI + 79 测试 + netstack，工作量/风险最高 | 暂不建议 |

子决策：
- B1 共享公共层归属：① 上收 Android `cpp/common` 到 DITING-Engine（推荐，单一来源）；② 在 DITING-Engine 复制子集（快但有漂移风险）；③ 独立共享 C++ 仓库（最干净但增加仓库与发布流程）。
- B2 引擎内核集成：① 薄 Rust 包装 + C++ 静态库（推荐，兼容 runtime 仍为 Rust）；② 仅 Android `cpp/` 内实现（适合只被 Android 使用的 `diting-services-core`）。
- B3 是否把 `diting-policy-core` 提前为第 3 单元（需先确认 RE2/PCRE2 选型；否则按 dns-wire/name → request-core → sniffer-core 执行）。

## 9. 附录：基线验证记录

- 命令：`cargo test -p diting-name-core -p diting-dns-wire -p diting-sniffer-core -p diting-request-core`
- 结果：全部通过（exit code 0，12.8 秒）。
  - `diting-name-core`：6 个测试。
  - `diting-dns-wire`：46 个单元测试 + 1 个 `chain_corpus` 集成测试。
  - `diting-sniffer-core`：59 个单元测试 + 16 个集成测试（`corpus` 2、`http_state` 11、`sni_candidates` 3）。
  - `diting-request-core`：34 个单元测试 + 2 个集成测试。
- 合计 164 个测试，可作为后续 C++ 差分验收的第一批基线。

## 10. 阶段 4.1 实施记录：共享公共层与首批三个引擎单元（2027-01-02）

- 代码提交：`88c8d41`（`feat(cpp): 迁移 name/request/sniffer/dns-wire 四个内核到 C++23`）。
- 安卓侧前置：阶段 4.0 已完成并提交（代码 `8d3850cb`、文档 `2101f855`），`diting-services-core` 已迁至 Android `cpp/kernels/services/`，`diting-kernels` 已删除。

### 10.1 共享公共层

- 将 Android `cpp/common` 上收到本仓库 `cpp/common/`：`json`（serde_json 兼容）、`unicode`（Rust 兼容大小写/空白 + 生成表）、`ffi_abi`、`handle_registry`、`ip_address`、`export`、`tools/gen_unicode_case.py`。
- 为 `ip::V4`/`ip::V6` 增加默认 `operator==`（供 `dns-wire` 结构体默认相等比较使用），已同步回 Android `cpp/common/ip_address.hpp`。
- Android 特有的 `jni_util.*` 与 `json_payload.hpp` 保留在 Android 仓库，不上收。

### 10.2 已实现的 C++ 单元

| 目录 | CMake 目标 | 导出/产物 | 说明 |
| --- | --- | --- | --- |
| `cpp/kernels/name/` | `diting_name` | 静态库，无 C ABI | `valid_parsed_name`、`dns_label_class`、`is_ech_public_name`、`to_punycode_name`、`clean_validated_name`、`clean_server_name` |
| `cpp/kernels/request/` | `diting_request_core` | 静态库 + 宿主 `diting_request_core.dll` | 规则归一化/匹配/索引、`go_compat` 子集；C ABI v1：`diting_request_{abi_version,new,match,close,free_bytes}` |
| `cpp/kernels/sniffer/` | `diting_sniffer_core` | 静态库 + 宿主 `diting_sniffer_core.dll` | TLS/SNI、HTTP 状态机、端口分类、完整 `Sniffed` 字段；C ABI v1：`diting_sniffer_{abi_version,classify,free_bytes}` |
| `cpp/kernels/dns_wire/` | `diting_dns_wire` | 静态库，无 C ABI | 名称/压缩/转义、报文解析与构造、EDNS/OPT、SVCB/HTTPS 参数、响应链、question key、`patch_response`/`truncate_udp`/`pad_to_block` 等 |

- 构建配置：`cpp/CMakeLists.txt`（CMake 3.28、C++23、Ninja；静态库 + 宿主共享库 + `diting_cpp_tests`），第三方仅 vendored `nlohmann/json` 3.11.3 与 `doctest` 2.4.11。
- 宿主共享库通过 `-Wl,--export-all-symbols -static` 产出，便于差分脚本与后续薄包装测试加载。

### 10.3 验证结果

- C++ 单元测试：`diting_cpp_tests` 共 **143 个 doctest 用例 / 9,760 个断言全部通过**，覆盖 `name`、`request`、`sniffer`、`sniffer_tls` 与 `dns_wire` 三组测试及 `fixtures/{request,sniffer,dns_wire}` 语料。
- 差分验证（C++ 对 Rust 参考实现，逐字段/逐字节比较）：
  - `diting-name-core`：**20,718 / 20,718 identical**
  - `diting-request-core`：**9,227 / 9,227 identical**
  - `diting-sniffer-core`：**16,354 / 16,354 identical**（C ABI 输出 + 完整 `Sniffed` 字段）
  - `diting-dns-wire`：**42,657 / 42,657 identical**（全部公开函数 + `chain.tsv` 语料）
  - 合计 **88,956 组**全部一致。
- Rust 回归：`cargo test --workspace` 通过（exit code 0），未修改任何 Rust 生产代码。
- 约束检查：新增 C++/Python 源码与测试单文件均 ≤1000 行（第三方 vendored 文件除外）；构建产物 `cpp/build-host/` 与 `__pycache__/` 已加入 `.gitignore`。
- 差分 oracle 说明：临时 Rust/C++ oracle 位于仓库外 `~/.capy/work/{name,sniffer,dns}_oracle`，仅用于迁移期验证，未提交；`cpp/README.md` 记录了结构、构建、测试与差分结果。

### 10.4 尚未完成与下一步

1. **薄 Rust 包装 + C++ 静态库集成（B2①）**：尚未实施。`diting-request-core`、`diting-sniffer-core` 已有 C ABI v1，可直接由 Rust `extern "C"` 包装；`diting-name-core`、`diting-dns-wire` 目前只有 C++ API，需要先补 C ABI（或由 Rust 侧薄 `extern` 胶水暴露最小接口）。宿主构建探测：已用 VS 18（MSVC 19.52）构建 `diting_request_core`/`diting_name`/`diting_common` 静态库，并以临时 Rust 程序（`x86_64-pc-windows-msvc`）成功链接、调用 `diting_request_abi_version`/`diting_request_new`/`diting_request_close`，确认 MSVC C++ 静态库与 MSVC Rust 宿主可直接混链；正式薄包装实现与 Android NDK 集成尚未开始。
2. **Android 集成**：需在 `rust/build_android.py` 中加入 DITING-Engine 的 C++ 静态库并替换 `kernels/probe/` 内联的 dns-wire 子集；当前 Android 阶段 4.0 状态不受影响。
3. **后续批次**：`diting-policy-core` 需先定 RE2/PCRE2 选型；`diting-dns-core`、`diting-dns-cache-core`、`diting-mitm-core` 等尚未开始。

## 11. 阶段 4.1 薄 Rust 包装集成记录（2027-01-02）

- 代码提交：`85ff590`（`feat(cpp): 四个内核切换为薄 Rust 包装调用 C++ 静态库`）。
- 目标：按已确认的 B2① 方案，将 `diting-name-core`、`diting-request-core`、`diting-sniffer-core`、`diting-dns-wire` 四个 crate 一次性改为薄 Rust 包装，保持原 Rust 公开 API 与 C ABI 导出符号，核心逻辑统一调用 `cpp/` 下的 C++23 实现。

### 11.1 架构与改动

- **C++ 包装 ABI**：每个内核新增一个统一的泛型 C ABI 入口 `diting_cpp_<kernel>_call(opcode, input, input_len, out, out_len)`（`name`/`request`/`sniffer`/`dns_wire`），输入/输出采用小端二进制编解码（`cpp/common/wrap_codec.hpp` 与 `diting-cpp-sys/src/codec.rs` 对齐），有状态对象（`RuleIndex`、`NameWriter`、`MessageBuilder`）以不透明句柄传递；C++ 分配输出缓冲区，由 `diting_cpp_free_bytes` 释放；所有入口 `noexcept` 并捕获全部异常。
- **合并静态库**：`cpp/CMakeLists.txt` 新增 `diting_engine_cpp` 静态库目标（`EXCLUDE_FROM_ALL`），合并 `common`、四个内核与 `wrap_ffi` 层；不包含会与 Rust 导出符号冲突的原 `request/ffi.cpp`、`sniffer/ffi.cpp`，并将 `sniffer::classify` 拆到 `kernels/sniffer/classify.cpp` 供共享库与合并静态库复用；新增 `DITING_BUILD_SHARED` 选项。
- **`diting-cpp-sys`**：新增工作区 crate，`build.rs` 调用 CMake 构建 `diting_engine_cpp`（产物在 `target/cpp-static-<target>-<profile>/`，不提交），Windows MSVC 自动探测并选择已安装的 Visual Studio 生成器；支持 `DITING_CPP_LIB_DIR` 预构建库覆盖，以及 Android NDK 工具链参数（`ANDROID_NDK_HOME`/`ANDROID_NDK_ROOT`）。
- **四个 Rust crate**：
  - `diting-name-core`：6 个函数经 `diting_cpp_name_call` 调用 C++；为保持原公开 API，`dns_label_class` 继续以 `const fn` 保留在 Rust。
  - `diting-request-core`：`normalize`/`normalize_all`/`pattern_matches`/`decide`/`RuleIndex`/`payload` 全部转发 C++；`RuleIndex` 改为持有 C++ 句柄并实现 `Send`/`Sync`/`Drop`；`ffi.rs` 的 `diting_request_*` C ABI 导出与 `RuleSet` 保持原样，内部调用包装后的 `payload`/`rules`。移除不再使用的 `diting-go-compat`、`diting-payload-core` 依赖。
  - `diting-sniffer-core`：TLS/HTTP 解析、候选集解析、端口、payload 编解码全部转发 C++；`Candidates` 结构与方法保留在 Rust；`ffi.rs` 的 `diting_sniffer_*` C ABI 导出保持原样。`payload::decode` 的错误文本仍与 Rust 参考实现逐字一致。
  - `diting-dns-wire`：全部公开函数、`NameWriter`/`MessageBuilder`/`ParsedMessage` 方法及 `RData`/`EdnsOption` 编解码转发 C++；`NameWriter` 保留 `offsets` 镜像字段供现有测试检查；`ParsedMessage` 公开字段与简单访问器保留在 Rust；移除不再使用的 `diting-name-core` 依赖。
- **文档与脚本**：更新 `cpp/README.md`；`differential_name.py`/`differential_dns_wire.py` 增加 `DITING_ORACLE_DIR` 环境变量覆盖，便于指向基于包装 crate 重建的 Rust oracle。

### 11.2 验证结果

- `cargo test --workspace`：全部通过（exit code 0），四个被包装 crate 的原有单元/集成/corpus 测试均针对 C++ 实现运行通过。
- 差分验证（包装后的 Rust 侧对 C++ 参考实现）：
  - `differential_name.py`（包装 crate 重建的 Rust oracle）：**20,718 / 20,718 identical**
  - `differential_request.py`（包装后的 Rust cdylib 对 C++ 宿主 DLL）：**9,227 / 9,227 identical**
  - `differential_sniffer.py`（包装后的 Rust cdylib 对 C++ 宿主 DLL + 完整 `Sniffed` 字段）：**16,354 / 16,354 identical**
  - `differential_dns_wire.py`（包装 crate 重建的 Rust oracle）：**42,657 / 42,657 identical**
  - 合计 **88,956 组**全部一致。
- C++ 直接验证：重新构建宿主库后 `diting_cpp_tests` 仍为 **143 个用例 / 9,760 个断言全部通过**。
- 格式与约束：`cargo fmt --all --check` 通过；新增/修改的 C++/Rust 单文件均 ≤1000 行；`git status` 不包含构建产物。

### 11.3 已知边界与后续

- 跨 ABI 使用二进制编解码，DNS 热路径（`parse_response`、`ParsedMessage::parse`、`MessageBuilder::finish` 等）相比原 Rust 内联实现会增加序列化与缓冲区分配开销；后续如成为瓶颈可对热点 opcode 增加专用结构化 ABI 或缓存句柄。
- `diting-name-core` 的 `dns_label_class` 为兼容 `const fn` 保留 Rust 查找表；其余解析/规范化逻辑在 C++。
- Android 侧集成尚未执行：DITING-Engine 在 Android 仓库以 git rev 引用，需要先推送本仓库提交并在 Android 更新 rev；Android `build_android.py` 还需传递 NDK 路径/链接参数（`diting-cpp-sys` 的 Android 分支尚未在真机/NDK 环境实测）。
- `policy-core` 等第二批单元仍未开始。
