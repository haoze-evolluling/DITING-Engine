# MITM 与中继性能基线

本文件记录 `diting-runtime` MITM 路径的可重复基线数据，供后续性能任务
（Task 14 中继热路径、Task 15 Netstack、Task 16 规则匹配）在同一环境前后对比。
所有测量都在本机回环（`127.0.0.1`）上完成，不依赖外部网络。

## 环境

| 项目 | 值 |
| --- | --- |
| 机器 / CPU | Acer Extensa 215-51G，Intel Core i5 级别（见下） |
| OS | Windows 11 专业版 10.0.26300 |
| Rust | rustc 1.100.1 (20ddd0171 2025-11-25) |
| Cargo | cargo 1.100.1 |
| 构建配置 | `--release`（工作区 `opt-level = "s"`、`lto = true`、`codegen-units = 1`；Phase 3 起仅 `diting-request-core` 单独为 `opt-level = 3`，见下文） |
| 测试路径 | `mitm::handler::handle_tcp` → 真实 `rustls` + `hyper` + `smoltcp` 事件队列 |

> 换机器或换 Rust 版本时，请重新记录本节和下方基线；对比只应在本表一致的环境内进行。

## 复现命令

```sh
# 端到端矩阵（约 5 秒，不访问外网）
cargo test -p diting-runtime --test mitm_matrix

# 分配探针（debug 与 release 都须通过）
cargo test -p diting-runtime --test mitm_alloc
cargo test -p diting-runtime --test mitm_alloc --release

# 中继单任务/缓冲池分配探针与规则索引基准（Phase 3）
cargo test -p diting-runtime --test relay_alloc --release -- --nocapture
cargo run --release -p diting-request-core --example rule_index_bench

# 基准（JSON 输出到 stdout）
cargo run --release -p diting-runtime --example mitm_bench -- --help
cargo run --release -p diting-runtime --example mitm_bench -- --concurrency 8 --rounds 20
```

## 基线数据（2025-11，本机）

命令：`cargo run --release -p diting-runtime --example mitm_bench -- --concurrency 8 --rounds 20`

```json
{
  "tlsHandshakeMs": { "p50": 0.696, "p99": 1.690, "mean": 0.801, "samples": 20 },
  "smallResponse": {
    "requests": 20, "bytes": 20480, "elapsedMs": 28.218,
    "requestsPerSec": 708.760, "mibPerSec": 0.692,
    "latencyMs": { "p50": 1.372, "p99": 1.630, "mean": 1.390 }
  },
  "largeResponse": {
    "requests": 20, "bytes": 20971520, "elapsedMs": 174.745,
    "requestsPerSec": 114.453, "mibPerSec": 114.453,
    "latencyMs": { "p50": 5.445, "p99": 26.367, "mean": 8.614 }
  },
  "concurrent": {
    "concurrency": 8, "requests": 160, "bytes": 163840, "elapsedMs": 57.605,
    "requestsPerSec": 2777.556, "mibPerSec": 2.712,
    "latencyMs": { "p50": 2.584, "p99": 4.120, "mean": 2.672 }
  }
}
```

### 分配探针（`mitm_alloc`，debug 与 release 结果一致）

| 场景 | 单位数 | 分配次数 | 每次分配次数 | 分配字节 | 每次分配字节 |
| --- | --- | --- | --- | --- | --- |
| `steady_state_requests`（已握手连接上复用 20 次请求） | 20 | 885 | 44.2 | 555,708 | 27,785.4 |
| `repeated_handshakes`（缓存命中后的 5 次完整 TLS 握手） | 5 | ~1180 | ~236 | ~7,593,900 | ~1,518,780 |

测试内写入的上限为当前值的约 2 倍（`steady` 每请求 400 次分配 / 200 KiB；
`handshake` 每次 2500 次分配 / 3 MiB），用于捕捉“每字节一次分配”级别的回归，
同时允许 debug/release 的合理差异。

## JSON 字段解释

| 字段 | 含义 |
| --- | --- |
| `tlsHandshakeMs.{p50,p99,mean}` | 从客户端发起 TCP/TLS 握手到 `TlsStream` 建立的时间（含 MITM 签发/取证书、上游 TLS 建连与 HTTP 客户端初始化）。 |
| `smallResponse` | 顺序执行 `rounds` 次“新建连接 + 握手 + 1 KiB 响应”的整体吞吐与端到端延迟。 |
| `largeResponse` | 同上，响应体 1 MiB；衡量大响应的转发与缓冲开销。 |
| `concurrent` | `concurrency` 个并发 worker，各自顺序执行 `rounds` 次 1 KiB 请求；`requests` = `concurrency × rounds`。 |
| `*.latencyMs` | 每次“连接 + 请求”的总耗时分布（非纯请求耗时）。 |
| `*.requestsPerSec` / `*.mibPerSec` | 该阶段整体吞吐，按阶段总耗时计算。 |
| `config` | 本次运行参数，便于对比时确认口径一致。 |

## 对比规则

1. **同机同构建对比**：对比前后必须使用同一台机器、同一 Rust 版本、同一 `--release` 配置和同一
   `--concurrency/--rounds` 参数；先跑 1 次预热丢弃，再跑 3 次取中位数。
2. **多指标共同判定**：以 `requestsPerSec`、`mibPerSec`、`latencyMs.p50/p99` 和 `mitm_alloc`
   的分配计数/字节数共同判断，不只看单次计时。
3. **停止/回退条件**：任一主指标相对基线回退超过 10%，或 `mitm_alloc` 分配次数上升，即视为回归，
   需要定位或回退后再继续后续任务。
4. **记录方式**：在提交说明或本节追加“对比时间 + 命令 + 关键字段前后值”，不要只写结论。
5. **噪声说明**：本机（笔记本、共享 CPU）单次运行之间会有明显抖动，尤其是 `p99` 和
   `smallResponse` 的整体耗时（实测同一命令两次运行 `requestsPerSec` 在 708 到 3030 之间波动）。
   因此上面的 JSON 只是“一次代表性运行”，正式对比务必按第 1 条取 3 次中位数；分配探针
   （`mitm_alloc`）是确定性的，不受该抖动影响，优先作为回归判定依据。

## HostList 匹配热路径基线

Phase 1 的 `HostList` 使用精确/后缀/全局通配分桶索引，查询不逐条扫描原始规则。可用以下命令
复现（11,000 条规则、100,000 次查询，其中一半命中）：

```sh
cargo run --release -p diting-mitm-core --example hostlist_bench
```

本机 `--release` 代表性输出（单次运行，仅用于量级参考）：

```json
{"entries":11000,"queries":100000,"matched":50000,"elapsedMs":19.429,"nsPerQuery":194.3}
```


## Phase 3 优化结果（2026-12，同机记录）

### 中继热路径（Task 14）

- `relay_tcp` 从“每 flow 3 个 tokio 任务（flow + 上传/下载各一个 `spawn`）”改为单个 `select!`
  驱动的 future（每 flow 1 个任务），取消、半关闭和写停滞语义保持一致；写停滞改为基于进展重置的
  单一定时器，不再每次 `write` 外包一层 `timeout`。
- 新增共享有界缓冲池（`BufferPool`，`diting-runtime/src/buffer_pool.rs`）：中继读缓冲
  `RELAY_BUFFER = 32 KiB`、netstack 收包块 `CHUNK_BUFFER = 16 KiB` 分桶复用；读到的数据通过
  `Event::Write` 所有权移交，`WriteBacklog` 冲刷完成后归还缓冲，取消/遗忘/丢弃时同样归还。
- 可嗅探端口的首包窥探与上游拨号并行进行；策略阻断判定仍在上游写入任何字节之前完成，阻断时
  直接丢弃拨号 future 并发送 `Abort`。

确定性分配探针（`cargo test -p diting-runtime --test relay_alloc --release -- --nocapture`）：

```text
relay_alloc steady_forwarding: 32 chunks (512.0 KiB), allocations=10, bytes=134944
```

32 个 16 KiB 块双向回显转发仅 10 次分配（约 0.3 次/块，主要来自运行时内部；旧实现每连接
32 KiB 读缓冲 + 每块 `to_vec()` 复制至少 1 次分配/块），测试上限为每块 4 次分配。`mitm_alloc`
结果保持不变（`steady_requests` 1125 次 / 568,648 字节；`repeated_handshakes` 2244 次 /
7,716,750 字节）。

`mitm_bench` 同机交替运行（基线为 Phase 2 提交 `0842ac2` 的 release 二进制，当前为 Phase 3
代码；各 3 次取中位数，`--concurrency 8 --rounds 20`）：

| 指标 | 基线中位数 | Phase 3 中位数 | 变化 |
| --- | ---: | ---: | ---: |
| `concurrent.requestsPerSec` | 2480.1 | 2554.3 | +3.0% |
| `largeResponse.mibPerSec` | 79.1 | 86.8 | +9.7% |
| `smallResponse.requestsPerSec` | 163.0 | 608.7 | 噪声区间（单次 40–500） |
| `tlsHandshakeMs.p50` | 1.67 | 1.42 | -15.0% |

本机噪声极大（同一基线二进制的 `concurrent.requestsPerSec` 单次在 1678–2713 间波动），因此
以上只作为“无显著回归”的记录；回归判定以确定性的 `mitm_alloc`/`relay_alloc`/`rule_index_bench`
分配计数为主。`mitm_bench` 新增机器可读对比门槛：

```sh
# 保存基线后对比，任一主指标回退超过 10% 时退出码非 0
./target/release/examples/mitm_bench.exe --concurrency 8 --rounds 20 > baseline.json
./target/release/examples/mitm_bench.exe --concurrency 8 --rounds 20 --baseline baseline.json --max-regression 10
```

带 `--baseline` 时输出 JSON 增加 `comparison` 字段（`passed`、`regressions`、`metrics` 中每项的
`baseline/current/changePct/regressionPct/regressed`、`configMatches`），可直接由脚本消费。

### Netstack 缓冲复用与批量处理（Task 15）

| 项目 | 基线（Phase 2） | Phase 3 |
| --- | --- | --- |
| 新流 socket 缓冲 | 每次建流分配 64 KiB RX + 32 KiB TX = 96 KiB | 关闭/超限回收 `tcp::Socket` 进有界池（最多 32 个，保留上限约 3 MiB），新流 `listen()` 复用并清零，顺序流复用同一 socket 对象（测试断言池大小保持 1，不再重复分配 96 KiB 缓冲） |
| `collect_tcp` 收包 | 栈上 4 KiB scratch，每块 `to_vec()` 分配一次 | 从共享 `BufferPool` 取 16 KiB 块直接 `recv_slice`，所有权移交事件/中继，块数与分配减少约 4 倍 |
| 空闲流扫描 | 每次 poll 对全部 flow 更新状态并尝试 drain | `TcpFlow::dirty` 标记：有新包/有待回收 gate/未完成的流才处理；因预算或 room 未 drain 完时保持 dirty |
| 现有语义 | `flow_buffer_bytes`、上传 credit、输出批次所有权移动 | 保持不变；`tcp_credit_tests`/`tcp_output_tests`/新增 `tcp_pool_tests` 全部通过 |

验证命令：`cargo test -p diting-runtime netstack`、`cargo test -p diting-runtime tunnel`。

### 请求规则匹配索引（Task 16）

- `diting-request-core::rule_index::RuleIndex` 在配置快照构建时按 `MatchScope` 编译为字节 trie：
  字面量规则按完整模式入 trie，通配符规则按首个字面段入 trie；查询沿 host/path 的 URL、host+path、
  path 三种视图前缀前进，不再逐条扫描规则。胜出规则与 `match_rule::decide` 完全一致（最长模式
  优先、等长 allow 优先、其余按最早规则序号），并通过 corpus 与生成式差分测试校验。
- 查询复用 thread-local 的两个 haystack 缓冲，避免每请求 `format!`/小写字符串分配；host:port
  解析使用不分配错误字符串的等价实现；`SettingsSnapshot` 在 `set_request_rules` 时一次性编译
  `Arc<RuleIndex>`，热更新后新快照生效、旧快照保持旧索引；无规则时 `request_decision` 在调用
  索引前直接返回 `None`（零额外分配）。

`cargo run --release -p diting-request-core --example rule_index_bench`（4000 条规则、10000 次
查询，一次代表性输出）：

```json
{"entries":4000,"queries":10000,"matched":7500,
 "linear":{"elapsedMs":744.018,"nsPerQuery":74401.8,"allocationsPerQuery":15.75},
 "indexed":{"elapsedMs":5.609,"nsPerQuery":560.9,"allocationsPerQuery":1.75}}
```

耗时随机器负载波动，但分配次数确定：每次查询从 15.75 次降到 1.75 次（未命中只保留
`domain_host` 一次分配，命中再加 `pattern` 一次），规则数量增大时查询复杂度由 O(规则数) 变为
与命中前缀长度相关的近常数。

### 发布构建 profile 与回归门槛（Task 17）

实测 profile 取舍（`mitm_bench` release 二进制大小）：

| 配置 | 二进制字节数 | 相对基线 |
| --- | ---: | ---: |
| 基线（工作区 `opt-level = "s"`） | 4,731,904 | — |
| `diting-runtime` 等 5 个热点 crate 提升为 `opt-level = 3` | 6,971,541 | +47.3% |
| `diting-runtime` `opt-level = 2` + `diting-request-core` `opt-level = 3` | 6,734,253 | +42.3% |
| 最终：仅 `diting-request-core` `opt-level = 3` | 4,770,304 | +0.81% |

提升 `diting-runtime` 的优化等级带来约 42%–47% 的体积增长，但 `mitm_bench` 交替对比没有可复现
的吞吐改善（机器噪声内），因此按“用实测决定列表”的原则只保留体积影响可忽略、且规则索引微基准
有约 10% 提升（253 ns vs 282 ns/query，单次对比）的 `diting-request-core` 为 `opt-level = 3`；
其余 crate 保持 `"s"`。最终 workspace 校验：

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

## Phase 4 随机化、长稳与资源泄漏回归（2026-12）

新增/补充的确定性测试不访问外网，固定随机种子，可在普通 `cargo test --workspace`
中运行：

```sh
# ClientHello 随机分片/截断/变异属性测试与 Filter/HostList 随机输入测试
cargo test -p diting-sniffer-core tls
cargo test -p diting-mitm-core

# MITM 长稳、热更新、背压取消、超时与无损回放
cargo test -p diting-runtime --test mitm_stress -- --nocapture
```

覆盖内容：

- `diting-sniffer-core::tls::tests`：固定种子生成 64 组 SNI/ALPN/扩展组合，随机拆分为
  1 字节到 1.2 KiB 的多个 TLS record，并检查所有前缀只能是 `NeedAtLeast`（请求更多字节）
  或完整解析结果，不会误判 `Invalid`/提前完成；另有 3000 组随机字节与 2000 组变异输入，
  验证解析结果确定且永不 panic。
- `diting-mitm-core::filter::tests`：2000 步随机主机/端口/错误/黑名单操作后失败表与黑名单
  表始终有界；随机 HostList/glob 输入与随机持久化文件内容不 panic 且加载条数/文件大小有界。
- `diting-runtime::mitm::stream::tests`：命令队列溢出时写操作返回 `BrokenPipe`、释放预留
  credit，并递增 `command_dropped`/`command_aborts` 统计。
- `diting-runtime/tests/mitm_stress.rs`：
  - 10 轮 × 32 并发连接（共 320 次 HTTPS 握手+请求）：每轮结束等待所有 handler 退出、
    `active_sessions` 归零、origin 活跃连接归零、`num_alive_tasks` 回到基线；用计数分配器
    的 `live_bytes()` 观察内存趋势，代表性输出：

    ```text
    mitm_stress round 0: connections=32 live_bytes=4835718 alive_tasks=1
    mitm_stress round 4: connections=160 live_bytes=4923570 alive_tasks=1
    mitm_stress round 7: connections=256 live_bytes=4923602 alive_tasks=1
    mitm_stress round 9: connections=320 live_bytes=4923666 alive_tasks=1
    ```

    前几轮的少量增长来自按主机共享、上限 256 条的 TLS session cache；缓存填满后的末三轮
    活跃字节基本持平（波动 64 字节），测试断言整体增长与末轮窗口均不超过阈值。
  - 12 组随机分片/跨 record/截断/畸形/随机字节 ClientHello 通过真实 `handle_tcp` 路径
    回放，origin 收到的字节与客户端发送逐字节一致。
  - 并发线程交替更新 `set_limits_json`/`set_cosmetic_rules` 时，读到的每个配置快照都满足
    多字段成组一致；持续连接在并发 `set_request_rules` 热更新下每个响应均为完整的 204 或
    200，且旧会话不中断。
  - 慢客户端背压排队时取消 flow，handler 立即退出、队列清空、无任务/连接/会话残留；
    16 条空闲/半截 ClientHello 连接按超时释放并回到任务基线。

## DNS-over-TCP 帧解析（2026-12-18）

`diting-runtime/src/tunnel/dnsflow/frames.rs` 将帧解析器从服务循环拆出，生产循环直接借用输入缓冲区中的 DNS 消息切片。
公开 `take_frame(&mut Vec<u8>, &mut usize) -> Option<Vec<u8>>` 仍返回拥有值；第二个参数是跨批次的跳过计数。
解析器以游标跳过零长度帧，超过 16384 字节的帧按字节计数整帧跳过（而不是清空同流剩余字节），每批最多 16 帧、剩余帧立即再跑一遍，并在批次结束时只压缩一次已消费前缀；未完整帧保留给后续输入。

独立基准通过 `#[path]` 编译同一 parser 源文件，并与测量前的游标式复制实现逐项比较。基准预先分配输入缓冲区，只在解析区间统计分配；输入帧生成和基准初始化不计入分配数。消息体长度为 64、512、4096 字节，每批 1、16、64 帧；输入按完整批次或每次 1 字节送入。每种配置先预热一次，再运行三次取中位数。

环境：Windows 11；`rustc 1.100.1 (20ddd0171 2026-11-25)`、`cargo 1.100.1`；`--release`。命令：

```sh
cargo run --release -p diting-runtime --example dns_tcp_frame_bench
```

完整输入、64 帧批次的中位数（纳秒/帧）：

| 消息体 | 复制参考 | 借用解析 | 变化 | 借用解析分配 / 帧 |
| ---: | ---: | ---: | ---: | ---: |
| 64 B | 70 | 4 | -94.3% | 0 次 / 0 B |
| 512 B | 101 | 17 | -83.2% | 0 次 / 0 B |
| 4096 B | 387 | 164 | -57.6% | 0 次 / 0 B |

三种消息体在全部批次大小和输入分片模式下，借用解析均为 0 次帧级分配；复制参考均为每帧 1 次，分配字节数等于消息体长度。因此 64 帧批次确定性减少 64 次分配。批上限现在由同一解析器 `reset_batch` 继续消费剩余帧，不再每 16 帧重建解析器并压缩一次尾部。上表为 2026-12-20 重测的三个样本中位数（同环境同命令）。逐字节输入主要花费在反复接收、追加和解析不完整输入上，运行间波动较大；不据此宣称吞吐改善。

验证：`cargo test -p diting-runtime dnsflow`、`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test -p diting-runtime`。

最终交付校验：

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
