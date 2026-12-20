# 第三方代码来源

本仓库为 GPL-3.0-or-later。以下文件包含从其他 GPL-3.0 项目移植的代码；
各文件头部同时写明了来源、版本与修改点。

## nora-adblock 1.7.0

- 仓库：<https://github.com/ZhangAnAn0106/nora-adblock>
- 许可：GPL-3.0
- 移植范围：

| 本仓库文件 | 来源文件 | 修改点 |
|---|---|---|
| `diting-sniffer-core/src/name.rs` | `rust/packet/src/name.rs` | 仅保留候选集、hostname 归一与 punycode；DNS 解析用的辅助函数延后接入 |
| `diting-sniffer-core/src/tls.rs` | `rust/packet/src/tls.rs`、`rust/packet/src/fresh.rs` | 保留三态/候选/ECH/跨 record 重组；本仓库原有的 ALPN 提取继续保留，两者共用同一套长度校验 |
| `diting-sniffer-core/src/tls/incomplete.rs` | `diting-sniffer-core/src/tls/tests.rs`（本仓库旧测试） | 旧测试原样保留并拆分为独立文件 |
| `diting-sniffer-core/src/tls/candidates.rs` | `rust/packet/tests/packet.rs`、`rust/engine/tests/engine_test.rs` 中 TLS/归一相关用例 | 改为直接构造 hello；新增 ECH/CCS/双 ClientHello/候选上限用例 |

`diting-sniffer-core/src/lib.rs` 的 `Sniffed` 增加了 `candidates` 与 `ech` 字段，
FFI 载荷格式不变（仍只携带首个 host 与 kind）。