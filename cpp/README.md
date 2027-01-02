# DITING-Engine C++ 内核

本目录承载从 DITING-Engine Rust crate 迁移到现代 C++（C++23）的首批功能单元与共享公共层。四个原 Rust crate 已改为薄 Rust 包装，内部通过 C ABI 调用这里的 C++ 静态库，同时保持原有 Rust 公开 API 与 C ABI 导出符号不变（见 `docs/cpp-migration-audit.md` 第 8、11 节）。

## 模块与构建目标

| C++ 目录 | 原 Rust crate | CMake 目标 | 导出入口 |
| --- | --- | --- | --- |
| `common/` | 上收自 Android `cpp/common`（`diting-ffi-core` 公共部分） | `diting_common`（静态库） | 内部公共库：JSON、Unicode、FFI 句柄/ABI 辅助、IP 地址解析、包装编解码（`wrap_codec.hpp`/`wrap_ffi.*`） |
| `kernels/name/` | `diting-name-core` | `diting_name`（静态库） | 包装入口 `diting_cpp_name_call` |
| `kernels/request/` | `diting-request-core` + `diting-go-compat` 子集 | `diting_request_core`（静态库）+ 宿主 `diting_request_core.dll` | 包装入口 `diting_cpp_request_call`；C ABI v1：`diting_request_{abi_version,new,match,close,free_bytes}` |
| `kernels/sniffer/` | `diting-sniffer-core` | `diting_sniffer_core`（静态库）+ 宿主 `diting_sniffer_core.dll` | 包装入口 `diting_cpp_sniffer_call`；C ABI v1：`diting_sniffer_{abi_version,classify,free_bytes}` |
| `kernels/dns_wire/` | `diting-dns-wire` | `diting_dns_wire`（静态库） | 包装入口 `diting_cpp_dns_call` |

- 语言标准：C++23；第三方仅 vendored 的 `nlohmann/json` 3.11.3 与 `doctest` 2.4.11（`cpp/third_party/`，不适用单文件 1000 行限制）。
- `common/unicode_case_tables.inc` 由 `tools/gen_unicode_case.py` 生成，与 Android 侧保持一致。
- 所有 C ABI 边界均为 `noexcept` 并在最外层捕获全部异常；句柄表使用互斥锁保护，对象在锁外析构。
- `kernels/dns_wire/` 的 `NameWriter` 压缩表、`pack_name` 转义、`parse_response` 容错、`patch_response`、EDNS/OPT 与 SVCB 参数解码均按 Rust 参考实现逐字节对齐；`kernels/request/` 保留 Go regexp 兼容子集与规则索引行为；`kernels/sniffer/` 保留 TLS/HTTP 状态机与 C ABI v1 输出格式。
- `diting_engine_cpp` 是供 Rust 包装链接的合并静态库目标（`EXCLUDE_FROM_ALL`），包含 `common`、四个内核与 `wrap_ffi` 层，但不包含会与 Rust 导出符号冲突的 `request/ffi.cpp` 与 `sniffer/ffi.cpp`。

## 薄 Rust 包装

- 新增工作区 crate `diting-cpp-sys`：`build.rs` 调用 CMake 构建 `diting_engine_cpp`（Windows MSVC 自动选择已安装的 Visual Studio 生成器；Android 交叉编译使用 `ANDROID_NDK_HOME`/`ANDROID_NDK_ROOT` 下的 NDK 工具链；也可通过 `DITING_CPP_LIB_DIR` 指向预构建库目录；Android 由宿主构建脚本自行链接 C++ 静态库时设置 `DITING_CPP_SKIP_LINK` 跳过链接参数输出，避免 Rust 静态库重复打包 C++ 目标文件），产物位于 `target/cpp-static-<target>-<profile>/`，不进入 Git。
- 每个内核提供一个统一的泛型 C ABI 入口 `diting_cpp_<kernel>_call(opcode, input, input_len, out, out_len)`：输入/输出为小端二进制编解码（`common/wrap_codec.hpp` 与 `diting-cpp-sys/src/codec.rs` 对齐），有状态对象（`RuleIndex`、`NameWriter`、`MessageBuilder`）以不透明句柄跨边界传递，缓冲区由 C++ 分配、`diting_cpp_free_bytes` 释放。
- `diting-name-core`、`diting-request-core`、`diting-sniffer-core`、`diting-dns-wire` 的 Rust 公开类型、函数签名与模块路径保持不变；`diting-request-core` 与 `diting-sniffer-core` 仍由 Rust 定义并导出原 C ABI 符号（`diting_request_*`、`diting_sniffer_*`），内部转发到 C++；`diting-name-core` 的 `dns_label_class` 为保持 `const fn` 公开 API 保留在 Rust。
- 解析、匹配、索引、编码、压缩等核心逻辑全部位于 C++；Rust 侧仅保留类型定义、数据构造器、简单字段访问器与编解码适配。

## 宿主构建与测试

```powershell
# C++ 直接构建与 doctest
cmake -S cpp -B cpp/build-host -G Ninja -DCMAKE_BUILD_TYPE=Release -DDITING_BUILD_TESTS=ON
cmake --build cpp/build-host
cpp/build-host/diting_cpp_tests.exe      # Linux/macOS: cpp/build-host/diting_cpp_tests

# Rust 工作区测试（build.rs 自动构建 C++ 静态库）
cargo test --workspace
```

当前基线：C++ doctest 143 个用例 / 9,760 个断言全部通过；`cargo test --workspace` 全部通过。

## 差分验证

`cpp/tests/differential_*.py` 用相同 C ABI 符号逐项比较 C++ 实现与 Rust 参考实现（包括完整结构字段，而不仅是最终输出）：

| 脚本 | 覆盖单元 | 基线结果 |
| --- | --- | --- |
| `differential_name.py` | `diting-name-core` | 20,718 / 20,718 identical |
| `differential_request.py` | `diting-request-core` | 9,227 / 9,227 identical |
| `differential_sniffer.py` | `diting-sniffer-core`（C ABI + 完整 `Sniffed` 字段） | 16,354 / 16,354 identical |
| `differential_dns_wire.py` | `diting-dns-wire`（全部公开函数 + `chain.tsv` 语料） | 42,657 / 42,657 identical |

差分脚本依赖仓库外的临时 oracle DLL（默认位于 `~/.capy/work/{name,sniffer,dns}_oracle`，`differential_name.py` 与 `differential_dns_wire.py` 可通过 `DITING_ORACLE_DIR` 指向其它目录）：

- Rust 侧：临时 cdylib crate（路径依赖本仓库对应 Rust crate，导出 `oracle_*` 符号）；
- C++ 侧：`shim.cpp` 以同一组 `oracle_*` 符号包装 `cpp/` 中的 C++ API，用 g++ 静态链接编译为 `*_cpp.dll`。

薄包装完成后已用“依赖包装 crate 重新构建的 Rust oracle DLL”对 C++ shim 重跑全部四组差分，合计 88,956 组全部一致；`differential_request.py` / `differential_sniffer.py` 直接比较包装后的 Rust cdylib 与 C++ 宿主 DLL。这些 oracle 仅用于迁移期验证，不随仓库提交；`cpp/tests/fixtures/` 下的语料（`request/*.tsv`、`sniffer/*.tsv`、`dns_wire/chain.tsv`）随仓库提交，单元测试直接使用。

## 约束

- 单个代码文件不超过 1000 行（第三方 vendored 文件除外）。
- 新增行为需同时补充 doctest 用例与 Rust 测试，并在修改 Rust 对齐逻辑后重跑对应差分脚本。
- 新增/修改 C ABI opcode 时需同步 `cpp/kernels/*/wrap_ffi.cpp` 与对应 `diting-*/src/bridge*.rs`。
- 与 Android 仓库共享的 `cpp/common` 改动需同步到 `C:\Users\leeha\DITING\cpp\common`，避免公共层漂移。
