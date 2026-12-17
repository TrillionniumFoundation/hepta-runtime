# P1 SSH initial-terminal：源码恢复与独立局部资格

当前状态：**756 文件的明确编译输入子集已恢复并完成首次格式化；尚未编译，也尚未运行 23 项 Rust 测试。** 原 ai395 完整 CI 的失败没有改写为通过。这里不包含任何新的模型训练、模型质量评测、生产服务安装或权重采用。

## 1. 实际已完成的步骤

原 Runtime `c6e41dde28bf828823ee10dca7d09a13af836209` / tree `b2f74989afa59b530c616415ab2c0ccdb759f019` 的完整 CI 原件从 HeptaTrader 研究分支恢复。`CI_ORIGINALS.zip` 的 SHA256 为 `1bc970312b4628101a38cf55a033e071f274b5992fd1c149fedab2a590097b20`，4,896,721 字节；它有 846 个成员，其中 749 个是 `source/` 输入。原完整树有 12,085 文件，二者不是同一个源域。[原包核验](archive_verification.json)

第一轮 pocket4 全树获取在 Git pack 传输末段遇到 curl 56 / connection reset / early EOF，217.776 秒后 exit 2，全部后代回收；没有进入格式化或编译。原结果 SHA256 为 `1786ef6c8f03314b500c751ce51eeadac932df23a562b4a99a7c2a6035dceeb0`。保留原请求、失败原件与终态，不把该失败计作通过。

随后复用原 ZIP，并从**同一个 c6 revision**补齐两个自动 example、两个 integration-test Python include 和声明的 README。749 + 5 = 754 个原输入均逐 SHA256 和 Git blob 对照原全树 manifest；完整保留 530/530 个 `src/` 文件、原 Cargo.toml、Cargo.lock、rustfmt 配置及 vendor/ruzstd。225 个字面 include 宏引用均有对应输入；这项字面扫描不是 Rust AST/cfg 的形式证明，真实编译仍是后续门。

原 `cargo metadata --no-deps --format-version=1 --locked --offline --all-features` 实际 exit 0。准备器最初漏计已经包含在原 530 文件中的自动二进制 `src/bin/hepta-effect-ownerctl.rs`，把目标路径数错写为 19；守卫在格式化前停止，完整 owner exit 2 / 1.027 秒 / 全部回收。原 metadata 没有重跑，原失败 SHA256 `7fc2ed6b5c52966f8fca4aa58da89a0190e4fc1524e222b5afcd4821e0e5172f` 保留。按完整原 manifest 修正枚举后，实际 Cargo 图为 **20 个目标**，均保留。

唯一一次 `cargo fmt --all` exit 0，命令墙时 2.109 秒；整个 continuation 2.449 秒、exit 0、全部后代回收。格式化只改变预先批准的三个候选文件，其余输入逐字不变。最终 754 个原输入加两个新增 helper/test 文件，共 **756 文件、17,416,700 字节**。[原格式化结果](format_result/RESULTS.json) · [完成记录](format_result/COMPLETE.json) · [完整候选输入清单](format_result/FORMATTED_SOURCE_MANIFEST.json) · [754 原输入及原 Git blob](format_result/ORIGINAL_INPUT_SUBSET.json)

## 2. 格式化后的候选

候选来自 HeptaTrader `de3803536e112ebd4c6a7f567db6a0ed5c64c26e` 下已准备、尚未执行的 `native_ssh_initial_terminal_5177_v1`，没有平行重写修复。源级边界见 [STATIC_REVIEW.md](STATIC_REVIEW.md)。

| 文件 | 字节数 | SHA256 |
|---|---:|---|
| `ssh_observation_pool.rs` | 58,655 | `87e0dc36154b3ed2dd4320421dfdd0aeaf5da7df01fd91ae3997fb7f009b7287` |
| `ssh_observation_initial_terminal.rs` | 2,653 | `e66e46d884a5a555dea2fd75ee864596aca6c9dcd35daf6a8135d42cd91666f9` |
| `ssh_observation_initial_terminal_tests.rs` | 10,741 | `147e074cbb024a526b135586f2f3a242dfc985aa14fdbec2058ba05a24a14ba9` |

文件保存在 `format_result/formatted/src/mcp/runtime/`。三份本地文件均重新核对完整字节/SHA/Git blob，且末尾各恰好一个 LF。格式化差异包含换行、可选末尾逗号与两个 `use` 的排序；不能说成仅删除空白。已逐项阅读差异，没有修改参数、条件、期限、调用顺序或测试断言。[精确接收核验](formatted_intake.json) · [完整格式化差异](UNFORMATTED_TO_FORMATTED.patch)

## 3. 后续 23 项的独立合同

活动 owner 是 [archive_target23_owner.py](archive_target23_owner.py)，冻结输入是 [CONFIG.json](CONFIG.json)。`target23_owner.py` 是之前全树方案的**未执行原型**，只用于保留其 16 项本地 guard 检查来源，不能当作 Rust 资格结果。

`pocket4-j1-memory6GiB-target23-v1` 是新的资源和输入范围：

- 1 CPU / `CARGO_BUILD_JOBS=1` / 实际 cgroup `MemoryMax=6 GiB`；源码的 Cargo profile、debug、opt-level、codegen-units 与 feature 不变，`CARGO_INCREMENTAL=0` 沿用原合同。
- 开始及每条命令之前，实际 `MemAvailable ≥8 GiB`；执行中每秒检查至少 2 GiB 可用余量。OOM、资源下降、时限、源身份或命令失败都停止，不自动放宽或重跑。
- 开始至少 16 GiB 可用盘、逐命令至少 4 GiB、运行中至少 2 GiB。owner 6600 秒、外层 H 6720 秒；保留原进程回收和日志上限。
- 原样执行 `cargo fmt --all -- --check`、`cargo check --locked --all-targets --all-features`、`cargo test --locked --all-features --lib --no-run --message-format=json-render-diagnostics`。
- 必须得到本次新生成的唯一 libtest ELF。完整 inventory 无重复，13 个新控制、9 个原 postspawn 控制、1 个原父测试各存在一次。总 library 测试数记录实际值，不猜测固定数量。
- 23 条目标分别以 `--exact ... --nocapture --test-threads=1` 各执行一次，要求实际 `1 passed / 0 ignored`。原父测试的 44 个子 fixture、顺序、45 秒单项期限、断言都不改；父测试若提前失败，不能声称 44 项已全部执行。
- 源文件、原 subset、完整 c6 provenance manifest、原 ZIP、工具链、控制文件、最终新 ELF 和所有输入 SHA 逐层绑定；每条命令前后核对全部候选输入。snapshot 明确拒绝伪装成 Git checkout。host 私有目录与前后 hash 检查不声称抵抗恶意同 UID 写入者的 OS 沙箱。

准备阶段的 Cargo metadata 缓存只在独立 `metadata_target`；资格要求 `source/target` 原本不存在，不借用此前 ELF。先由根代理发布已审格式化源码和 owner，记录实际 publication commit，再产生 SEAL 并派发。当前没有该资格的启动或通过记录。

## 4. 本地 guard 证据的准确范围

[owner_guard_checks.json](owner_guard_checks.json) 的 16 个轻量检查通过，0.297 秒，仅覆盖 parser/cgroup 夹具与临时文件拒绝边界，不是实际 Rust 或资源分配验证。

子集源守卫改动后，只新增运行了 9 个必要的真实临时文件检查，0.042 秒，包括字节变更、缺失/额外输入、hard link、中间目录 symlink、Cargo target symlink、执行位变化以及 Git checkout 误声明拒绝。[archive_owner_guard_checks.json](archive_owner_guard_checks.json) 逐字证明 inventory/cgroup 三个 helper 与前版相同，沿用其原证据而未重跑这些 helper。

## 5. 未闭合项

当前 23 项尚未运行；没有把格式化、metadata、源码恢复或 host guard 检查写成编译/行为通过。原 ai395 19 门完整 CI 是另一项：已完成原门 1–6，原门 7 为 2880 pass / 1 fail / 46 skipped，后续 8–19 未执行。pocket4/ROG 的标准路径和原 CI 工具目录映射未发现所需 nextest 0.9.137，不能据此断言全机没有该工具，也不能跳过原门。

本目录不更新生产源码、服务或 Git ref，不授予模型质量/NDU 收益结论，不代表完整主线、合并后代码、不同平台或原环境已经取得资格。
