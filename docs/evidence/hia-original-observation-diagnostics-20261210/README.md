# 原作业观察的稳定诊断投影修复

## 范围

独立 worktree：`/workspace/scratch/aafc30a1b256/hepta-runtime-observation-diagnostics`。
基线：`4cecfc3a5d3e1ab227b663751a3057ee30cdd10a`。
本地提交：`7abf6b9a4a8cd253d0de2f10451c070feb1ff776`，未 push。
本目录保存该基线上的最小只读诊断修复、定向验证和工具链来源；不代表已部署到原 x230 主机。

原 Python helper 的非零退出在 `ssh::decode_python_json` 中已转成没有原异常类型的 anyhow 文本。当前原作业的 FileNotFoundError 案例仍应归为 `unclassified`，不能从字符串推断 remote job directory missing。没有匹配 stderr，没有新建、重启或恢复那个原作业。

## 变化

- `jobs.rs`：在原 status 读取失败时保留非权威 UNKNOWN，并附加版本化 `observation_diagnostic.source_error_kind`。分类只来自仍存在的 typed source chain，固定集合为 `deadline_elapsed`, `io_not_found`, `io_permission_denied`, `io_timed_out`, `io_other`, `unclassified`。
- `hia_provider.rs`：只将已知 schema 和闭合枚举标签放入现有 UNKNOWN 的 error.message；同时显示 `remote_directory_state=unconfirmed`。不增加 HIA catalog 字段。
- 普通内存单元测试：验证 typed source、无类型 helper 文本、计时器超时、成功状态保持、锁持有规则、原 operation/UNKNOWN/schema 保持，以及不传播 source/context/stderr。
- HIA 集成文档：明确这个分类表示观察器 source error，不能证明远端目录不存在或 worker 已终止。

请求 key/profile/digest、原 host/job binding、原 UNKNOWN 条件、launch/retry、授权、清理、terminal proof 等判定代码保持原逻辑。Cargo.toml、Cargo.lock、冻结 catalog 及其部署 contract 的字节一致性见 `unchanged-contract-and-dependencies.json`。

## 验证记录

已完成：Rust 1.95.0 的 `cargo fmt --all -- --check` 通过；`--no-default-features` 的 9 项定向普通单元测试全部通过。`--all-features` 同组 9 项也全部通过。合计 18 次测试执行，零失败、零 ignored；完整汇总见 `validation-summary.json`。

全部定向验证已结束，准确命令、结果和原始日志均保留。首次定向 Rust build 使用官方 Rust 1.95.0、任务临时 CARGO_HOME/TARGET、2 个 build jobs、test debug 信息关闭。依赖版本及业务逻辑不变。`toolchain-installation.json` 记录官方 manifest/包 SHA-256。

所有测试只选择不启动 workload 的 Rust 内存/计时器单元；没有执行 live unknown job，没有 native ELF 诊断，没有读取远端私有配置或凭据。仓库完整 CI 和生产部署仍是独立资格。

## 剩余边界

此补丁闭合的是 source error kind 被完全丢弃的诊断投影缺口；它不恢复此前已经丢失的远端 Python 异常类型。要可靠区分原远端目录缺失与其它远端状态读取错误，仍需原 job 的受支持现场元数据或另行审阅的结构化 remote helper 诊断协议。当前原作业根因与终态均未确认。

## 交付文件

`patch.diff` 为精确 base→head diff；`changed-source-pins.json` 和 `source-locations.json` 绑定实际提交中的修改文件与关键符号；`candidate-commit.json` 记录本地分支身份；`validation-summary.json` 汇总 18 次通过和未执行的完整 CI/部署边界；`manifest.json` 对本目录其余全部文件给出字节数和 SHA-256。
