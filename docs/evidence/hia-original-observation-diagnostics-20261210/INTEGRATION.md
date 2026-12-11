# 原作业观察诊断：PR #441 之上的集成证据

本文件是外层集成说明。原 33 份 agent 证据及原 `manifest.json` 保持逐字节不变；其中的原基线、测试提交、原始路径、时间和日志没有改写成当前集成提交。

## 提交与 tree 身份

| 层级 | Commit | Tree / 关系 |
| --- | --- | --- |
| 原 agent 基线 | `4cecfc3a5d3e1ab227b663751a3057ee30cdd10a` | 原 Rust 定向验证的起点 |
| 原 agent 测试提交 | `7abf6b9a4a8cd253d0de2f10451c070feb1ff776` | 原 `validation-summary.json` 与 33 份证据绑定此提交 |
| 本地 catalog 修复父提交 | `5d9285e0b18345912f4da77254ad9ff1aa860d26` | tree 为 `b3fc6c0e60c076f715f76e1fcd34f4c630327696` |
| 公开 PR #441 head | `7f89155adb92a87af0d1c24627cdc51f0a4f47f7` | 与上述本地父提交具有相同 tree `b3fc6c0e60c076f715f76e1fcd34f4c630327696`；不宣称 commit ID 相同 |
| 本地集成 source 提交 | `cc0feed588eaa43a38851316b52b8a9096e2621e` | tree 为 `9ed9cf66a7e751a4372bd7d8f33bacfe0f43b565`；在 catalog 修复父提交之上集成诊断修复 |

公开父提交身份由本轮集成记录提供。此步骤核对本地父提交的 tree 身份，没有远端发布动作。后续通过 GitHub API 以公开 PR #441 head 为父创建提交时，commit ID 可以与本地提交不同；源内容应保持对应 tree 身份。

## 验证范围与证据归属

原 agent 在 Rust 1.95.0 下执行了 **9 项不同的普通单元测试**，分别使用 `--no-default-features` 和 `--all-features`。每组 9 项通过，合计 **18 次执行**，不是 18 项不同测试。原格式检查也通过。准确命令、构建设置、结果、源文件 hash 和日志仍位于原证据文件中。

`integration.json` 记录了集成后的四个 Rust 文件与原测试提交 `7abf6b9a4a8cd253d0de2f10451c070feb1ff776` 逐字节相同：

- `src/mcp/runtime/jobs.rs`
- `src/mcp/runtime/jobs_tests.rs`
- `src/mcp/hia_provider.rs`
- `src/mcp/hia_provider_tests.rs`

该文件身份检查使原测试证据的范围清晰可追溯；它不表示本轮重新运行了 Rust 测试，也不将原证据改写成集成提交的完整 CI 资格。HIA 集成文档保留了 PR #441 的 catalog/onboarding 修复及本次诊断说明，不能据此声称原五个修改文件全部与原 agent 提交相同。

root 已在集成候选上运行 **11 项 catalog 单元测试**，0 failures、0 errors、0 ignored，unittest 记录时间 **0.274 秒**；这些结果由 `integration.json` 单独记录。本轮证据封装没有重跑任何测试。

## 行为与未闭合的现场原因

修复保留原 job 的 `UNKNOWN`、原请求身份、幂等键、观察/重试规则、授权、清理与终态证明要求。新增投影只保留仍存在的 typed source error 的固定分类；HIA 使用已有 `error.message` 承载分类，冻结 catalog contract 没有增加字段。

原 x230 读取事件中的 Python `FileNotFoundError` 已在 helper 返回边界转换为无原异常类型的文本，因此仍应为 **`unclassified`**。没有通过匹配 stderr 或错误字符串推断远端 job 目录缺失。`remote_directory_state=unconfirmed` 保留原现场原因未确认的边界；此证据不是原作业已经恢复、完成、取消或未执行的证明。

没有重新观察、恢复或重放原 live unknown job，没有新增 runtime workload，没有 native ELF 诊断，没有私有配置或凭据探测，也没有部署。完整 CI、完整 nextest 矩阵、release build 和部署资格均未由本证据建立。

## 文件完整性与发布准备

- 原 `manifest.json` SHA-256 为 `893719449a8c97c8b43c156c05011a1b91598cfc8cb9d60c37347fcaecc8bcaf`，仍只覆盖原 32 个其他证据文件；原 manifest 自身计入原 33 份证据。
- `integration.json` 是 root 提供的外层集成记录，没有被本轮修改。
- 本轮只新增本文件与 `SHA256SUMS`。`SHA256SUMS` 覆盖此目录中除自身以外的全部文件，包括原 manifest、原 33 份证据、`integration.json` 和本说明；路径相对此目录。
- 证据提交完成后，独立发布元数据 JSON 将记录精确父提交/tree、source 本地提交/tree、最终本地提交/tree，以及相对本地 catalog 修复父提交的全部 source/evidence 文件字节数和 Git blob/SHA-256。

此步骤仅准备本地证据提交和发布元数据，没有执行远端发布。
