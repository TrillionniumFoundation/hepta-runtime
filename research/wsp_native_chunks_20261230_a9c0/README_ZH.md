# HIA F32/F64 候选物化 wrapper v2：修复与恢复证据

本包修复两项独立审阅发现的 wrapper 缺口。HIA 算法和 ELF 身份没有改变；当前源码、依赖 manifest 和两份 ELF 的 SHA-256 均匹配环境重连前记录。这里没有训练、真实模型前向或生产发布。

## 修复

1. `replace_tensor` 入口统一要求 context 已打开；未打开和已关闭 context 的空/非空调用均拒绝。已打开 context 的空 tensor 调用一次已有合法的原生空 chunk，取得真实 native 收据，不再通过 host 空循环返回。
2. `RUNTIME_DEPENDENCIES.v2.json` 固定 runner 和三个实际 helper：`hia_agent_runner.py`、`hia_program_selfhost.py`、`native_mapping_identity.py`、`hia_agent_buffers.py`。`runtime_identity.py` 固定 manifest 摘要，导入前验证源码，导入后验证实际路径及源码摘要。不同 compiler root 的缓存 import 被拒绝。

每个 v2 chunk 收据记录 `native_call: true`、runtime dependency manifest 摘要、原始/预期/替换字摘要、ELF 摘要、逻辑范围和 ABI/Core 状态。原本完整 owner/canary 检查和先验证后复制行为保持。

依赖边界限于上述四个模块，**不是整个 Python、libc、kernel、硬件或所有传递导入的闭包**；不能防御恶意 Python 宿主或运行中任意 monkey patch。本组件仍仅返回独立候选 bytes，整体 checkpoint 身份、质量门、跨 tensor 原子发布、generation/CAS 和回滚属于调用方。

## 本包的新执行结果

`regression_recovery_v2_r1` 是环境重连后独立编号的新回归，固定协议后实际执行，状态 **PASS**，共 **12 次实际 native 调用**，F64/F32 各 6 次。

| 检查 | F64 | F32 |
| --- | --- | --- |
| 未 open 的空/非空拒绝 | 通过，0 native | 通过，0 native |
| 已 close 的空/非空拒绝 | 通过，0 native | 通过，0 native |
| open 空 tensor | 1 次 native，成功收据 | 1 次 native，成功收据 |
| 非空两块物化 | 8,201 字，逐位等于 replacement | 16,393 字，逐位等于 replacement |
| 第二块末字 old mismatch | 状态 4，无完整 tensor 返回 | 状态 4，无完整 tensor 返回 |
| 拒绝后同 context 恢复 | 成功 | 成功 |
| 四个依赖分别改动 | 四次导入前拒绝，0 native | 四次导入前拒绝，0 native |
| 相同源码但缓存 import 来自其它 root | 导入后拒绝，0 native | 导入后拒绝，0 native |

另有一次实际修改 manifest 文件的拒绝检查，0 native。两块物化使用确定性的合成有限字节，`source=0.25`，`replacement[i]=((i % 29)-14)/16`；输出原字节保存在各 `*_multiblock_actual.bin`。这验证真实机器码的非空复制路径，不是模型收益实验。

完整新命令、stdout/stderr 摘要在 `RECOVERY_REGRESSION_COMMAND_RECEIPT.json`，逐调用收据在 `regression_recovery_v2_r1/RESULT.json`。未重跑既有 168 例 Core 资格，也未把新 12 例声称为全输入机器码证明。

## 环境重连与历史证据

第一轮 v2 代码与 12-call 定向回归完成后，执行环境断连。重连时 `/tmp`、`/dev/shm` 的本轮目录及原工作 cwd 均已不可见；此前最后写 diff/总 manifest 的命令没有成功。

本包在持久工作路径中重新建立。v1 两份 wrapper、v2 两份 wrapper、runtime identity 代码、manifest、两份 HIA 源码均从本线程已存在的原始工具文本恢复，并与重连前记录的 SHA-256 精确一致。架构 agent 用保留编译器重新编译两份 ELF，输出也与原 SHA-256 精确一致；新编译回执与原构建回执严格区分。

**原 168 例完整 owner 归档、旧完整资格/adapter 结果和第一轮 v2 完整 RESULT 文件没有被恢复。** 其此前摘要与审阅结论只作为历史工具观测保存于 `RECOVERY_PROVENANCE.json`，没有伪造旧原始文件，也没有把本次重新执行记成旧执行。`history_v1` 保留的是已按原 SHA 恢复的两个旧 wrapper，供精确 diff。

## 文件

- `native_chunks.py` / `native_f32_chunks.py`：修复后的 wrapper；
- `runtime_identity.py` / `RUNTIME_DEPENDENCIES.v2.json`：实际依赖身份检查；
- `WRAPPER_V2.patch`：旧 wrapper 至 v2 的差异及新文件；
- `wsp_f*_replace_chunk_v1.hepta`、`build_v1`、`build_f32_v2`：原身份源码和确定性重建工件；
- `RECOVERY_NATIVE_BUILD.json` 及两个 `RECOVERY_BUILD_RECEIPT.json`：新重编译证据；
- `verify_v2_recovery.py`、`regression_recovery_v2_r1`：新定向回归源、协议、输出及收据；
- `RECOVERY_PROVENANCE.json`：恢复范围与历史原始文件缺失说明；
- `MANIFEST.json`：本恢复包各文件的长度及 SHA-256。

默认 compiler root 为 `/workspace/scratch/131612d1dcfb/language`；移到其它机器时，需要传入含相同固定源码身份的完整 compiler root。建议使用新 Python 进程导入，以避免已缓存的不同 root 模块；错误来源会按设计拒绝。
