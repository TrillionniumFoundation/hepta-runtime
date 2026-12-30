# 原生权重编辑的现有事务边界：只读核对

日期：2026-12-30。固定公开研究分支 commit `e071576b70eac253bacc2b8c4d283436280de12e`、tree `18d4b4ce622af7aad46931ead542d0c845c7c026`。这是 runtime_v4 发布对象，不据此假定已经合入 main 或安装到服务。7 个源码/文档文件共 189540 字节，Git blob 身份全部独立复核通过；证据及广告工具合同保存在同目录 `runtime_transaction_readonly`。

## 已有能力

当前 `h_hia_adopt` 合同已要求服务自己的证据、当前授权与精确 expected generation/epoch；`h_hia_rollback` 同样检查版本、兼容状态与授权。未知结果必须观察原请求，不能换 key 重开；进行中的代码保持租约。文件 digest 与客户端断言都不是 authority。

固定源码 `src/mcp/hia_provider.rs` 检查结果 predecessor 等于请求 expected_current，epoch 恰好加一；adopt 分配新 generation，rollback 则恢复所选 retained generation。因此**现有 rollback 可恢复较小 generation，防 ABA 依赖递增 epoch**。不能建议把两者都回退，也不能无证据替换既有版本语义。[源码](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e071576b70eac253bacc2b8c4d283436280de12e/src/mcp/hia_provider.rs)

`weight_artifact.rs` 已从受限 descriptor 流式读取完整源文件、检查完整身份，把独立 `model.safetensors` 与 manifest 同步后，通过 `renameat2(RENAME_NOREPLACE)` 一起发布并同步目录。restore 创建另一工件、验证完整原字节，不覆盖原件。receipt 明确 `production_eligible=false`、`behavior_evaluated=false`。[源码](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e071576b70eac253bacc2b8c4d283436280de12e/src/mcp/weight_artifact.rs)

`weight_guard_journal.rs` 已有 intent、candidate、first_failure、completion 持久化记录；同请求恢复重新验证完整 guard 语义，原中断路径强制恢复并报告拒绝。因此不能继续只凭较旧 guard 文档中“没有 durable evaluation journal”的段落宣称源码没有此能力。[源码](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e071576b70eac253bacc2b8c4d283436280de12e/src/mcp/weight_guard_journal.rs)

这些是源码/广告合同事实，不等于本轮完成了 owner 部署资格或生产执行。本轮已实际执行的 MCP 是同一 ELF 的 baseline/candidate admit/evaluate，`adopted=false`。

## 仍需连接的最小边界

本轮 scalar/bulk/sparse 固定资格证明各自输入合同内的参数操作；bulk bridge 对四个 CURRENT 产生并验证了 12 个完整 decoder W/b 候选文件。这些文件并未因此成为整个模型及状态的已激活版本。

最小有用增量是**现有 owner 的全模型快照绑定适配器及离线事务资格夹具**，而非另一套 hash-based adopt API。它应把同一 snapshot manifest 绑定到全部参数 shard、架构/config、normalizer、dtype/布局、共享 tensor alias、模型 baseline generation/epoch、终值 evaluator、输入/目标/费用/概率/风险参数、实际 kernel 身份、完整候选字节与质量结果。

复用既有不可变发布、请求日志、当前授权及 CAS。所有 block 先在隔离目标中完成，通过最终加载和必要 dtype cast 的有限性检查后才提交一个完整 manifest，不逐 block 切换活动模型。失败仅丢弃候选并保留证据；真正已激活后的回滚仍由同 owner 检查当前版本及状态兼容性。恢复工件存在不能替代生产槽回滚。

First-Passage/Reset、Belief 等状态需要明确切换语义：进行中 episode 持旧 snapshot 租约完成，或在允许边界执行已验证 reset/migration。恢复参数不能倒转已发生交易、I/O、优化器或环境状态。

## 版本资格注意

固定公开 `F64_ARTIFACT_PATCH.md` 声明单 tensor 原字替换支持 F64；本次会话广告的 `h_weight_artifact_patch` 描述仍只列 F32/F16/BF16。没有调用工具去猜测实际支持，所以当前安装服务的 F64 合同资格仍未确认。[文档](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e071576b70eac253bacc2b8c4d283436280de12e/docs/weight-runtime/F64_ARTIFACT_PATCH.md)

现有 HIA generation 是代码槽版本；模型 checkpoint generation 来自模型 owner。需要明确适配并验证，才能把新的 NDU 判据连接到模型事务。本轮未证明两个版本系统已经是同一个原子事务。

## 有限资格建议

在合成的两 tensor/多 block 快照中固定验证：完整成功；各阶段注入失败；非法 dtype 值；缺失 shard；旧 epoch 与 ABA；同 key 同请求及异请求；CAS 后回执丢失并观察原请求；旧租约；兼容及不兼容 rollback。只使用任务拥有的存储，检查完整旧模型保持不变，并区别“候选丢弃”“离线字节恢复”“活动槽回滚”。

以上是建议，未实现、未运行。根据主代理后续安排，本子任务已转为独审具体 `ndu_y128_order`，本文件保留必要边界，不另行启动事务实现或资源任务。
