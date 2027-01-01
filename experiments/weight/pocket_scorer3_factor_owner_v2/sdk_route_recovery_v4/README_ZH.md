# Pocket scorer3：真实 SDK 资格、原生参数事务与精确回滚

本目录保全一次明确限定的研究结果：在任务私有的普通 HIA SDK 实例中，两个预先保存的 scorer3 A 候选完成了真实原生参数页修改、原父模型预算检查、负决策及精确逆向恢复。两个候选都改变了 768 个 F32 字；没有重新选参、训练、forward、读取新的 holdout/WATCH，或生产采用。

## 已完成的行为与证据

| 阶段 | 实际工作 | 结果 |
|---|---|---|
| v3 metadata | 构造原 SDK，验证源码、资源、环境 | 成功；目标编译/VM/native/lease 为 0 |
| v3 qualification | 第一 page 的 emit 和 encoding 已返回；evaluate 只有 intent | CPU soft45s 导致 worker SIGXCPU；失败保留，历史 VM/native 完成数未知 |
| v3 只读诊断 | 原文件复制、私有副本 SQLite 查询、当时进程状态读取 | 原数据库和 sidecar 字节前后不变；没有重放或退休原 running 请求 |
| v4 metadata | 新任务根，原 SDK、源和预算不变 | 成功；资格物化器再次核对绑定的实际 metadata |
| v4 code qualification | 4 编译入口，其中 2 emit、2 encoding 再编译；4 VM 案例；4 native；2 acquire/2 release | 两个固定代码 subject 通过，同一 artifact 作 baseline/candidate |
| v4 transactions | 4 native page、6 native transition、2 原父模型 norm；2 新 lease 均释放 | 两个完整 adapter 和私有预算 receiver 均精确恢复 |

成功的新 v4 阶段合计 **14 次目标 native、4 个 VM 参考案例、4 个编译入口、2 次原 norm**。14 不是所有历史工作的总数，不能用它覆盖 v3 未完成 evaluate 的未知成本。

metadata 构造器仍会解析、验证并汇编自身的 discovery 示例；表中的 0 不表示所有 HIA 解析/验证工作为 0。

原生入口使用固定 Hepta commit `329f2fa161091262ae6f24bff91256a66047e4f5` 的普通 SDK、真实 store/SQL、真实 acquire/invoke/release。八个选择器实际为 None；没有清空或修改 installed profile 来取得权限。这里的私有实例资格不代表旧 installed v9 UNKNOWN 作业已恢复或具备了新资格。

## 两个保存候选的实际结果

唯一可变张量是 `model.scorer.3.A`，形状 1×768、3072 B；B 与其余四个因子、header 和 A 跨度外的所有字节固定。完整 adapter 为 9988 B。预算继续锚定**原 parent 的有效完整 F32 矩阵**，不是 child 或 LoRA factor 范数。

| 保存候选 | 实际改变 F32 字 | scorer.3 相对 L2 | 全局相对 L2 | 原预算 | 结果 |
|---|---:|---:|---:|---|---|
| DIRECT_RIDGE | 768 | 0.004999998201629451 | 0.00033338523548754245 | 逐层 ≤0.005，全局 ≤0.0025 | 通过并恢复 |
| BP_FIXED_BRIER | 768 | 0.004999890526722475 | 0.0003333845065322522 | 相同原预算 | 通过并恢复 |

这些数值是原有限精度 CPU 函数保存的输出。本目录没有重新计算范数，也没有把该通过结果升级为任意输入上的实数范数或厂商内核全域证明。

每个候选的真实原生返回顺序为 `[0,1,5,0,6]`：page stage、进入待质量决策状态、负决策、page inverse、terminal observation。stage 的 active parent 保持不变；最终 head 为 generation 0、epoch 2、ready、reservation null。新 page/transition lease 与先前已释放的资格 lease ID 不同，绑定相同的已资格 artifact，最终都已释放。

两份完整候选 artifact 的 SHA 分别为：

- DIRECT：`02c7c02a25a8326ebc491ac0e3d96f202359c561bee89feec25ad152e4132d86`。
- BP：`9b2b4be00825c0767f614de6eb310839bd8605f10d63eeb6309b119152f40ceb`。

两者最终完整恢复为 child 的原字：
`94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。
3072 B 的 A 逆向输出均恢复为
`0fd9497da3a574aad9b97d5527487f9d9a07f4339433961c24cff033657bd595`。

固定 negative policy 名为 `NATIVE_BYTE_QUALIFICATION_ALWAYS_RESTORE`。因此两次 `quality_rejected_rolled_back` 是预定的回滚资格路径，并不表示观察到了模型质量变差。预算通过也不授予正向采用。

## 原生与模型执行的边界

参数页确实由 HIA 原生程序消费实际保存的 F32 字并返回修改后的字节；不是把 Python 的 copy 演示称作原生实现。调用使用 child-owned borrowed byte buffers，完整候选/恢复 artifact 由保存的实际输出绑定。

原预算计算仍是原始 `TradingDecisionCell.norm_report` 在私有 CPU receiver 上执行。它不是 HIA 原生范数，也不是线上模型指针修改。本轮没有新的 scorer 输出、ACTION/NDU/Continuation Q/Call-Put 价值计算、训练收益、模型准确率或金融收益证据；不会由两个预算通过的候选推断直接编辑胜过训练。未来正向采用仍须独立质量目标、环境/输入身份和准入。

## 失败保留与 v4 的最小修复

v3 原资格的 journal 有 25 事件：12 个完整 intent/return 对，最后为未返回的 `hia_evaluate`。只读诊断看到该 request 仍为 running、response null，执行预算 owner null、used_native_ns 为 `0`，没有 adoption/slot/version/lease；当时可读的进程记录中未观察到匹配 runner（8 项 cmdline 不可读）。源码顺序和当前状态不能把历史 VM/native 工作自动改写为 0，也不能代替原调用的历史终态。

v4 只把全局 Python profile 回调中的函数名筛选提前：非 `_compile` 和 `run_native_batch` 的 Python call 在构造 Path 前返回；两个目标分支和计数门原字不变。源码 diff 与独立源审保留在目录内。仍使用原资格 CPU45s、成功wall60s预算，没有因超时抬高门槛。v4 成功不重放或退休 v3 的原身份。

资格 worker/outer 保存的前 fsync 时间分别为 10.902629533s / 10.968688452s；事务分别为 5.423693197s / 5.795351795s。它们是嵌套、重叠的前缀，不应相加或称为独立测得的完整端到端时间。成功另有真实 provider exit0 和最终 fsync/deadline 检查。

## 如何核查

- [v3 失败与 journal 投影](history_v3/qualification_failed/FAILURE_PUBLIC_PROJECTION.json)。
- [v3 只读诊断投影](history_v3/qualification_failed/DIAGNOSTIC_PUBLIC_PROJECTION.json)。
- [v4 源码冻结](current_v4/source/SOURCE_FREEZE.json) 与 [独立源审](current_v4/source_review/INDEPENDENT_SOURCE_REVIEW.json)。
- [代码资格投影](current_v4/qualification_actual/QUALIFICATION_PUBLIC_PROJECTION.v2.json) 与 [独立实际资格审查](current_v4/qualification_actual/CODE_QUALIFICATION_INDEPENDENT_REVIEW.json)。
- [事务详细安全投影](current_v4/transactions_actual/TRANSACTIONS_PUBLIC_PROJECTION.json) 与 [独立实际事务审查](current_v4/transactions_actual/independent_review/ACTUAL_TRANSACTIONS_INDEPENDENT_REVIEW.json)。
- `PUBLICATION_MANIFEST.json` 给出所有公开文件的字节长度、SHA、Git blob 与原字/投影分类。

原 SDK RESULT、journal、SQL 和能力 URI 留在私有证据中。公开投影均明确标为新文，不冒充原运行字节；原私有字节的 SHA 保留。独审的证据层级也原字保留：它实读结果/外层与原源，核对嵌套 receipt、hash、计数和状态；没有另行取得完整 measurement/native artifact body 或 SQL 快照，也没有重跑 kernel、模型或范数。v4 metadata 此公开汇总采用 Root 的实际观察和后续物化器成功校验链，未把本汇总作者未读的 metadata 原文称为其已独立取得。

本目录是只读研究保全。历史配置/请求不是重试指令；所有旧成功、失败和 UNKNOWN 身份保持，生产采用仍为 0。
