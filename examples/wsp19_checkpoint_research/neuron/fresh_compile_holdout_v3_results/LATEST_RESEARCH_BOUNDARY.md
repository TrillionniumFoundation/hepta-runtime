# 最新研究代码与历史 fit53 权重的证据边界

本轮根审计最后观察到的 `hepta-private-ci/main` 为 `b49ecb2b7b88c95a855572b815bc514ac8413ca2`。相对此前审阅的 `e76b324a27d8fdb4a3aeddbf2794123c860c48d5`，新增两次提交只修改 `hepta-matrixd` 的 real-synapse process diagnostics 测试夹具和 e2e 调用。该变化不能证明出现了新的 Neuron 训练 checkpoint。来源为研究总包 [REPOSITORY_FRESHNESS.json](../../reference/REPOSITORY_FRESHNESS.json)，其 scope 明确是 freshness audit，没有改变数值实验输入。

## 本轮实际读取的近期实现与研究

| 实现或资格文档 | 已有进展 | 必须保留的限制 |
|---|---|---|
| `qualification/wsp_mechanism_edit_20261208/native_compiler_validation/README.md`；`codex-rs/hepta-neuron/src/weight_edit.rs` | source-bound frozen-feature affine 编译器，组合 Continuation-Q / endpoint-Belief 约束、输出保留和参数预算；最终四个 binary 的 205/205 tests | 文档记载的 FMA 差异已修复，205 是修后结果；测试通过不是 checkpoint quality 或全 workspace CI 证明 |
| `qualification/wsp_exact_policy_guard_20261202/README.md` | 使用基线 continuation value、非负边权与边费的精确有限 DAG 改进门，逐状态归纳证明及 root gain identity | 保证依赖供应的 law、终端值与费用；该模块不修改 checkpoint、不赋予生产采用权限 |
| `qualification/wsp_analytic_belief_program_20261201/native_belief.rs` | supplied-law interval forecast 与保持置信幅度的终端置换 | supplied law 不等于未知真实 law；解析替换或置换不能自动算成当前网络权重修复 |
| `qualification/wsp_homogeneous_belief_circuit_20261201/src/lib.rs` | two-mass homogeneous affine/ReLU circuit 原型 | 文件明确不读 checkpoint、不是当前 Hepta runtime profile；不能称 85→48→4 真实网络的通用联合 state/Belief/reset 修复已完成 |
| `codex-rs/hepta-neuron/src/hcsn_qvi.rs` | 固定 166 参数、8 cells、40 active、8 age 的 CPU QVI inference profile | 是另一架构和 schema；声明研究范围，不等于 fit53 新训练快照或生产激活 |
| `codex-rs/hepta-neuron/src/hcsn_pen_phase.rs` | 24-cell 原始八点 PenDigits phase reader，计算 reset 后 threshold-crossing count | 是不同 profile；源码提示 scalar float32 与 ATen 在 class tie 附近可不同 |

这些源文件和资格文档是本轮真实读到的机制证据；固定主线目录为 [b49ecb2b7b88c95a855572b815bc514ac8413ca2](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/b49ecb2b7b88c95a855572b815bc514ac8413ca2)。它们说明近期工作已从算子推导推进到数值契约、源绑定、约束编译和有限策略证明，同时也明确留下 law、状态支持和 runtime authority 的边界。不能把“最新版代码包含这些能力”换成“最新版权重已在端到端任务中获益”。

其中 actual fit53 的历史 FMA 失败尤其相关：编译器 fused multiply-add 与 owner 的 separate products / left-to-right sum 曾使 32 个保护 Q words 变化，失败候选被拒绝。现有 V1 已修为逐项 binary64 products、左到右求和及最终 bias；这不是本轮新发现的待修 blocker。本轮云端又实际观察到原 QP 的微小 margin 变为零，但 tie 动作保持正确，进一步说明数值 profile 需要实际验证。

## 为什么选择 fit53

fit53 A 是**真实历史训练产物，训练任务为披露的合成研究环境**。它不是 pocket4 正在训练的实时模型，也不能由 latest main ref 代表其权重新鲜度。

本轮选择它是因为完整原始 A 可从固定公开 Git 对象恢复并核验 raw SHA；4332 个 neural 参数、85→48→4 前向、物理字段、stored T/C、原 action mask / tie rule、训练 publics 和历史评价支持可以与原始代码闭合绑定。A 与历史 C/M 的差异可精确定位到 Q147，而不是依靠模型名称推断。这使同 checkpoint 的直接编辑、同支持梯度优化、真实序列化前向和独立 law 评价可以逐项复核。来源与逐文件身份见 [PUBLIC_SOURCE_BINDING.json](run/PUBLIC_SOURCE_BINDING.json)。

较早的 fit53 研究已经有 B/Q 联合候选、training-final anchor 校正、精确 native 旧状态验证及 matched-gradient control。其正结果依赖当时的 learned law 和已暴露 schedules，不能作为新 independent-law 或未知状态保证。本次固定五臂只研究 Q-only 编辑，新增 32 个已知 law 的 schedule 检验有限编译保持性是否迁移；它没有重新执行全部历史 B/Q 候选。

## 有没有更晚完整 Neuron checkpoint 未分析

在本子任务**已经实际恢复、核验并纳入实验**的证据范围内，没有另一个比 fit53 更新、同时具备完整原始 Neuron 权重及匹配训练/评价契约的快照被确证并完成同类分析。这是本轮证据范围的限制，不是证明远端、其他分支或训练目录中不存在更新模型。

pocket4 当前任务和另一个真实 head checkpoint 由根审计单独记录；其架构、数据与权重身份不能与 fit53 混合。本结果不声称最新 live HeptaTrader 全模型已纳入这 15,548 个合成状态评价，也不把读取 latest code ref 当作读取最新训练权重。更晚 Neuron 快照若可获得，需要独立固定 raw identity、数值 profile、训练数据边界及外部目标，再冻结针对该模型的实验。
