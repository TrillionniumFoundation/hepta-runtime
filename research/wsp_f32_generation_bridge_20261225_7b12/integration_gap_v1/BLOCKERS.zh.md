# 从已资格数值核到可调用的 HeptaRuntime WSP 子系统

本盘点逐文件读取 hepta-runtime 固定基线 4e0225bf4d426743ee800189d326e4d68fed0a59 的13件原源/合同，并核 Git blob 与 SHA。该固定源码、当前会话暴露工具、根代理已观察的实际安装是三份不同证据。这里不声称源码中存在的每个工具已部署，也不以隔离 Python harness 代替产品集成。原仓源码仅只读，没有改在线配置或服务。

## 可直接复用的所有者与能力

| 已有模块 | 已读真实能力 | 接入时的边界 |
|---|---|---|
| src/mcp/weight.rs | 配置限定的 worker profile；session/request 稳定身份；原 Runtime jobs 分派、status/read/close；请求先持久后启动；旧请求按原绑定恢复。 | 不新建进程监督器。当前闭集仅 inspect/probe/intervene/analyze/patch/seal/query；不能用 patch 或 seal 暗示完整 generation 发布。 |
| rea_model.rs、rea_model_session.rs | 按认证 owner 和 policy 固定不可变模型字节、分块/索引及后续读取身份。 | 可以承载输入快照和张量目录；不是电路语义、执行数值环境或模型质量证明。 |
| weight_artifact / NATIVE_ARTIFACTS 合同 | 对完整文件验证的隔离补丁、manifest 和逆补丁新 artifact；F64在固定源码支持。 | 一张量/有界元素 patch，不是 resident 头指针原子切换；controller 本地 Linux 路径权限与远端计算 host 是不同边界。 |
| weight_guard.rs + weight_guard_journal.rs | 已有 durable intent/completion、原请求重验、故障后强制拒绝与隔离 artifact 恢复；完成 receipt 也重新验证真实模型文件。 | 不是“缺日志”。现有 gate 是 F32 linear/指定 norm 语义，不是完整 Laya 头或任意 NDU；中断恢复重新做完整 guard，不是零成本冷重放。 |
| weight_bellman.rs | 有界有限 DAG 的原生 F64 Bellman planner；六动作、至多两 continuation、每动作至多三分支；固定工作/时间界。 | 已有 planner 不应重造。其 F64/概率容差、节点拓扑、成本和 ties 需与目标电路明确映射；不等于精确 Fraction/Q48 或全随机 FBSDE。 |
| weight_ridge.rs | 有界加权 ridge、可选精确 F32 球约束的候选求解。 | 最多64特征/8输出/2048行，不直接覆盖本轮768维或完整159安全策略域；返回候选不授予质量采用。 |
| weight_semantic.rs | 固定 joint-renewal endpoint replay 和 checkpoint/public 数据身份核验。 | 是专门语义工具，不是任意 Hepta Neuron checkpoint 自动解释器；完整 encoder/硬件数值语义仍需资格。 |
| HIA Agent 服务 | 固定源中的正式 context、candidate、verify、emit、evaluate、adopt/rollback、slot/owned lease 可复用。 | HIA code generation/epoch 与模型 generation/epoch 是两套身份，必须显式绑定。不能把代码 slot rollback 当模型已恢复。 |

上述 source 路径和每份原件哈希见 FIXED_SOURCE_PINS_V2.json；其中 weight_guard_journal.rs 为30493B，SHA5fa9401a36da620e7fb2f2d78c383d8348f7c157739f97ff6a5f116b1f27b78c。

## 必须关闭的具体阻碍

| 阻碍 | 当前证据 / 未闭合内容 | 最小可检验出口 |
|---|---|---|
| 安装与 ABI 发现 | 当前会话元数据有 artifact3、REA4、HIA工具，未暴露 weight session 六接口；这只是此会话可见集。根实际61325安装只有scalar外部ABI；隔离4c/e2f7源的borrowed-buffer资格不能迁移为该安装资格。 | 同原安装 owner 提供版本/manifest/配置发现，明确可用 Linux profile 与 buffer ABI；新增接口须实际registry发现并完成原身份调用，不凭文档判通过。 |
| controller 与执行 host | 根当前 artifact目录调用已被controller平台Linux门拒绝，0patch。原工具无host参数。 | 明确受配置的已有Linux artifact/session路由；不临时把远端路径当controller本地路径，不放松平台/路径门。 |
| 完整模型快照 | REA与单tensorpatch已有身份，但6因子必须连同base、14参数、4mask、三份parent-effective、AST、eval/train、dtype、autocast、线程和ROCm执行语义固定。 | 完整SnapshotManifest与LoadProfile在session建立时核；缺项、交叉current/预算anchor、分片替换、错误dtype必须在任何copy前拒绝。 |
| 可执行 circuit schema | 模型tensor目录只说明存储。本轮已有147/159、33belief图、Pocket低秩头三个不同语义域。 | TypedCircuitDescriptor明确节点算子、参数/feature映射、mask、fee/reset/CallPut/belief和数值profile。未知算子或错误source版本拒绝；不靠名称相似拼接。 |
| planner 与参数变换 | Rust ridge/Bellman、HIA固定算子和P321补丁均可复用；它们还未在一个已安装 typed plan 域连成闭环。 | ClosedWeightPlan绑定父/预算anchor/候选、全电路、求解器/核/执行profile与预算。只允许已声明变换；原生核真正消费权重与输入，并留存完整产物。 |
| 完整模型质量 authority | 本轮两份真实Pocket候选行为门均false；线性MSE/CE降低、hash匹配和synthetic true都不能代替完整原ROCm质量。 | 从已配置 evaluator 读取 server-bound完整receipt，核数据/源/父/候选/数值环境/门/成本；caller不能提交一个true字段作为授权。失败原样留存，不改门重选。 |
| resident generation 发布与恢复 | 隔离generation/source owner已有持久模型设计；本轮真实F32资格目前仍在修复前置工具传输合同，两次setup失败保留。尚无真实正质量candidate采用。 | 先完整跑既定拒绝菜单：native输出→fresh实例→消费false→丢弃，current逐字不变。后继单独用明确noop/fixture authority测试publish/CAS/epoch及已发布后恢复；不得称质量提升。 |
| ticket 与实际 Agent dispatch | 原root-lottery/trajectory的HIA决策核、单次抽样与owner tickets已有隔离证据；安装的resident dispatch尚未消费该完整模型ticket。 | 复用weight session原请求账，执行前消费owner+generation+epoch一次ticket，完成时再核；旧worker/过期ticket/丢回复/进程重启必须拒绝或原身份观察。宿主SQLite依旧标为宿主。 |

## 建议下一最小实现：显式 generation 请求域

在现有 weight session 分派器上增加一个明确的 typed generation 域，保留现有进程所有者。不要另开“WSP supervisor”，也不要把新状态转移藏在已有 analyze/patch/seal 参数中。

准备阶段的请求仅携带有限引用，适配现有64KiB请求门：session/request、expected_current(generation,epoch,完整snapshot)、候选manifest、P321或其他已注册参数变换、LoadProfile、质量合同/evaluator权威引用。完整私有权重经现有受限 artifact/REA 留存读取；不塞到内联请求里。操作者来源由已认证session和配置推导，不能接受caller自选owner/可执行文件/任意Python脚本。

建议的closed commands是 prepare、observe、validate、publish、reject、fence、recover_parent。每一条都声明原request身份、允许前态、expected-current与不可变binding。publish只能消费服务器已验证的质量结果；recover_parent只恢复明确完整父版本，分配新单调generation/epoch。当前两份真实candidate只走prepare/validate/reject。代码可以支持其他路径，但未执行路径必须在回执列为open。

这个适配仍包含宿主Rust/Python IO、SQLite和模型loader。HIA负责已资格数值核、决策reducer和参数变换，不应把外层宿主循环包装后叫“全原生WSP”。要减少宿主决策，后继可把固定typed-plan前态/参数范围检查编译为有界HIA reducer，持久化和调度仍留在现有Runtime IO边界。

## 当前数值核、机制与模型质量分开记录

F32 v3只改变工作负载交付方式，复用原artifact path入口，不改变原P321、两候选字节或质量门。其前置静态资格已核15工具模板、6组owned参数和10边界/路径负例，0native/VM/Torch/model；这不等于正式pipeline通过。v1/v2 setup各已产生实际factory/copy和host费用，不能归为零工作。

只有原始模型质量证据可以支撑能力声明。global最优但违反硬风险预算、teacher拟合更优但端到端更差、Pocket CE下降而赢家不变，都应被闭环如实拒绝。后续实现的价值是让Agent能自动识别这些事实、停止无效修改并可靠恢复，而非把机制成功解释成所有研究blocker已闭合。

## 固定源码出处

- [src/mcp/weight.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/src/mcp/weight.rs)
- [src/mcp/rea_model_session.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/src/mcp/rea_model_session.rs)
- [docs/weight-runtime/NATIVE_ARTIFACTS.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/docs/weight-runtime/NATIVE_ARTIFACTS.md)
- [src/mcp/weight_guard_journal.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/src/mcp/weight_guard_journal.rs)
- [src/mcp/weight_bellman.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/src/mcp/weight_bellman.rs)
- [src/mcp/weight_ridge.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/src/mcp/weight_ridge.rs)
- [src/mcp/weight_semantic.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/src/mcp/weight_semantic.rs)
- [workers/weight/PROTOCOL.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/4e0225bf4d426743ee800189d326e4d68fed0a59/workers/weight/PROTOCOL.md)

安装观察只绑定 OBSERVED_BOUNDARY_PINS.json 中的原 root 回执。本盘点0新 capability probe、0Rust编译、0模型、0VM/native执行。
