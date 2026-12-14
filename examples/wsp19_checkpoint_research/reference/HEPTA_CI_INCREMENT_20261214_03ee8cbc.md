# hepta-private-ci 增量审阅：TaskFlow 历史、认知记忆值与恢复证据

审阅日期：2026-12-14。审阅方式：固定 Git 身份的只读源码审阅。本文件提供 Weight-Space Programming 闭环的接入判断，不报告新增模型训练、权重编辑或 Rust 单测执行。

## 1. 固定身份与范围

| 项目 | 身份 |
|---|---|
| 仓库 | TrillionniumFoundation/hepta-private-ci |
| 上次审计基线 | 7c2c37af4de526e2e8372eb06b54ccb6bb0fafb6 |
| 本次固定提交 | 03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa |
| 本次根树 | 11dd9a616b3558766bf679888bf7c23b76298c32 |
| 提交时间 | 2026-12-14T10:45:53Z |
| 对比关系 | ahead 75 commits，behind 0 |
| 文件增量 | 42 个变更文件，其中新增 26、修改 16 |

以上关系来自[固定提交](https://github.com/TrillionniumFoundation/hepta-private-ci/commit/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa)和[两次审计间的固定比较](https://github.com/TrillionniumFoundation/hepta-private-ci/compare/7c2c37af4de526e2e8372eb06b54ccb6bb0fafb6...03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa)。42 是变更文件数，不是新增文件数。比较接口的 too_large 返回 null；本审阅没有把 null 改写成 false。

本次负责其中 14 个文件：automation 的 lib/taskflow/history/test，cognitive-types 的 lib/三种新模块及对应测试，evidence 的 lib/frontier_v2/test。为确认复用合同，另外读取同一提交下未变更的 memory_cell.rs 与 hnmf.rs。14 个审阅文件的 Git blob SHA、字节数和全部 42 个变更路径保存在配套 JSON。taskflow.rs 的历史主体不作重复全面审计：机械比较确认，删除新增 history 模块与四个导出，再恢复事件 SELECT 的 owner_agent_id/run_id 两列后，其余字节与基线完全相同。

cell journal/readback、generation_rollout、cell_bundle、learning_iteration/scope、pinned projection 属于主审阅者的其他切片，本文件不重复对它们下结论。本次没有 cargo test、HIA 编译、模型 forward、参数编辑或线上部署；源码存在与实际运行通过分别记账。

## 2. TaskFlow：新能力是验证历史的只读分页

新入口 AutomationStore::taskflow_event_page 在一个 SQLite 读事务内加载 run，并调用原有完整 event-chain verifier；随后读取至多 256 条事件，校验连续序号、前驱摘要和尾部摘要。继续读取的游标固定完整 run projection、最终事件序号/摘要和下一页的前驱摘要。run 或历史尾部变化会返回 Conflict，要求从第一页重新读取；事务不会跨页持有，原写者仍能继续写入。[源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-automation/src/taskflow_history.rs)；[复用的 verifier](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-automation/src/taskflow.rs)。

这给 WSP 的具体连接点是：读出一次修复尝试的原始次序、命令身份、状态摘要、owner epoch 与 generation，让审阅者区分“尝试被创建”“执行结果已记录”“验证通过”和“仍然未定”。TaskFlowEventRun 提供 matches_verified_snapshot 与 matches_wait_token 的比较能力，读者不因读取历史获得新的写入 fence、调度权限或 provider effect 权限。

序列化页面时不输出原始 payload、私有 verified_run 或 cursor；Debug 也采用有限字段。原始 payload_json 仍是显式读取后可得的证据，因此这不是“所有读取都自动去敏”的承诺。新游标没有提供持久化线格式；它是同一 API 中的不透明继续读取对象。

单个页面的返回条数有界，但每页都会重新验证完整历史；完整读取 P 页时，完整 verifier 的成本会重复 P 次。持续写入也可能使当前游标失效。因此用于长时间研究的归档审阅时，应选择已固定的尝试尾部并记录重启读取的原因，不能把分页接口宣传为常数成本快照或自动调度器。

新增测试源码构造 130 次 wait/resume，预期得到 263 条事件、256+7 两页；检查重复读取、链连续性、变化后游标冲突、wait/snapshot 比较和普通序列化不含 token。这是 1 个测试函数的覆盖意图，本轮未运行。[测试源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-automation/src/taskflow_history_tests.rs)。

## 3. Typed memory cell：固定算术语义被统一，仍是一个很小的语言

memory_cell_values.rs 统一 Event、Semantic、Procedure 三类 JSON 值。事件与 factor/bias 限定到 ±1,000,000，limit 限定到 0..1,000,000；semantic 只能有 factor/label 两字段，procedure 只能有 opcode/bias/limit 三字段。解释器明确实现 identity、add_bias、multiply、affine、clamp 五种整数算术语义，并在执行前验证三个输入。[源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/memory_cell_values.rs)。

这能减少 Python 参考解释器、来源所有者和 learned-cell reader 对“同一个程序值”产生不同理解的机会。WSP Agent 可以把有限的校准建议或中间计算表示为受限程序，再交独立解释器执行；但此解释器没有神经网络张量访问、参数索引、低秩更新、First-Passage 数值求解或 checkpoint 写入能力。程序由谁学得、是否学对，也不由这些五个算术分支证明。

两项测试源码覆盖五个 opcode 的正负例，以及布尔/浮点/越界整数、额外字段、NUL label 和未知 opcode 等拒绝条件。本轮没有运行这些测试，也没有核验它们与某次实际 Python 模型产物的一致性。[测试源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/memory_cell_values_tests.rs)。

## 4. Inventory：增加明确预算、步骤轨迹和 V14 来源回退

### 4.1 值与执行语义

inventory semantic policy 只含 reserve/pack/limit 三个 0..15 的整数；procedure 恰好有四个 0..6 的 opcode；Hold 单独要求布尔值。解释器最多执行 1..4 步，支持 keep、reserve-gap、pack、cap、add-reserve、halve、stop，负数除法采用 div_euclid(2) 与 Python floor division 对齐。每一步记录 before/after，stop 消耗一次预算；预算耗尽、没有 stop 或算术溢出时，保留轨迹但成功值为 None。[源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/memory_inventory_values.rs)。

这提供了可审阅的有限执行步骤，而不是通用代理脚本或权重编辑 DSL。当前四位参数与四步长度，也不能直接承载 Hepta Neuron 的连续参数、NDU 优化变量或权重差分。

### 4.2 请求与读出合同

InventoryRequest 包含 entity_key、workflow_key、文本、时间窗口及 hops/cells/steps 预算，不让请求方直接提交一个 gold operation；操作意图应由外层 host/router 解析。step 预算为 1..4，复用的请求约束限制文本、时间和 hops/cells。ContractIdV1 在构造和反序列化时通过 StableId 验证，因此 workflow_key 虽未传入旧 MemoryRequest 临时对象，仍受其强类型构造约束。[Inventory 源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/memory_inventory.rs)；[基础请求与读出](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/memory_cell.rs)；[标识符类型](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/hnmf.rs)。

成功读出必须带来源依赖，ModelPrediction/Mixed 还必须带 cell_digests；SourceEvidence 不得伪带模型产物。失败状态必须清空 value/source_ids/cell_digests，并保留受限 reason。旧 inventory-readout.v1 对 semantic/procedure 仍要求模型预测，对 apply 要求 Mixed；新 inventory-readout.v14 额外允许显式 SourceEvidence 回退。它表达“当前来源可用、无需声称模型预测”，而不是给旧 V1 静默降低要求。

边界有两层：第一，带 digest 的结构声明不等于已经读取并核验相应来源、模型或 owner cut；这种核验需要外层真正打开产物。第二，Apply 读出验证检查 Completed、1..4 条连续 trace、最终 stop/value，以及 keep/stop/halve 的局部算术；reserve-gap、pack、cap、add-reserve 的读出检查没有对应 policy 输入，不能单凭一个已通过 envelope 验证的 trace 证明这四种运算的具体数值正确。实际 bounded interpreter 会计算这些运算；如要把外来 trace 用作权重修改依据，应绑定 event、policy、program 并重放解释器。

测试源码共五项：values 的三项覆盖负数取整/零 pack、stop 预算与 missing-stop、错 profile 与额外字段；V14 的两项覆盖来源回退往返、V1 仍拒绝、缺产物却声称 ModelPrediction 的拒绝、SourceEvidence 伪带 cell 的拒绝、失败清空以及值域拒绝。本轮不把这些测试源码记作实测通过。[值测试](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/memory_inventory_values_tests.rs)；[V14 测试](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-cognitive-types/src/memory_inventory_v14_tests.rs)。

## 5. Evidence frontier V2：扩大绑定身份，不等同于验签完成

frontier_v2 新结构把 store/frontier generation、snapshot、ledger root、issuer trust registry、frontier signer registry、backend identity、build artifact、qualification receipt、backup publication、source commit/tree、创建时间和 signer policy generation 汇入签名输入。签名前缀有独立域，序列化正文有长度前缀；完整 frontier digest 另外包含 signatures。ledger root 从 snapshot 版本、数据库 lineage、migration set、qualification max sequence/frontier 和 replay frontier 重算。[源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-evidence/src/frontier_v2.rs)。

validate_structure 检查版本、非零 generation/time、规范 SHA/Git 文本、ledger root 一致以及 1..8 个排序且不重复的 signer/epoch 项。为了历史审计，snapshot V1/V2 都能通过结构层；注释明确生产准入还需单独要求 V2 并重算。

这些函数没有做密码学验签、查询信任注册表、quorum 判定、撤销检查、代际单调性检查或实际备份恢复。测试中的签名是固定字节构造的占位值，不能作为真实签名认证案例。此模块的价值是给 WSP 恢复包提供足够的身份绑定字段：同一次“通过”应关联哪套数值 backend、哪份 build、哪组 qualification receipt 和哪份已发布备份；能否启用仍依赖真正的验证调用链。

五项测试源码覆盖六种生产身份字段变更会改变签名输入/摘要、ledger 组成项变化、签名排序/重复/大写拒绝、root/source 形状拒绝以及 2,048 次确定性字节变异语料。最后一项预期至少 32 个结构有效变体保持不同摘要；这是测试源码中的要求，不是本轮取得的 fuzz 或签名验证结果。[测试源码](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa/codex-rs/hepta-evidence/src/frontier_v2_tests.rs)。

## 6. 对原生 WSP 闭环的具体接法

以下为基于源码的设计推论，未声称这些连接已经实现或跑通。

| WSP 环节 | 这次增量可提供 | 仍要单独连接和验证 |
|---|---|---|
| 固定模型与证据来源 | memory generation、snapshot/cell/source digest 合同 | 实际 checkpoint/输入逐字节核验，平台 profile，law 与目标定义 |
| Agent 提出修改 | 预测与来源标签分离，小程序的固定语义 | 张量/坐标白名单、真实存储词 delta、解析约束与编辑预算的专用合同 |
| 执行与失败保留 | 有预算的程序轨迹；TaskFlow 有序、可核验历史 | 真正 HIA ABI/执行器、唯一尝试绑定、超时后未定处理、实际参数写入 |
| 验证候选 | 结果和产物身份可放入历史与证据记录 | WSP31 类原 RHS 证书与完整 forward，固定 R/E，不用测试集选编辑 |
| 采用与回滚 | 可读历史、构建与备份身份字段 | 基于旧模型身份的原子采用、保留母本、失败恢复及恢复后的 readback |
| 长期恢复 | frontier 绑定 backend/build/qualification/backup | 真实验签与准入、恢复包可用性、数值环境一致性和跨平台边界 |

这些 Rust 合同与解释器不能记为 HIA 已实现。同样，TaskFlow 的 read-only history 不是训练/Colab/Kaggle 调度器；现有状态枚举和回调表示也不能证明 AI Agent 已能理解内部电路或自主发现最优权重补丁。是否有这些完整能力，必须由具体调用链和保留运行证据回答。

对“算子正确但端到端收益不足”的判断尤其需要保持层次：这些变更主要提升来源区分、执行可追踪和恢复身份的可靠性；它们没有提供一项新的 HeptaTrader 收益观测，也没有自动解决跨 law 的相反 target。应把 WeightEditProposal 与实际优化/验证产物接到这些合同上，再用真实 checkpoint 的数据隔离、固定比较预算和完整模型结果评估效果。

## 7. 证据清单与本轮执行账

配套 JSON 保存完整 base/head/tree、父提交、42 个变更文件、16 个已读取文件的 Git blob/大小、13 个测试函数名，以及设计结论和明确排除项。14 个增量文件中 5 个为新增测试文件，共 13 个测试函数；两个未变更依赖只用于核对合同。

本轮 CI 审阅执行账：Git 只读获取；Rust 编译 0、Rust 测试命令 0、HIA 编译/调用 0、模型 forward 0、优化器 0、训练 0、参数写入 0。少量 Python 元数据哈希计算没有导入或执行被审阅 Rust 源码。WSP33 的独立冻结扫描另有自己的协议和唯一执行收据，本文件不把它并入 private-ci 的单测结果。
