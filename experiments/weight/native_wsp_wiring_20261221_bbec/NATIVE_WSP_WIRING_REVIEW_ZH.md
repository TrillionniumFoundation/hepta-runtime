# Hepta 原生 Weight-Space Programming 接线审计

本次只读审计：现有源代码、既有研究事务的保存字节、既有接口和回执。没有新增候选、拟合、Actor、DP 或 HIA kernel 执行，也没有修改 Git、运行配置、生产 guard 或交易状态。40 件源身份见 `SOURCE_AUDIT_BINDINGS.json`；实际 rollback 的 24 件保存输入见 `ROLLBACK_EVIDENCE_READBACK.json`。运行时源基线为 `hepta-runtime@fb49f07d0d36294f0b58debb7a85ec51792e54a3`，Neuron 数值编译接口为 `hepta-private-ci@6007681c4e37a4d99ea03890a670628737e0cb5f`。所列函数是实际审阅范围，并非全仓审计。

## 1. 结论

目前有三条可以复用的真实链路：

1. Rust 的固定 F32 线性头已经实现候选文件发布、实际线性前向、收益与约束判断、失败时自动逆向文件恢复，以及同请求日志恢复。不能把 `verify → rollback` 笼统列为未实现。
2. `workers/weight` 已有驻留模型检查、激活捕获和干预、类型化参数编辑、临时前向、参数恢复、研究候选冻结，以及预先承诺的剂量/随机对照实验编排。它的模型计算主要由 Python/PyTorch 完成，原生 Rust client 负责传输。
3. F64 Q147 研究桥已经实际执行过原生行构造、逆问题内核、原生参数正向/逆向修改、完整原 Actor 评价，以及隔离 owner 的 `0 → 1 → 2` 发布和完整压缩 Checkpoint 恢复。本次独立保存字节回查通过。

剩余工作是把上述链路的**身份、数值语义、评价结果与模型版本发布连接起来**。当前没有证据表明 F64 研究事务已接入生产模型 owner；也没有一个已完成的接口能把“AI 的缺陷诊断”自动转换成通过原始双 law、完整路径和成本目标的合格权重修改。已经运行的 Q147 2×2 质量拒绝仍然有效，接口存在不能覆盖该结果。

## 2. 已有组件及准确边界

| 阶段 | 真实文件 / 函数 | 输入 → 输出 | 已有能力与边界 |
|---|---|---|---|
| 静态权重检查 | `src/mcp/weight_tensor.rs::prepare`；`rea_model` tensor descriptor | 完整文件 SHA、tensor 名、旧/新元素字节 → dtype、offset、extent 和精确修改表 | 绑定 safetensors 实际存储；原生 patch 只接受 F32/F16/BF16，不能将 F64 gzip Checkpoint 冒充成该格式。 |
| 驻留模型检查 | `workers/weight/weight_runtime/session.py::inspect`；`providers.py::TorchProvider` | model/backend 身份与名称/切片 → 模块、参数 shape/dtype/hash、可保留 tensor | 可检查真实加载的参数与 hook 名。`rea_model_session_*` 是不可变快照会话，不能据名字等同于驻留模型执行会话。 |
| 机制诊断 | `Session.probe/analyze`；`hooks.py`；`mechanism.py::run_experiment` | 固定输入、捕获点、干预、预承诺剂量与随机条件 → 输出/激活、对照、成本及恢复记录 | 已有有限实验编排；假设的因果有效性仍由外部研究判断。不是自动发现并证明完整内部电路的通用系统。 |
| 数值规划 | `src/mcp/weight_ridge.rs::plan`、`weight_ridge_qr.rs`、`weight_trust_region.rs` | 明示特征/标签/权重/anchor/λ/可选半径 → F64 解、F32 落盘数值与元素编辑提案 | 有界 ridge 与信赖域，Gram 中正则丢失时可用增强 QR；输入 anchor 在随后精确 patch 前尚未认证到 Checkpoint。拟合目标较优不等于任务值较优。 |
| Neuron 解析头编译 | `codex-rs/hepta-neuron/src/weight_edit.rs::compile_affine_weight_edit_v1` | checkpoint/encoder/state-schema/decoder/objective bindings、仿射头和输出约束 → 数值候选/秩/残差/范数 | 数值编译不修改 owner；绑定是调用者给出的标识，不自行认证真实历史状态、模型或评价标签。 |
| 单 tensor 文件编辑 | `src/mcp/weight_artifact.rs::patch/restore_with_state` | 源 SHA 与元素旧/新字节 → 不可变候选 / 逆向恢复文件和 manifest | 不覆盖源；逆向完整文件 SHA 必须等于父件。没有 live model generation 或 incumbent pointer。 |
| 多 tensor 文件编辑 | `weight_artifact_cohort.rs::patch/restore` | 稳定 request、完整 checkpoint 身份、最多 32 tensors / 1024 edits、全局与局部预算、训练合同 → 一次不可变 cohort 发布 | 已有 intent/outcome、共享 owner fence、完整回读、同时逆转全部成员。`incumbent_pointer_modified=false`；附带身份摘要并不自行验证标签来源。 |
| 固定头质量门 | `weight_guard.rs::evaluate_with_roots` + `weight_guard_journal.rs::evaluate` | 单 F32 patch、最多 64 个输入、外置 bias、MSE 或 action-value 标签、约束、strict gain → 接受/拒绝/恢复状态 | 真正运行原头、候选头和恢复头；失败自动逆向文件发布。action values 必须由上游正确提供，无法替代原完整 Actor 的双 law 状态价值。 |
| 驻留候选编辑/回滚 | `Session.patch/probe/seal`；`TorchProvider.temporary_patch` | 参数旧 hash 与操作 → safetensors 候选；patch_id → 临时前向；协议 SHA → 研究封存件 | 先落盘回读参数，再临时 `copy_`；`finally` 恢复 touched 参数。`seal` 是 `SEALED_RESEARCH_CANDIDATE`，不是质量接受或模型发布。 |
| F64 Q147 事务核心 | 研究桥 `private/transaction/artifact_transaction.py::prepare_edit/accept_native_result/apply_owner_commit_plan` | OwnerState、FrozenContract、原始 gzip、完整 head、真实 native 输出 → immutable CommitPlan → owner callback | 校验完整 196 个 F64 head words、147 Q words 可修改、49 Belief words 不变、generation 和固定 kernel/profile。核心明确不提供 MCP 或生产发布。 |
| 隔离 owner | 研究桥 `src/research_transaction.py::ResearchOwner.publish` | expected/next state、gzip、head、receipt → generation 文件和 state 指针 | 文件锁内比较完整状态，fsync 后原子替换指针并回读。研究认证、崩溃恢复与生产接入均未声称通过。 |
| 原生代码版本 owner | `src/mcp/hia_provider.rs` 的 adopt/rollback 结果核对；HIA 配置与 catalog | code artifact、既有评价、slot、expected generation/epoch → code slot 新版本 | 检查 predecessor、epoch+1、目标 artifact；这是原生代码执行主体的版本接口，不自动接受权重 CommitPlan 或更新 PyTorch 参数。 |

## 3. 回滚究竟验证到了哪一层

### 3.1 对真实研究事务的独立保存字节回查

`read_saved_rollback.py` 仅使用标准库读取保存文件，不 import 研究执行器；总 CPU 0.076922 秒、wall 0.086116 秒。`ROLLBACK_EVIDENCE_READBACK.json` 为 7,748 B，SHA256 `24ff7e0bac12a81b1d575b187ee1436c9dba3d3d1baadeb8e7ecfeb34ac8b58c`。

| 项目 | 独立观察 |
|---|---|
| 完整 gzip | generation 0/1/2 分别为 162,016 / 162,017 / 162,016 B；0 与 2 逐字节相同。 |
| Checkpoint 身份 | 0/2 为 `563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86`；1 为 `e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4`。 |
| 真实 head 布局 | `w2` 为 4×48，`b2` 为 4；每行 48 weights 后接 bias，共 196 个 little-endian F64 words / 1,568 B。每代保存 head 都与该代 gzip 解码结果逐字节一致。 |
| 修改范围 | 正向仅 flat coordinate 56 改变；147..195 的全部 49 个 Belief words 原样保留；逆向完整 head 恢复。 |
| head 身份 | 0/2 为 `6c5c8437612bcc230ac0eb6dcf9d86be8bcc0ec57c92e84f149dc7e809019cb5`；1 为 `97999769775dcd1eb7c37e498500bcaf377a12d472343be36c718dc8124060c8`。 |
| 原生调用保存页 | 正向/逆向实际返回 status 0。384 B header、32 B edit record、旧/新元素字节、owner/checkpoint/head/problem/request/protocol 绑定与保存 receipt 一致；完整输入/输出 head 及周边 guard 字节一致。 |
| generation | native header 正向 0→1、逆向 1→2；最终 `state.json.generation=2`，其 gzip/head hash 精确绑定父件。回滚没有把状态计数器重设为 0。 |
| 发布回执 | 两次 `research_atomic_publication=true`；生产发布 0 次；`crash_recovery_tested=false`。core receipt 的 `actual_atomic_publication_performed=false` 指核心只产生计划，实际研究发布由独立 owner receipt 记录，两者不可混为一份权限。 |

本轮确认：保存的实际 native 输出、研究 owner 状态、完整 Checkpoint 和 tensor layout 对得上，失败后的研究回滚完整恢复了父字节。这还不是运行中生产 Actor 的原子切换、在途 lease 切换或进程崩溃后恢复的证据。原 native 单次调用记录 CPU ns 为 0，只能视为该计时观测的分辨率，不能写成零成本计算。

### 3.2 不能遗漏的既有恢复实现

`weight_guard_journal.rs` 的公共路径已包住内层 evaluator：成功有 durable completion；中断后同请求重核会强制拒绝并恢复；完成回执重用仍重新认证，不把旧接受当认证缓存；journal 完成失败也尝试逆向恢复。测试源码包含真实 SIGKILL / 新进程四个持久化边界和并发锁案例。本次仅审源码，未重跑这些测试，也未把测试代码当作此次远端执行日志。

`mechanism.py::run_experiment` 已在最后额外执行 uncached parent probe，并核对 touched physical 参数、选定 effective target 的 hash 及固定输出字节。它比只在 `finally` 中调用 `copy_` 更强，应该复用。其范围依然是 touched 参数、所选目标和固定输入输出，不是全部 buffer/alias/任意未来输入或 owner generation 的完整恢复。

### 3.3 两种 generation 语义不能混接

研究 Q147 wire 的逆向事务创建新一代 2，其内容等于第 0 代。HIA code-slot 的 `rollback` 则把当前 generation 指向选定的 retained generation，同时令 epoch 严格加 1。二者都能表达恢复，但字段意义不同。接线时需要清楚区分不可变模型版本、发布序号/epoch 与 kernel 事务 generation；不能把 HIA 回滚得到的 retained generation 0 直接写进原来要求 1→2 的 Q147 header。`OwnerState` 当前没有独立 epoch，不能假装这些接口已经同构。

## 4. 尚缺的具体接线

下表是从实际函数边界得到的工作项，不表示已新增这些接口。

| 接线位置 | 应复用的实现 | 仍需实现的输入 / 输出和完成条件 |
|---|---|---|
| 检查结果 → 规划上下文 | `Session.inspect`、`tensor_sha256`、`extract_head`、`WeightEditBindingV1` | 一个已认证的上下文同时绑定原始 checkpoint、实际 encoder/state schema/decoder/objective、完整张量名/shape/dtype/layout、执行 profile、父版本和评价 epoch；必须由实际模型抽取，不能只接受客户端填入相同 hash。Laya effective matrix 和其 A/B 物理存储必须同时绑定。 |
| 规划上下文 → 原生数值提案 | Rust ridge / QR / trust-region、Neuron 仿射编译、已执行 HIA49 求解器和 Q147 row/inverse | 将实际 H48/目标/权重/原始 Q147 组织为已有 ABI；保留 encoder、case/state/law、mask、目标构造、数据角色与共享成本身份。规划器只消费冻结构造集；不能把已曝光 audit 或调用者数值标签包装成独立验证数据。返回实际可表示的权重/字节、使用目标及局限，不声称全局 NDU 最优。 |
| 提案 → F64 编辑路由 | `artifact_transaction.prepare_edit/accept_native_result`、现成原生 patch kernel | 原生 artifact API 当前只接 F32/F16/BF16 safetensors；Q147 使用有独立 schema 的 F64 gzip/head。需要由管理员选择的 F64 research profile 和 typed adapter，将提案实际字节、完整 source/target、Q/Belief layout、kernel/profile 绑定到 CommitPlan。不能改名复用旧 F32 请求或把 code-generation slot 当模型 owner。 |
| 候选 → 完整质量门 | `weight_guard` 的拒绝/恢复逻辑、worker `probe`、既有 Q147 原 Actor / exact-value 评价代码 | 新的质量收据必须绑定完整原 Actor、两 law、全部适用状态、reference/E6/parent、原 46,686 保护约束、外盒、路径/结构、实际 F32 落盘再经原 head 运算。固定 64 行线性分数与 caller action-values 不足以代替该收据。必须区分数值拟合通过、任务质量通过与成本通过。 |
| 质量收据 → 模型版本发布 | cohort 的同请求 intent/outcome、`effect_owner_fence`、现有 jobs 所有权、Q147 `apply_owner_commit_plan` | 一个现有 owner 安装的发布能力须在同一锁/授权边界核对 expected 模型版本及全部身份，再绑定目标 artifact 和已完成评价；确定在途执行使用哪代参数。`publish_atomic` 不能成为请求方提供的可执行回调。研究 `ResearchOwner` 目前没有生产 owner 的认证、lease 或恢复契约。 |
| 发布状态 → 驻留 worker 读模型 | `weight.rs::open/call/read/status`、`Session._load_patch`、`TorchProvider.temporary_patch` | 当前 worker 会从固定父模型临时加载候选；没有“采用持久参数代并令未来请求获得该代 lease”的 worker 操作。需要模型版本与 worker/backend/cache 身份的连接。不能把 `seal` 或 `close` 当成 promote 或恢复完成。 |
| 任意失败 → 可核实恢复 | 固定头 journal、cohort reverse、Q147 inverse、mechanism 最后无缓存父前向 | 跨模型 owner/驻留进程的恢复收据须同时绑定恢复前后版本、完整 checkpoint 字节、实际 tensor 布局/物理存储及原执行路径。结果未知时先观察原 request journal，不能另造请求重试；需要保留恢复失败、未完成与旧 lease 状态。当前证据只覆盖各自已实现的范围。 |
| 性能记录 → NDU 决策 | worker cost、机制 `_Meter`、研究 stage CPU/wall、实际双方调用数 | 将构造、候选、失败、验证、存储、装载、驻留内存和实际部署调用增量统一到已注册目标单位，并冻结摊销范围。硬件 CPU 秒并不是效用；一次 F64 头调用快也不能免除完整 encoder 或未来路径成本。当前尚无该目标转换与摊销闭合证据。 |

这里最小的实质增量不是另写一个总控壳，而是：**把现成 F64 CommitPlan 接到一个隔离、版本化、可同请求恢复的模型 owner；将完整原 Actor 的冻结评价收据作为必需输入；让驻留调用明确读取这一模型版本。**随后才有条件验证 end-to-end 的 `inspect → plan → edit → verify → rollback`。这一增量也只能证明系统事务正确；它不会自动修复本轮 4 个拟合臂的质量失败。

## 5. 六个目标模块必须分别绑定

| 用户目标 | 目前可以确定的映射 | 不能据此宣称的能力 |
|---|---|---|
| 状态表示 | joint-policy 研究模型的 85 输入、48 hidden 与冻结的状态编码代码；原 Actor/semantic replay 可以观察该路径 | 给 Q147 换值不等于修复 encoder 或缺失历史。跨 law 数值目标冲突也不等于状态表示已经被证明错误。 |
| First-Passage / Reset | Neuron 解析编译接口有 FirstHitSide/EverHit 的显式 decoder 语义；实际状态/重置历史仍由调用链提供 | runtime `weight_semantic_replay` 当前说明是固定 renewal endpoint、current-at-due 和 sensor-only repair，明确不等于通用 First-Passage/Reset。不能用 endpoint complement 代替存活质量、首次命中或 reset 事件。 |
| Call / Put 双通道 | `weight_edit.rs` 区分 complement Bernoulli、first-hit survival、independent/joint ever-hit；fixed guard 有 `Complement` | `Complement` 只检查两项穷尽且互斥的概率和，不是货币 put-call parity，也不能无条件用于有 survival mass 的首次退出概率。 |
| Belief | Q147 研究 checkpoint 的第 4 个 head，共 49 个 F64 words | 本桥始终保护该行不变；没有通过本桥验证 Belief 的修改质量。 |
| Continuation Q | 前 3×49=147 个 head words；真实 Q147 patch/inverse/row builder 已有依据 | 最优 teacher Q 的局部数值拟合与候选自身未来策略价值不同。已有 177 世界反例和本轮质量拒绝不能由 solver 残差消除。 |
| NDU 价值控制 | 有 action-value guard、有限 DAG Bellman、完整路径评价和成本账本可作为构件 | 单次线性收益、函数输出、参数距离或 ridge J 不等于全球目标，也不含未绑定的未来执行成本与离线摊销。 |

Laya provider 是另一条 PRICE/ACT 决策链。`providers.py::load_provider` 的现成分支是 `torch_sequential`、`laya`、`current100k_value` 和 `mit_qwen_reference`；没有一个据名字即可认定为六模块 joint-policy 的 provider。对 Laya scorer A/B 的编辑不能自动解释成 Q147、Belief 或 First-Passage 的对应修复。

## 6. 原生运行资格与本会话暴露状态

HIA 的生产、对象/共享镜像交付、执行、adopt 是分开的管理员 profile；`docs/HIA_AGENT_NATIVE_MCP.md` 明确某个 scalar profile 的成功不能提升为全部语言或任意 F64 神经网络执行资格。研究使用的 F64 compiler/kernel 应保持独立、明确的 profile。现成 `weight_native.rs` 只是 bounded Unix socket client，不加载模型，不会因换成 Rust transport 就把 PyTorch 网络计算变成原生 HIA。

本会话可见工具元数据记录在 `VISIBLE_TOOL_METADATA.json`：可见 `weight_artifact_patch/restore`、`weight_linear_forward`、`rea_model_session_*` 和 HIA 的若干工具；此次元数据未列出完整 `weight_open/call`、cohort 和 guarded-linear 组。仓库源码实际存在这些实现，`src/mcp/server.rs` 还根据管理员 `weight_workers` 配置控制驻留工具暴露。这只是本会话工具暴露状态，不是远端已删除功能或所有机器均无 worker 的证据；本审计没有读取或修改 live 配置。

需要保留三种证据等级：源代码实现、此前保存的实际执行结果、本轮独立回查。本报告对 Rust journal 的 SIGKILL 和 cohort 中断案例只给“测试源码存在”；对 Q147 research owner 给“保存的实际执行已独立回查”。没有把前者升级成这次线上执行，也没有因完整 tensor 恢复就宣称旧订单、I/O 或历史状态被撤销。

## 7. 可直接交付与复用的产物

- `NATIVE_WSP_WIRING_REVIEW_ZH.md`：本报告。
- `SOURCE_AUDIT_BINDINGS.json`：40 件来源的 Git commit/blob、SHA256 与字节数；SHA256 `a330a0f58e318bceaa7a72a7f616d3daba8b29b32ccb41e62f63cb1b3808a7f3`。
- `ROLLBACK_EVIDENCE_READBACK.json`：24 件保存输入及独立 full-byte、head-layout、header、generation 回查结果。
- `read_saved_rollback.py`：已执行一次的标准库只读回查；没有任何 native/model/DP 调用入口。
- `bind_source_audit.py`：源身份归档脚本；不修改 Git。
- `VISIBLE_TOOL_METADATA.json`：本会话工具暴露快照，不作为 live 配置认证。

可以立即复用的是既有数值内核、精确 patch、不可变 artifact、有限机制实验和研究恢复证据。尚未闭合的是它们与同一个实际模型 owner、完整质量合同、双方成本目标之间的绑定。原始质量拒绝和未知恢复状态必须继续保留；不需要为证明接口存在再重复训练或重做已经完成的 177 科学执行。
