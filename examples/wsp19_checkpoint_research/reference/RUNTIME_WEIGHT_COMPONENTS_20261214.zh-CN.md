# HeptaRuntime 权重子系统：固定主线与 HIA 剩余义务

固定主线：`e21787afe8d32e016883521560621ad44d29017c`。本次完整阅读15个具名文件，并阅读 server.rs 中的权重API声明及分派；[身份清单](RUNTIME_WEIGHT_COMPONENTS_20261214.json)保留Git blob、字节数和内容SHA。没有运行该主线的Rust测试、调用权重MCP、修改服务或安装参数；全部传递依赖未完整审计。下列判断限定为具名源码能力。

## 1. 可复用底座

| 层 | 固定源码已实现 | 独立剩余义务 |
|---|---|---|
| artifact | 全源SHA与原words绑定，有限safetensors片段创建新候选、逆向manifest | QVI自定义F64、fit53 JSON适配；完整行为与生产采用 |
| cohort | 同母文件1–32 tensor、最多1024元素，整组及成员预算，intent/outcome与同键核对 | 跨格式事务、累计预算、训练器optimizer状态移交 |
| 精确范数 | 整数单位和多limb的精确L2比较 | 效用或行为保证 |
| linear forward | 有界F32二维线性层，规定乘积与累加顺序 | 解析状态、完整模型、非线性和数值profile |
| ridge | 固定特征的凸二次候选，共享乘子、Cholesky/二分、降格后预算 | 真实任务目标；浮点最优性证明 |
| guard/journal | 有限线性质量gate；拒绝创建精确恢复artifact；中断记录与恢复 | 完整forward、泛化、owner指针；任意硬崩溃恢复 |
| Bellman | 有限DAG六动作、明确未来费用与first-max | 一般NDU、未知law、循环无限期控制 |
| semantic certificate | 限定因果trace重建后核对精确分离证书 | First-Passage/latent Reset、完整物理重算与身份认证 |

以上是Rust实现。当前连接器可发现的权重工具只有artifact patch、artifact restore和linear forward三项；主线其他声明不等于当前部署可调用。已有HIA数值内核是另行限定的实测证据。

## 2. 事务、预算与恢复

[artifact](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_artifact.rs) 限制源文件2GiB、单tensor 1–1024个有限元素、manifest 512KiB、产物库8GiB/128条。它创建私有0600、单硬链接的新artifact，用Linux renameat2 NOREPLACE、fsync与readback发布；恢复创建新文件并核对原始完整SHA。这不代表线上incumbent指针已回滚。

[cohort](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_artifact_cohort.rs) 对同一母文件的相关tensor整组验收。整组预算只约束当前cohort；多代局部预算合格不保证相对根checkpoint的总偏移合格，最终应对实际words重算累计预算。代码、数据、目标、依赖等hash是内容承诺，不是权限证明。合同支持无历史optimizer状态的fresh GD/PGD或inference；交回持有Adam动量的训练器需额外所有权与状态一致性合同。

[精确L2](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_norm.rs) 将F32写为整数乘2^-149。两个有限F32之差的整数绝对值小于2^278；最多1024项平方和小于2^566，九个u64 limb的576bit足够。F16/BF16转F32精确。F64半径平方以有效整数及2的幂处理，不先做舍入乘法。该证明只保证预算判定。

[guard](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_guard.rs) 是固定线性头的质量及有限关系gate；[journal](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_guard_journal.rs) 保留请求、具名实现、根目录和状态身份以及intent/candidate/completion/first failure。同键completion仍核对guard；中断请求按拒绝路径恢复。源码没有承诺后台恢复或任意硬崩溃后完成。移除较早编辑也不等于撤销最新artifact：后继可能读过旧编辑的输出，即使写位置不重叠，也须从可信前缀重放后继及所有gate，或提供充分独立性证书。

## 3. 当前语义合同是endpoint任务

[target_contract.json](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_semantic/target_contract.json) 固定目标为deadline 6的X>0；早提交仍预测同一到期事件。85维输入为public43、posterior mass33、endpoint bank9，进入48个tanh单元与bias，再输出三个Q行和sigmoid Belief行。

合同明确：bank是未来时点endpoint概率；READ在实际due boundary观察；REPAIR只修sensor，收费并耗时，**不重置latent distribution**；law来自supplied transition tables，generator/physical metadata不重新执行；learned Belief不是特权posterior；bank[7]是解析endpoint诊断；teacher目标是风险中性加法终端奖励减未来费用。平台exp/tanh没有portable bitwise保证。合同明确不声明First-Passage/latent Reset、一般NDU、外部来源认证或生产可采用。

因此该adapter通过不能当作First-Passage/Reset验收。解析路径算子正确、adapter没有路径状态、旧checkpoint Belief不足，是三个不同命题。已有reset实验中上下边界可以都曾穿越；将两个ever-hit通道强制和为一会破坏事件语义。概率complement只适用于同一互斥且完备分割；期权价格put-call parity也不是该概率约束。

teacher的Markov key与实际encoder trace职责不同：encoder保留实际路径费用，teacher编译行固定枚举首次代表态及其舍入后的sunk-charge subtraction。不能在简化状态时静默替换。矩阵、概率归一化、bank等reduction各有固定合同，数学等价的向量化也可能改变机器words。[语义入口](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_semantic.rs)、[证书接线](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_semantic_certificate.rs)。

## 4. 不可达证书的范围

[certificate](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_certificate.rs) 与[exact checker](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_certificate_exact.rs) 针对固定joint-policy renewal 85/48/4、147个Q参数的必要排序系统。存储binary64转换成精确整数，核对给定非负分离见证。固定参数球为 ||delta||² <= ||C||²/4；若分离量d>0且d²>r²||v||²，理想实数必要系统在球内不可满足。另有特定F64 forward的保守放宽，区分F64必要系统不可行、仅理想实数不可行、未认证三种结论。

checker不寻找见证。裸checker接受给定hidden/teacher行；semantic join才在其限定profile内把行接到实际trace。它排除指定表示、排序和预算内的解，不能推断所有参数编辑、所有部分效用提高或全网络训练都无效。solver超时、无incumbent、仅报告infeasible都不能替代精确见证。

## 5. 三种实际模型族

| 模型 | 实际接口 | 结果范围 |
|---|---|---|
| pocket4 Laya / ModernBERT | 约321.9M scalar；共享scorer及ACT/ESCALATE；safetensors adapter | ACT/ESCALATE不是Call/Put；小预算readout最优解保持原准确率，不能套用fit53模块诊断 |
| QVI classifier | 自定义1526-byte文件、166 F64 words，90-word head，806-byte非head前缀 | 十臂direct/GD回归均损害分类质量；原生求解和inverse正确不改变负结果 |
| fit53 joint policy | 85→48→4，147 Q words与独立Belief行，JSON | 有限guard的Q编辑可实现；OOD与law冲突须独立处理 |

证据见[总报告](../README.zh-CN.md)、[QVI十臂](../neuron/qvi_readout_results/README.zh-CN.md)、[WSP32](../../wsp32_snapshot_margin_validation/README.md)。WSP32通过2784次原生margin检查、1004次完整NumPy predict及同数隐藏层复核。它连接了真实参数与完整forward，但完整forward仍由原NumPy模型执行。

## 6. Agent与确定性实现

Agent提出带证据的修改假设：模块、事件语义、参数支持、固定数据/预算、预期行为与失败条件。确定性实现绑定母checkpoint、源和目标、数值profile、目标合同及资源预算，再对整组候选实际编码、反序列化、完整forward和价值验收。接受后产生供owner采用的artifact；拒绝保留证据并返回已核对的母模型。推理文本本身不是采用权限或质量证书。

HIA迁移应沿现有接口接线：精确word预算；真实模型的语义状态；完整forward；目标及价值控制；不可覆盖artifact与journal；owner版本比较及采用。已有HIA ridge、word patch/inverse、有限Bellman和affine interval核心的实测，应复用这些证据，优先补格式、非线性数值合同、端到端owner责任。整组候选可能包含相互补偿的修改，不能把“每个修改前缀都提升”当成普遍必要条件。

## 7. 数值迁移条件

固定动作差g(h)=(w_t-w_j)^T h+c。若**独立获得** ||h'-h||_infinity <= eta，则

    |g(h')-g(h)| <= ||w_t-w_j||_1 * eta.

加上分别获得的实际forward舍入界，才能将旧margin转到新平台。eta必须来自参考数组或经过证明的误差传播；H hash不同不给误差大小。WSP32在当前profile重新验收原候选，没有补造缺失的旧H数组，也没有把约3e-16的有限machine/affine观测差当作全域界。

## 8. 从law冲突到NDU

WSP33的同输入跨law相反偏好，排除了该处law-blind决策同时严格复制两个oracle。若两law代表部署环境的不确定性，应明确先验/后验或稳健目标；直接输入不可观测的真实law编号是oracle泄漏，不能算有效状态修复。

一个law在整个episode固定，与每一步对手可更换law不同。逐态取最坏转移再Bellman通常代表更强的rectangular对手，不自动等价于max_policy min_fixed_law V_law(policy)。若law固定但未知，可将可观测历史产生的law posterior或其不确定集合加入状态，并用实际NDU的聚合、费用、风险与时序一致性定义目标。只有满足相应分解假设，逐态稳健Bellman才代表原全局问题。

WSP34对28个无continuation状态检查真实终端合同并给出点态边界；早期策略可改变到达概率，因此不能直接推断所有完整策略同样受损。修复顺序应由证据决定：先事件与数据可用性，再条件信息是否充分，随后选择Belief/Q支持并优化明确NDU目标。

本次完成固定源码的接口/语义定位；未新增runtime执行测试。完整HIA模型、路径事件adapter、law posterior可观测性、实际NDU、新冻结泛化数据及生产owner采用各有独立义务。
