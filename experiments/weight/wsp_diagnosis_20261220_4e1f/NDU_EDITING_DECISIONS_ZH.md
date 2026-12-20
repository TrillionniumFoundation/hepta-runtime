# 权重编辑与 NDU：实际计算图、数学条件和执行决策

日期：2026-12-20，America/New_York。审阅基线：hepta-private-ci main `9b849ab60cb26677831b3fcac409317093e9585e`、WSP 线 `a0555bae764a95c016500f6b67011e4c4ca72cb5`；hepta-runtime WSP 线 `cd55ec4d1be8db5dbb7f086d7e8ec01c06ef35ac`。名称相似的模型不视为同一个 checkpoint。

## 1. 三条不同的计算图

| 实际对象 | 已核实结构 | 六个研究机制的关系 |
|---|---|---|
| Pocket4 Laya 候选 | 22 层编码器、scorer、ACT 头；321,908,998 个存储标量，其中 3 个是 temperature buffer | ACT 表示接受父答案／升级处理；没有直接按 First-Passage、Reset、Call、Put、Belief、Continuation Q、NDU 命名的张量 |
| Fit53 WSP 模型 | 固定隐藏表示、Q147 与 Belief49，共 196 个头参数 | 可把共享权重的动作排序与参考价值安全集合联立求解 |
| HCSNQ001 | 166 参数、8 cell、40 active bins、8 age bins、10 logits | 边界、首达质量、等待年龄、Call/Risk 与读出参与动态；改动态参数后必须重放状态轨迹 |

源码：[既有 Laya ACT 绑定](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/a0555bae764a95c016500f6b67011e4c4ca72cb5/qualification/wsp_current_checkpoint_study_20261218_6016/POCKET4_ACT64_DIRECT_EDIT_ZH.md)、[HCSNQ001](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/9b849ab60cb26677831b3fcac409317093e9585e/codex-rs/hepta-neuron/src/hcsn_qvi.rs)、[时钟 checkpoint](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/9b849ab60cb26677831b3fcac409317093e9585e/codex-rs/hepta-neuron/src/continuous_time.rs)。本轮另行读回 Laya 原部署源码和 profile，并在 ACT adapter 中执行核对。

已有 Rust [weight_edit.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/9b849ab60cb26677831b3fcac409317093e9585e/codex-rs/hepta-neuron/src/weight_edit.rs) 已实现冻结特征的受限仿射编辑。本轮不将已有实现重新计为新成果。

## 2. 先判断编辑能否改变决策

二分类有效实数线性头的 margin 为 m=l₀−l₁。若可编辑输入为 h、矩阵变化满足 ||ΔW||F≤r，则 Cauchy–Schwarz 给出

\[
|\Delta m|\leq\sqrt2\,r\|h\|_2.
\]

该范围与决策门不相交时，无论闭式法还是增加梯度步数，都不能在该固定特征、掩码与实数范数集合内改变决策。Pocket4 的父 ACT 头范数约 0.82784139，r≈0.00413921；原门要求 m≥T log5≈4327.64，实际父头／当前特征的 margin 约 2514.87–2721.42，最有利移动不超过 14.84。20 个正标签中最小剩余门差仍约 1612.46。

这个全域不等式针对有效实数矩阵。原系统使用 F32 合并有效权重做预算、未合并两次 linear 做推理，所以存储、factor 字形、设备算术和中间有限值需独立检查。本次 30 个真实 F32 候选重载后全部仍为 0 次 ACT、名义成本 0.5；观测舍入误差不是任意设备和 factor 的统一浮点证明。

直接法、10／80／1000 步 PGD 和打乱标签几乎有相同 CE 下降。单温度校准下降更多，也没有改变成本。新增 400 个异类对的解析检查进一步显示：父头 AUC=0.4575，217 个错序对中 216 个在该实数预算内无法翻转，乐观 AUC 上界仅 0.46。这说明应优先处理表示／可编辑范围与目标的关系，不能把共同缩小 margin 当成语义能力提升。所有这些数据均为旧已暴露数据。

## 3. 严格保护的可行性

冻结上游，以 K 表示编辑输入列、R 表示目标输出增量、P 表示保护输入列：

\[
\min_D\|D\|_F^2,\qquad DK=R,\quad DP=0.
\]

令 N=I−PP†。可行当且仅当 R=R(NK)†NK；可行时最小范数解是 D=R(NK)†。证明为 DP=0 等价于 D=DN，再对 D(NK)=R 逐行取最小范数解。保护方向覆盖整个输入空间时只允许零编辑；NK 的有效奇异值很小时，所需参数范数可能极大。

必须区分保持旧输出、保持当前候选输出、保持参考策略真实价值。Pocket4 使用 X_PRICE(v−v_latest)=0 保持当前输出；Fit53 v2 使用 reference-value 安全集，允许部分输出／动作变化。低方差方向只能表达软保护，不能自动推出 DP=0。保存为 F32/F16 后必须重新验证。

## 4. 共享权重为什么要保护 reference 的逐状态价值

旧 joint196 v1 对 parent 安全，却允许比更好的 reference 退化。v2 改为在两个固定 law 下都保留参考价值。对有限 DAG，保留满足 Q_ref(s,a)≥V_ref(s) 的动作。若候选在每个状态选择公共安全集内的动作，由终端开始逆序归纳，非负转移概率保持子状态的不等式，再由安全动作条件得到 V_new(s)≥V_ref(s)。这是完整有限设计图上的结论。

编译时使一个安全 witness 的分数支配不安全动作；对 argmax 优先级更高的不安全动作要求正 margin。Belief 的 tanh 项使用固定中心的保守二次余项，形成 Q147／Belief49 的凸内近似。求解器仅提出参数，原有理数系数可行性、相对 parent 的参数范数及 reference 的 trust 条件、真实 F64 Actor 与全部状态价值独立验算。

原问题包含 36,348 个约束、19,943 个比较、8,202 个表示组、13,452 个状态、33 个世界和两个 law。这些旧设计数据能验证有限问题正确性，不构成新分布或实盘证据。外部终止、超时、数值不可行和科学不可行分别记录；失败中的未验收迭代点不能冒充成功候选。

## 5. 实际 NDU 定义与局部损失分开绑定

main [recursive.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/9b849ab60cb26677831b3fcac409317093e9585e/codex-rs/hepta-ndu/src/recursive.rs) 实现有限时域、标量、零噪声递归：

\[
U_k=\operatorname{project}_{[L,H]}(u_k+d_k U_{k+1}),\quad0\leq d_k\leq1.
\]

代码采用 FixedQ32、ties-to-even 乘法、事件顺序和范围检查，并记录投影次数。它并未自动给出学习后的 FBSDE，也不把传入 digest 当作外部真实结果或合法动作的证明。

ACT 接受／升级成本、PRICE Brier、Fit53 完整策略支付与产品递归 NDU 必须分别报告。递归控制的充分条件要求状态包含所需历史、同一目标／单位／时钟／外部 law／终值以及单调价值算子；无限时域还需收敛条件。满足这些条件时，T_new V_ref≥V_ref 可用于推出新价值非下降。有限样本 TD 残差或小权重范数不能替代它。

相关原始文献：[TRPO，ICML 2015](https://proceedings.mlr.press/v37/schulman15.html)、[High Confidence Policy Improvement，ICML 2015](https://proceedings.mlr.press/v37/thomas15.html)、[Data-Efficient Off-Policy Policy Evaluation，ICML 2016](https://proceedings.mlr.press/v48/thomasa16.html)。交易序列与递归 NDU 不能无条件继承这些论文的假设。

## 6. 六个机制的具体工作

| 机制 | 编辑入口 | 必须联合验证 |
|---|---|---|
| 状态表示 | 信息充分的冻结特征上的读出／校准；先查可分性与可达性 | 输入顺序、归一化、缺失历史、时间因果性；上游改变后重捕获激活 |
| First-Passage／Reset | 低维结构参数 | 同一时钟下首达分布、active／age／escape 质量、Reset 顺序、完整轨迹及状态缓存回滚 |
| Call／Put 或 Call／Risk | 联合通道读出、已声明的符号／尺度约束 | 该模型的实际通道定义；不能仅凭名称强加金融 parity；动态增益改后重放 |
| Belief | 概率校准、冻结读出、联合安全动作约束 | proper score、可靠性、动作和全轨迹效用 |
| Continuation Q | 共享读出与动作排序约束 | 目标所属策略、终止、收费、折扣和全部参考状态 |
| NDU 控制 | 同一全局效用下的安全动作／保守优势要求 | 原效用完整回放、成本与风险、独立结果观测和未暴露评价 |

## 7. REA 类流程与已有 HIA 的连接

[REA](https://github.com/morluto/rea) 提供可借鉴的 Agent 证据与工具组织方式，不是一种神经权重优化算法。Hepta 的候选应依次绑定：模型和数据身份 → 目标与可达性 → 有界构造 → 字节和有效权重预算 → 原前向／原动作门／原效用 → 保留或精确回滚。上下文、时钟、模型世代和状态缓存共同绑定。

现有 HIA cohort patch、原生 owner、MCP、saved-head 和 same-kernel restore 已有研究证据，ACT 接入应复用它们。Fit53 49 维 saved-head 不能冒充 ACT 的 256 维基头加 64 维未合并 LoRA。

GPT 提出可检验的电路假设、编辑范围和算法；数值执行器完成计算、舍入、事务和评价。电路功能判断需要重复干预证据。Python／Rust owner 或 NumPy 求解器仍参与时，应如实称混合实现。

成本至少分开统计闭式线性代数、标量搜索、解析梯度／Hessian、潜变量梯度、同层训练和完整网络训练。还要包括特征提取、失败候选、保存重放、Agent 调用和数据等待。toolkit 同 commit 测试是重验；FiLM 是恒等式实验；ACT 与 joint196 都复用旧暴露数据。只有冻结候选后的未暴露评价才支持新的泛化比较。
