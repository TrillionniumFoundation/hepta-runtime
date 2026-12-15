# Hepta 固定 Q-head 间隔问题：直接求解与投影梯度的公平对照提案

## 状态与可回答的问题

这是**待审设计**，没有运行新优化、读取真实参数数组、生成候选、调用主机/provider、执行前向或 DP，也没有更新 Git ref。它不修改 Q26、WSP32、既有四臂实验或已经冻结的 32-world 四臂协议。本提案只允许未来在**已经暴露的 old1004** 上进行一个新的、独立命名的优化器对照；新世界、种子、策略搜索及生产采用均不在范围内。

所问的问题是：在同一母本、同一固定表示、同一目标动作、同一参数盒与间隔目标下，线性规划和确定性投影超梯度上升，分别能以多少实际成本达到什么可核查精度。投影超梯度是非光滑凹目标对应的梯度方法；不能把它称作全网络训练，也不能由一个基线的表现推出所有梯度方法都较差。

更大的间隔不自动增加策略收益。若两种方法在全部声明状态上实现同一个目标策略，它们在相同有限图上的值必然相同。本实验能比较实现率、数值余量、证书精度、失败类型与成本，不能把这种差异重新命名为 GPT 自主发现能力、NDU 全局最优或新增泛化收益。

## 1. 为什么不能直接拿旧 GD20000 对比 Q26

旧 \`fresh_law_audit\` 的直接岭回归与其自己的 GD20000 是同目标、同数据、同支持的控制。其 GD 从零增量开始，对三个 49 维正规方程分别做 20,000 次更新，步长为该系统最大特征值的倒数；报告的标量更新/向量更新口径需要保留。它优化的是

\[
\sum_{j=1}^{3}\left\{\frac12\sum_i W_{ij}
[H_i(\theta_{A,j}+\delta_j)-y_{ij}]^2+
\frac{\lambda}{2}\|\delta_j\|_2^2\right\},\qquad \lambda=10^{-3}.
\]

数据是原 TRAIN_PUBLICS 中事前固定的前八个训练世界，目标是母本 A 在其存储 T/C law 下的 anchored continuation values。这里没有 Q26 的统一最小动作间隔目标，也没有 Q26 的 \(\ell_\infty\) 盒投影。其代码还明确说明原研究不是等墙钟花费比较。[S6](https://github.com/TrillionniumFoundation/hepta-runtime/blob/0bfce6fa40371d28adb6ab98288328a9e6ce95ff/examples/wsp19_checkpoint_research/neuron/fresh_law_audit/run_audit.py) [S7](https://github.com/TrillionniumFoundation/hepta-runtime/blob/0bfce6fa40371d28adb6ab98288328a9e6ce95ff/examples/wsp19_checkpoint_research/neuron/fresh_law_audit/PROTOCOL_FROZEN.json)

Q26 使用的是两个已经暴露的世界、1,004 个状态、固定 oldguard 动作及 1,500 个可编辑比较。147 个支持词相同，不足以消除目标、训练数据、约束和评估信息的差异。因此，旧 GD20000 的结果保留为旧岭回归研究；**不能移到新表格中充当 Q26 的公平梯度基线**。[S1](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/PROTOCOL_FROZEN.json) [S2](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/run_margin.py)

## 2. 明确选用哪一份 H，禁止混合历史问题

建议新对照使用已持久化的 **WSP30 current-profile snapshot**，其 row 构造和当前 H 已由 WSP32 单独验证。两个算法都用这份快照的一模一样的输入包。这样不需要为了优化器比较重新生成世界或调用模型准备特征，也不假装当前 H 就是原 Q26 的 H。[S8](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/PROTOCOL_FROZEN.json) [S9](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/evidence/host/run/PROBLEM.json) [S11](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/snapshot_io.py)

| 身份 | 原 Q26，仅作历史对照 | 本提案的 current snapshot |
|---|---|---|
| A 的 SHA256 | 101a9cce783aff9cabd2d7a6ad91b5760348d416a6e0481989a9985819ca4b67 | e16fdc6dc441edd9a25c78a3386c8a53b1954776fe80973ea67b314467760099 |
| 精确 RHS 的 SHA256 | a3cdae10c9bc7a71a6117efc309e06cee8a789d2020383155e393996261c4227 | 7479f18b08ba93335321998b3f4138509a7f774a7eeded4059f6aacfbd2b9e27 |
| 行元数据 SHA256 | a9ec6123e28b5596799027c8b32a0cfdc2b213dfadd39d7641c0a94d2206fa4f | 相同，仅表示行/动作对应关系相同 |
| H / 执行平台 | 原 Q26 身份 | WSP30/WSP32 单独绑定的当前身份 |

矩阵/RHS 不同，故不能把旧 Q26 的上界数值或 solver 时间当作新问题的结果。旧精确对偶、旧解、旧 Q26 候选及旧 GD 系数都不得输入任一优化器或用于步长选择。若将来需要复现原 Q26 算法问题，应另绑定原 A、b、H 的完整原始数组；当前快照不能自动替代它。[S4](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/evidence/cloud/run/PROBLEM.json) [S9](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/evidence/host/run/PROBLEM.json)

固定母本 gzip SHA 为 \`f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd\`，canonical SHA 为 \`a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2\`。快照 ZIP 是 440,923 bytes / \`3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f\`。必须逐成员核其 19 个成员及内部 manifest，不能仅相信一个传入的摘要字符串。[S8](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/PROTOCOL_FROZEN.json) [S11](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/snapshot_io.py)

只加载其中两个 world、20 个已存数组、固定 state order/mask/target、四个已存 point-law 图。构建本次 common packet 时核 current A/b/row hashes；这个新包的完整 SHA、b64 的 SHA、实现源码和执行镜像仍需后续单独冻结。当前文档因此不可执行。完整 feature pipeline 身份必须包括父模型、public/state 编码、表示/投影源码、宽度、generation、数值库与 dispatch；tokenizer 的 typed NA 仅适用于此冻结的纯数值路径。权重 SHA 不能代替这些身份。

## 3. 相同数学对象、两层参数域和相同验收

令 \(\theta\) 是母本前三行 Q-head 的 147 个存储 F64 词。第四行 Belief 的 49 个词和其他参数固定。每个 \(h_s\) 有 48 个隐藏量与常数 bias 1。对可编辑动作 \(a\in\{1,2,3\}\)，

\[
q_a^{\rm aff}(s;\delta)=\sum_j
 F(h_{sj})[F(\theta_{aj})+\delta_{aj}].
\]

固定终端动作 \(0,4,5\) 的分数分别取已存完整前向输出的 Fraction；旧 Q 分数由精确点积重建，不能使用“已舍入旧 Q 输出加 Hδ”替代。对目标 \(g\) 与竞争者 \(a\)，构建
\(a_i^\top\delta+t\le b_i\)，其中 \(b_i=q_g^{aff}(s;0)-q_a^{aff}(s;0)\)，竞争者块为 \(+h\)，目标块为 \(-h\)。1,284 个双方均固定的比较在优化前单独检查。[S2](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/run_margin.py) [S10](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/gate_rows.py)

使用 Q26 原半径：

\[
R_0=1/16-2^{-32},\quad
R=R_{\rm work}=R_0-2^{-32},\quad
m=2^{-16},\quad m_{\rm machine}=2^{-17}.
\]

两个算法的公共工作问题是

\[
C_R=[-R,R]^{147},\quad
f(\delta)=\min\{1,\min_{1\le i\le1500}(b_i-a_i^\top\delta)\},
\quad F_R^*=\max_{\delta\in C_R}f(\delta).
\]

这是 Q26 证书中使用的 **signed capped max-min**。为使两算法在零编辑不可行时仍有同一完整目标，本提案的 LP 采用 \(t\le1\)、不设下界的 signed 扩展；投影方法也优化这个 f。与原 Q26 数值 LP 的 \(t\ge0\) 区别必须明记：若 \(F_R^*\ge0\)，最优值相同；若 \(F_R^*<0\)，原非负 t 问题不可行。负 f 始终不能当作原 Q26 可行 primal。本提案不修改原 Q26 求解器或旧结论。[S3](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/certificate.py) [S5](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/MATH_NOTES.md)

两算法共用一次、事前声明的最终 box projection，记录投影前/后的词和违反量；这不是看验证结果后的修补。之后各生成且仅生成一个 checkpoint：

1. 将已投影的 F64 增量加入同一个父本，只允许前三个 Q 行变化。
2. canonical JSON 编码、gzip 写入、重读；核全体参数支持和 196-word head 身份。
3. 定义 \(\delta^{actual}=F(\theta^{new})-F(\theta^{old})\)，不是先浮点相减。
4. 检查 actual delta 在 \(R_0\) 中、旧 Frobenius cap、Belief/所有非支持数据不变。
5. 用精确 actual delta 计算间隔；仅当原结构/有限性/支持/实际盒合格，做同一完整前向和固定图评估。即使间隔失败，也保留其前向/值诊断；不据此产生第二个候选。
6. 任一失败均保留，不重试、不改步长、不 rescale、不混合父本、不返回“母本通过”冒充算法候选通过。

完整原 gzip 必须保留；不将重新序列化视作原文件逐字恢复。这里的候选是离线新文件，整个比较不写生产采用指针。

## 4. 两个优化器与信息公平

| 约束项 | 直接 LP | 投影超梯度 |
|---|---|---|
| 输入 | 同一 sealed A、精确 b、同一 b64、目标/域 | 完全相同 |
| 外部 warm start | 无；禁止旧解/旧对偶 | \(\delta_0=0\)；禁止旧解/旧对偶 |
| 内部迭代 | 单次 HiGHS；内部 presolve/basis 计入成本 | 全 1,500 行，每步选择计算间隔最小行 |
| 推荐输出 | 本次 solver 唯一返回的有限增量 | 完成 K 步对应的 \(\delta_0,\ldots,\delta_{K-1}\) 精确平均再转 F64 |
| 统一候选包装 | 一次公共 projection、一次写入/重读 | 相同 |
| 评价信息回流 | 禁止 | 禁止 |
| 模型反传 | 0 | 0；仅线性 Q-head 的显式超梯度 |
| 外部候选选择 | 只评唯一预先规定的推荐；无择优 | 相同 |

平均输出是算法事前定义的一部分，不从末迭代、最好迭代和平均值中看 NDU 选择。两个 worker 使用字节相同的 common packet，隔离输出，在两者输出封存前不读取对方结果。输入包不含新世界、原 Q26 候选、historical solver witnesses 或价值评估数组。相同时间**上限**不等于强制相同时间消耗；提前结束或 timeout 都是结果。

HiGHS 采用单次 \`linprog(method="highs")\`，相同固定 F64 A/b64、presolve=true，primal/dual tolerance \(10^{-9}\)。不依赖其 success/infeasible 字样证明数学结论。LP 内部初始 basis 不声称可由 \(\delta_0=0\) 控制。

投影方法无随机数、无 minibatch、无 momentum、无额外 CE/Brier/ridge 项：

\[
i_k=\operatorname{firstargmin}_{i\in\{1,\ldots,1500,cap\}}
 \widehat c_i(\delta_k),\quad g_k=-a_{i_k},
\quad \delta_{k+1}=\Pi_{C_R}(\delta_k+\eta g_k).
\]

cap 行为 \(c_{cap}=1,a_{cap}=0\)，最小值平局固定按行序取首项。这里的行 tie 与模型动作 first-tie 是不同概念。

固定 \(N=16384=128^2\)，\(\eta=R/128\) 是可精确表示的二进制数。不按旧解、间隔结果或验证值调步长。每步候选查询使用冻结、单线程的优化 FP64 GEMV，再做 b64−Aδ；不强制用逐元素 Python 循环而给梯度基线制造实现上的劣势。绑定具体 NumPy/BLAS 二进制、布局和 dispatch。允许符合下节误差模型的 reduction tree/FMA；若其算术前提无法证明，只保留最终 exact 证书，不伪称机器收敛界已证。输出平均用 F64 迭代词的精确 dyadic 累加和除以 K，避免在线浮点平均产生未记账的误差。超过共同软时限只能在完整步结束时停止；硬截止前没有完整合法输出则记无候选。缺失、半步或 UNKNOWN 不当成完成。

## 5. 凹性与投影上升误差界

### 5.1 凹性和理想实数迭代

每个 \(c_i(\delta)=b_i-a_i^\top\delta\) 仿射；cap 也仿射。对 \(0\le\lambda\le1\)，

\[
f(\lambda x+(1-\lambda)y)
=\min_i[\lambda c_i(x)+(1-\lambda)c_i(y)]
\ge\lambda f(x)+(1-\lambda)f(y).
\]

故 f 凹且分段线性，一般不可微。若 i 是真 active 行，\(g=-a_i\) 满足
\(f(z)\le f(x)+g^\top(z-x)\)，是超梯度。不存在这里之外的非凸 hidden 训练问题。

冻结 H 的每个坐标绝对值不超过 1，偏置为 1；每行 a 至多涉及两个不同的 49 维块。需在未来输入准备中实际核这项条件。于是 \(\|a_i\|_2^2\le98\)、\(\|a_i\|_1\le98\)。零初值到任意最优点的距离平方至多 \(147R^2\)，盒直径至多 \(2R\sqrt{147}<26R\)。

投影非扩张性给出

\[
2\eta(F_R^*-f(\delta_k))
\le\|\delta_k-\delta^*\|_2^2-\|\delta_{k+1}-\delta^*\|_2^2+\eta^2G^2.
\]

求和并用凹性，\(\bar\delta_K=K^{-1}\sum_{k<K}\delta_k\) 满足

\[
F_R^*-f(\bar\delta_K)
\le \frac{147R^2}{2\eta K}+\frac{98\eta}{2}.
\]

在完整 N 步和上述步长下，这个保守界为 \(245R/256\)，远不能自动保证达到 \(2^{-16}\)。它是最坏情况上界，不能用来预报实际 gap，也不能因为上界大而说梯度必然失败。一般取 \(\eta=R/\sqrt T\) 有 \(245R/(2\sqrt T)\) 界；理论上随 T 缩小，但本实验不会为追求最坏界无限追加计算。

### 5.2 从理想迭代到可检查的机器误差

不能直接把上一节作为 NumPy 实际迭代定理。未来实现若满足 round-to-nearest binary64、无 FTZ/DAZ、无混合精度或近似乘法、无 overflow，并且每行 GEMV 将每个项恰好使用一次、其乘/加 reduction tree（含最后 RHS 相减）有不超过 294 个舍入算子，FMA 按更少的舍入计，令 \(u=2^{-53}\)、\(\nu=2^{-1074}\)、\(\gamma_n=nu/(1-nu)\)，可用保守单行 oracle 界

\[
\epsilon_i=|F(b^{64}_i)-b_i|
+\gamma_{294}\left(|F(b^{64}_i)|+R\|a_i\|_1\right)
+\frac{294\nu}{1-294u},\quad \epsilon=\max_i\epsilon_i.
\]

它包括 RHS 舍入与乘/加/减的 reduction tree 误差；cap 行误差为零。这个保守界不要求串行左结合，但需要上述实际运算结构。选中的计算最小行在真 f 上至多偏离 \(2\epsilon\)，故是 \(2\epsilon\)-超梯度。若一个实现不能证明这些算术前提，必须把**机器迭代理论界**标为未证，仍可独立验证最终 exact primal/dual；不能假装 profile 名称证明了算术。

对一次乘加后 clip 的坐标误差可取
\[
e=\gamma_2(R+\eta)+\frac{2\nu}{1-2u},\quad \zeta=13e,\quad D=26R.
\]
clip 边界是原样 F64，因此实际迭代仍在盒中且与理想投影距离至多 \(\zeta\)。同一 telescoping 推导给出

\[
F_R^*-f(\bar\delta_K^{stored})
\le \frac{147R^2}{2\eta K}+\frac{98\eta}{2}
+2\epsilon+\frac{D\zeta}{\eta}+\frac{\zeta^2}{2\eta}.
\]

对精确平均到 F64 推荐值的误差 e_avg、推荐值到实际存储差的误差 e_ser，逐行计算
\(E(e)=\max_i\sum_j |a_{ij}|\,|e_j|\)，再加 \(E(e_{avg})+E(e_{ser})\)。这些数未来都由精确 Fraction 算术报告。此额外界不替代实际盒检查，也不把越出 work box 的 actual delta 称作该盒的可行点。若超时仅完成 K<N，必须代入实际 K，不能展示 N 的界冒充已执行。

## 6. 两种方法都交精确 primal、违反量和 dual

对任一盒内实数向量 d，计算
\(L(d)=\min(1,\min_i(b_i-a_i^\top d))\)。
分别报告推荐向量在 R 中的证书，以及 actual delta 在 R0 中的证书。RHS 始终用原 Fraction；数值 b64 只供数值优化。

令 cap 扩展后的 \(p_i\ge0,\sum p_i=1\)，则任意盒内 d 有

\[
f(d)\le \sum_i p_i c_i(d)
\le p_{cap}+\sum_{i=1}^{1500}p_i b_i+
R\left\|\sum_{i=1}^{1500}p_i a_i\right\|_1.
\]

因此取该式和 1 的最小值为 \(U_R(p)\)。这是任意有效 simplex witness 的弱对偶界，不要求最优乘子或零残差。绝不能省去 \(R\|A^\top p\|_1\)。[S3](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/certificate.py)

LP 的 witness 由本次返回的 <= 行 marginal 逐词转 Fraction、取负后截断为非负并精确归一化构造；无有效质量则用 cap=1 的平凡 witness。投影方法可直接用本次 active-row 整数计数除以 K（含 cap），所以它也能提交独立上界，不必先借 LP 答案。

各算法先报告**自己的** upper/gap。两输出封存后，还可以仅作报告取 \(U^{shared}=\min(U^{LP},U^{PG},1)\)，给双方相同参考上界；必须标注共享了另一算法证书，不能把它当该算法独立产出的证明或回流给优化器。这里没有追加求解。

| 报告 | 定义与限制 |
|---|---|
| signed margin | 保留负值，不截断为零 |
| 原非负 t 可行性 | 只有盒内且 L≥0 才为 true |
| required-margin 违反 | max(0,m−min editable margin)，另报违反行数 |
| box 违反 | 原始推荐、最终投影、actual 三者分别报告 |
| gap | signed max-min gap 与原非负 primal-dual gap 分开；后者仅 L≥0 可报告 |
| 严格排除 | 仅 U_R0<m 排除 R0 中该固定策略的要求；U=m 不排除 |
| work 与 actual | U_R−L_work 与 U_R0−L_actual 不混为一个数 |
| 数值求解器 residual | 单列诊断，不代替精确违反量 |

两半径不同本身可以引入最多 \(98(R_0-R)\) 的最优值差：将任意 R0 内向量 clip 到 R，各坐标变化不超过 \(R_0-R\)，而 f 对 \(\ell_\infty\) 的 Lipschitz 常数至多 98。报告该已声明的 reserve 项，不能把这部分误算成某优化器的不足。

## 7. 严格 first-tie 与 NDU 的必要边界

动作选择保留原最小 index 优先。目标 g 与竞争者 a 比较时，g<a 可允许精确平局，g>a 则必须严格胜出。t=0 只给闭域，不能证明后一情形。符号反例：两个状态共用分数 \((0,\delta)\)，第一目标为动作0、第二目标为动作1；闭域最大间隔 \(\max_\delta\min(-\delta,\delta)=0\)，却没有 δ 同时实现“第一选0、第二选1”。这是推导示例，没有运行新 toy，也不宣称该反例在 Hepta 数据中存在。

正的统一间隔足以处理可编辑行的严格性；固定终端之间的错误则根本不能由 Q-head 修复。机器分数另按两个输出词分别转 Fraction 后相减、检查 \(2^{-17}\)，并检查所有 action/mask/terminal words。ideal affine margin 不是跨平台前向误差界。[S5](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/MATH_NOTES.md) [S10](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/gate_rows.py)

对于任一冻结的 learned 或 independent point-law DAG，设候选都实现同一策略 \(\pi\)。终端状态按相同 reward 定义得相同值；若后继值相同，所选动作的同一转移概率、branch fee 与 reward 给出同一前驱值。沿 DAG 逆序归纳即得每个状态的值完全一致。故两种实现若均通过完整目标动作门，它们的冻结 NDU 值、该图上的费用与 occupancy 也一致；增加 margin 只改变表示余量，不能声称又赚了一次旧 guard 的收益。[S14](https://github.com/TrillionniumFoundation/hepta-runtime/blob/0bfce6fa40371d28adb6ab98288328a9e6ce95ff/examples/wsp19_checkpoint_research/neuron/robust_law_followup/run_followup.py) [S16](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/RESULTS_REPORT.zh-CN.md)

这里的 NDU 指当前冻结**加性期望 terminal reward 减 branch fees**特例及原归一化 point graph。分别报告两个世界×两个固定 law 的根值和相对母本的逐态变化，不把逐态取最坏 law 的 Bellman 递推冒充“开局固定未知 law”的全局目标。未知 law、一般非加性 NDU、真实交易收益、tail risk/最大回撤不在此证明内。

风险表至少包括四组根 ΔV、四组逐态最小 ΔV/负值数量、共同策略的 action mismatch、原 tie 违反、terminal/Belief/非支持词不变性、实际 \(\ell_\infty/\ell_2\) 改变量和机器 margin。可以报告四组根的最小值与等权均值，但均值不能覆盖任何单组失败。不报告未计算的 CVaR、VaR 或回撤。一次固定拟合没有跨 seed 显著性检验。

## 8. 具体资源上限、计数与信息预算

全部数值执行仍待源码、common packet、环境、资格与 root GO 后另行授权。建议未来只做一个 paired attempt：

- 优化器两个 fresh CPU worker **顺序执行**；每个 1 CPU、1 GiB、CPU hard 60秒、wall hard 90秒，共同 soft wall 50秒。LP 至多1调用；投影至多16,384个完整步，截止只使用完整返回结果。
- common 输入准备：1 CPU、2 GiB、CPU60秒、wall90秒；0前向/新表示/新世界/DP。只加载一次已存20数组及1份父 checkpoint，不调用原 prepare_world。原 snapshot_io.worlds 包含值计算，不能不加区分整段调用而漏记 DP。
- 每个候选的固定验证：1 CPU、2 GiB、CPU180秒、wall240秒。各至多1,004次原完整 predict及1,004次由返回 mass/bank 重算的单层 H audit；合计至多2,008+2,008。不重跑父本 forward，不生成新训练样本。
- 四个母本 graph-value cache各算一次，加两个候选的八个图：至多12次 Fraction normalized DP；可另列至多12次原 raw/float DP诊断。没有最优策略 DP、policy improvement、额外验证候选或新 holdout。
- 聚合证据至多1CPU/CPU30秒/wall60秒；整个 paired job CPU总上限600秒、wall900秒、峰值2GiB、公开+私有新证据总量64MiB。各 phase 与 whole-job guard 同时适用，不能把剩余预算移给失败的 arm 重试。
- GPU、模型反传、新训练种子、新 compiler build、新 native 调用、生产注册/采用均为0。优化 CPU 资源优先考虑 HeptaRuntime 的 Colab/Kaggle，同一 packet/镜像；完整前向必须在通过冻结 profile 的执行器进行，不能为了迁移而换 H 或放宽比较。不能匹配 profile 则记未就绪。
- 没有“运行满某时长”的目标。完成固定工作即停止；硬截止、故障或 UNKNOWN 保留原执行身份，不自动补投。

完整 N 的投影理论上限为 3,612,672,000 个逻辑系数乘法及至多同量的逻辑累积加/减、2,408,448 次坐标更新尝试；这些是预算推算，不是已消耗 FLOPs。实际 K、实际 active count、始发/返回调用及各 phase CPU/wall/峰值内存必须记录，不能只写“20k steps”。

## 9. 如何公正报告端到端成本

将数据准备和继承的标签成本藏起来，会使任何解法显得更快。报告至少分开：

1. 取回/验证原父本与快照、环境准备、公共 A/b 构建；
2. 优化器自身时间、真实调用/步数、终止原因；
3. 公共 projection、序列化/重读、exact primal/dual；
4. 完整前向/H审计、固定图值、证据打包与传输；
5. 既有特征与 oldguard 标签生成的继承成本及来源。

本次如果复用历史快照，**增量成本**可以很低，但从零生成表示/目标的成本不是零。没有完整祖先收据就把 cold-from-checkpoint 总成本标为“未完整测量”，不能拿旧 .066秒 solver 时间代表全部流程。[S16](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp26_fixed_policy_margin/RESULTS_REPORT.zh-CN.md)

paired 总成本只计 common 一次；模拟单独使用某算法的成本须给该算法加上全部必要 common 成本。可另列一半摊销，但不能只对其中一方摊销。记录固定顺序、同机 profile、OS缓存/库初始化及外部负载限制；单次 paired 样本不支持稳健的墙钟倍数因果结论。

## 10. 实施前仍需闭合的门

当前交付是可评审的数学说明与有界 JSON，**不是运行许可**。后续必须先：

1. 将上述新 harness、优化 FP64 oracle 及其数值契约、精确 dyadic 平均、证书和计数实现逐字封存并静审；没有把旧实验包装成新执行。
2. 用已指定快照做独立、有界的输入准备并冻结 common packet 全部 SHA、b64 SHA、实际成员 identities和完整 feature/profile owner。两个 arm只拿同一包。
3. 对实际机器算术前提作有界资格；若只能证明最终证书，明确不声称已得到机器迭代误差界。
4. 由 root 审核源、资格、common packet、目标/法律则边界与完整唯一请求，再给 paired execution GO。

不论哪一方获胜，都要保留失败、无证书、timeout和所有四组价值结果。若两方实现同一目标而 NDU 一致，正确结论就是“达到同一策略质量所需的数值优化成本不同”；不能用同一个固定策略实验回答状态表示、Belief、Reset 或未知 law 的全局修复问题。
