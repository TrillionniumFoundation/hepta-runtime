# WSP29 数学域、证书与执行边界

本文是 [冻结协议](PROTOCOL_FROZEN.json) 的数学解释。源模型、旧 world、H 和点 law 的数值身份沿用 [WSP26 回执](../wsp26_fixed_policy_margin/evidence/cloud/run/RESULTS.json)。源码参考语义见 [既有 Belief49 理论](../wsp19_checkpoint_research/neuron/belief_linear_diagnostic/THEORY.zh-CN.md)；以下给出本次实际实现需要的完整证明。

## 1. 精确对象

输入母本 A 产生有限 binary64 特征 \(h_i\in[-1,1]^{48}\)，附加精确 bias 1，得到 \(x_i\in\mathbb R^{49}\)。每个存储的有限浮点数 \(v\) 使用 Python Fraction(v)，解释为该存储字对应的精确有理数，不解释为原数学计算未舍入的值。

标签在两提交都合法时来自

\[
d_i=\operatorname{Fraction}(\widehat U_{L,i,1})
 -\operatorname{Fraction}(\widehat U_{L,i,0}).
\]

只有 \(d_i\ne0\) 的行进入 G；\(y_i=\operatorname{sign}(d_i)\)，\(G_i=y_ix_i^\top\)。帽号提醒读者：这里是冻结 point graph 存储的模型期望值。该定义并未给 CTMC 矩阵指数的未舍入值提供新误差证明，也不提供未知 true law 覆盖。

时间、mask、public/state、law、gap、最优 terminal 集合在生成 G 前绑定。每个 law 内跨两个 world 共用同一 B；joint 将两个 law 的严格目标连接，不把 law 添进 x。原浮点位串 hash 与数学值 hash 分开，因此 +0/−0 可保留不同位身份但属于同一数学特征。

## 2. 严格分离与归一化 LP

对有限非空行集，定义

\[
T^*=\max_{\|\beta\|_\infty\le1,\ -1\le t\le1}
 \{t:G\beta\ge t\mathbf1\}.
\]

可行集合非空且紧，\((\beta,t)=(0,0)\) 可行，所以 \(0\le T^*\le1\)。

若存在任意实数 \(\bar\beta\) 使每行 \(G_i\bar\beta>0\)，有限性保证
\(m=\min_iG_i\bar\beta>0\)。令
\(s=\max(1,\|\bar\beta\|_\infty)\)，
\(\beta'=\bar\beta/s\)，\(t'=\min(1,m/s)>0\)，便得到归一化 LP 的可行点。反之，LP 的正 t 可行点本身是严格分离向量。因此

\[
T^*>0 \iff \exists \beta\in\mathbb R^{49}:G\beta>0.
\]

这是齐次方向问题，单位盒不是以父 B 为中心的编辑预算，也不把其它 Q147 实验的预算移给 B。若严格目标为空，所有约束真空成立，报告 \(T^*=1\) 且 vacuous，不称能力证书。

## 3. 精确正证书与下界

实际 returned beta 先检查长度和有限性，再逐存储字转 Fraction。记其精确最小 margin 为 m。仅当 \(m>0\)，才给出严格正证书；同一规则也应用于已经存在的 parent B。

尺度 \(s=\max(1,\|\beta\|_\infty)\) 给

\[
L=\min(1,m/s)\le T^*.
\]

此尺度变换在有理数域内精确成立；它不是实际重新序列化的模型，因而不声称变换后的词能逐位存回 binary64。严格方向证书本身仍由原实际 binary64 beta 的精确值给出。

若 m≤0，报告该候选的 signed margin 和正/零/负行数，但不称候选可行。报告通用下界 0 的理由单独标为 \((0,0)\) 可行；没有把失败候选的 margin 静默截成 0 并冒称它通过。

## 4. 精确负证书及其完备数学判据

若找到

\[
\lambda_i\ge0,\quad \sum_i\lambda_i=1,\quad
\sum_i\lambda_iG_i=0,
\]

则任何严格正 \(G\beta\) 都会使
\(\sum_i\lambda_iG_i\beta>0\)，与左侧等于零矛盾。

反过来，令 C 为有限点集 \(\{G_i\}\) 的凸包。若 \(0\in C\)，凸组合定义立即给出上述 lambda。若 \(0\notin C\)，C 紧且凸，存在最小欧氏范数点 \(v\ne0\)。对任意 \(w\in C\)，考虑
\(\|v+\epsilon(w-v)\|^2\)，在 \(\epsilon=0\) 的右导数非负，得到

\[
v^\top w\ge\|v\|^2>0.
\]

取 \(w=G_i\)，\(\beta=v\) 同时严格分开所有行。因此 exact positive beta 与 exact negative lambda 是互斥且在数学上穷尽的两种证书。实际有限资源提取程序则不保证找得到其中之一，允许 unresolved。

bias 坐标为 y，故负证书还有
\(\sum_{y=+1}\lambda_i=\sum_{y=-1}\lambda_i=1/2\)。
两类 h 的凸组合相交即能阻止 affine 分离；不需要存在单个完全相同的 h。XOR 手算资格正是无 alias 的此类例子。

若两个 x 数学值相同、标签相反，两个 G 互为负数，只有这两行各取 1/2 即给最短证书。此结论只针对这组标签与输入合同。特别是跨 law 相反标签不能自动解释为 encoder 缺陷，更不能推出共同 retained-value 策略不存在。

## 5. 任意归一 dual 的可靠上界

对任意精确非负、和为 1 的 lambda，任意可行 beta,t 都满足

\[
t\le\min_iG_i\beta\le\lambda^\top G\beta
 \le \|G^\top\lambda\|_1.
\]

最后一步来自单位盒的支持函数。再结合 t≤1 得

\[
U(\lambda)=\min(1,\|G^\top\lambda\|_1)\ge T^*.
\]

不要求数值求解器的 dual 正确或最优。实现把有限 numerical marginals 的负数部分转换为精确 Fraction，截到非负并精确归一化，便足以给有效 U。若没有合法正总质量，则只使用 cap1。

\(U=0\) 等价于此合法 lambda 的精确 stationarity，和通用 L=0 一起证明 \(T^*=0\)。\(U>0\) 即使为极小的正有理数，也不能证明无界不可分；取更大无界 beta 可以放大非零残差。因此代码绝不使用 residual tolerance 作无界负证书。

## 6. 一次 exact RREF 的提取规则

设初始 lambda 是 numerical dual 裁剪并精确归一化的结果。固定
\(S=\{i:\lambda_i>0\}\)，保留原行索引顺序，不采用事后阈值。要求解

\[
M z=b,\qquad
M=\begin{bmatrix}G_S^\top\\\mathbf1^\top\end{bmatrix},
\quad b=(0,\ldots,0,1)^\top.
\]

算法按固定列顺序消元，每列选剩余行的第一个非零 pivot，使用 Fraction Gauss–Jordan 消元。消元结束后：

1. 零系数行对应非零 RHS：本支持上的 exact 系统不一致，返回 unresolved。
2. 每个非 pivot 列保留初始归一 lambda 对应的精确值。
3. 每个 pivot 值由 RREF 方程唯一回代。
4. 将结果嵌回全长 lambda，再独立重新验证非负、和为 1、全部 49 个 stationarity 等式。

只要有负权重或任何等式失败，就不发负证书。不换支持、不尝试另一个自由变量值、不修改 primal，也不再调用 LP。这可能错失存在的负证书，但不会把近似解冒充证明。

资源边界为最多 2008 个支持点、50 个方程、分子/分母最多 65536 bit、行/消元边界检查的 30 秒 wall budget。对资源上限的拒绝保留 unresolved，不解释成数学无解；wall 检查不是强制外部 kill，单次有理数操作可能越过检查点。协议将这一实现边界明确记录。

## 7. 数值路径与数学路径分开

每个非空问题仍只有一次 HiGHS LP；其状态、数值 t、iterations、运行时间与 beta 是否可用单列记录。exact alias 在它之前检查；已有 alias 不取消这一次预声明数值调用。正证书来自 parent 或返回 beta，负证书优先次序为：

1. 两行 exact alias；
2. 已经精确 stationarity 的归一 numerical dual；
3. 没有正证书、没有上述负证书时的一次 exact 支持重构。

同时出现精确正负证书会触发程序失败；L>U 也会失败。成功写入 RESULTS 只表示诊断流程完成，status 必须按各问题的 strictly_affine_separable / not_strictly_affine_separable / unresolved / vacuous 单独读取。

## 8. 不能跨越的模型语义边界

原模型的 ideal terminal 分数为

\[
\ell=x^\top\beta,\quad p=\sigma(\ell),\quad
(q_{\rm STOP},q_0,q_1)=(0,1-2p,2p-1).
\]

在理想实数语义中，submit1 相对 submit0 的方向与 \(\ell\) 同号，因此 \(y\ell>0\) 回答本诊断的方向问题。但它没有比较固定 continuation Q。完整策略可能继续等待、读取或修复；修改 B 后的策略值必须重新算，不能由局部方向推断 NDU 增益。

此外，
\(\max(q_0,q_1)=|\tanh(\ell/2)|\ge0\)，所以 STOP 无法对两提交有严格正 margin。只有 terminal tie 且所有合法 continuation Q≤0 时，它才可能按原索引规则获胜。这是原对称 terminal payoff 的表示能力边界；共同正费用下的 abstention band 是新增合同，需要另行修改 payoff/forward，并非本轮宣布线上 bug。

本证明解释的是存储 H 的理想 affine 点积。机器点积顺序、clip、sigmoid 舍入、argmax tie 仍须分别验证。很小正 logit 的 sigmoid 可舍入成 0.5；本轮既不写入 B，也不产生“机器完整 forward 已通过”的新结论。

目标是固定 deadline 的 endpoint 符号，不是 lower/upper first passage、ever-hit 或 reset 过程的事件概率。改变事件定义需要新标签/状态合同，不能把不同事件混合后将矛盾归咎于 B。

## 9. 已执行的资格范围

[QUALIFICATION.json](QUALIFICATION.json) 的 27 项检查包括正证书及精确缩放、零/负/nonfinite beta、±0 alias、同标签 alias、无 alias XOR 负证书、极小非零 stationarity 的保守解释、一次精确支持重构、固定自由值导致负权重、精确不一致、support/分数位长拒绝、缺失/零/非有限 dual、裁剪归一、非法 lambda、三类 terminal 标签、跨 law 范围、空目标与一个 4 行 XOR LP。

没有真实 checkpoint 读取、实际模型 forward、实际 1004 行求解、参数安装、训练或未来数据选择。资格验证的是证书实现和固定诊断控制流；真实 H/标签是否给出可达性证书由后续冻结执行记录回答。

