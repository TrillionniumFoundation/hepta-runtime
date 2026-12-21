# Q147 新方向：基线优势、自由安全动作与可达目标

本稿只有理论和实现规划，尚未编译实际约束、提取新优势、选择新目标、求解LP、构造权重或运行模型/Actor/head/DP。新方向在147维可编辑空间中寻找候选，不再把576→939b这一条固定分数线当作整个参数空间。

默认基线是已保存576点（artifact SHA256：57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156），Belief49及upstream沿用其原R3固定身份。拟保护old49与已经暴露的Fresh6全部128世界；实际ID、state和law以原manifest冻结，不能拼接local index。这一默认基线不自动保证保留939b在old49的每项额外收益。

## 1. Bellman优势与模型分数分开

\(Q_\ell^{\pi_0}(s,a)\) 表示在原支付/转移律下采取动作a、然后遵循基线的精确动作价值；模型的Continuation Q输出记为 \(z_q(s,a)\)。二者不能仅因名字相同就视为一致，更不能把logit升高当成真实价值升高。

令
\[
A_\ell^0(s,a)=Q_\ell^{\pi_0}(s,a)-V_\ell^{\pi_0}(s).
\]
终止动作直接使用原支付；续行动作严格沿用原求值器
\[
Q_\ell^{\pi_0}(s,a)=\sum_{(p,s',f)}p\bigl(V_\ell^{\pi_0}(s')-f\bigr).
\]
概率归一化、零概率边、合法mask、终止和费用均不改变。先把保存的全部baseline值代入原Bellman式；这是保存值的算术核对，不是新策略DP。

定义两律共同坏动作：
\[
B(s)=\{a:\exists\ell,\ A_\ell^0(s,a)<0\},\qquad a_0(s)=\pi_0(s).
\]
合法固定数据应满足 \(A_\ell^0(s,a_0)=0\)，因此anchor不在坏集合。零优势动作保留；一律正而另一律负的动作仍归入坏集合。

## 2. anchor约束排除全部负优势动作

原Actor按合法动作的小编号赢平局。对每个坏动作b要求
\[
z_q(s,a_0)-z_q(s,b)
\begin{cases}
>0,&b<a_0,\\
\ge0,&b>a_0.
\end{cases}
\]

任何最终first-index argmax都不会是坏动作：编号较小的坏动作被anchor严格压过，编号较大的坏动作在平局时也输给anchor。其他共同安全动作没有被压在anchor下，所以正优势动作仍可竞争。这个系统不要求整个模型复刻baseline标签。

该系统是充分的凸内约束，并非安全策略的必要刻画：可能有另一个安全动作压过某坏动作，而坏动作又压过anchor；这种实际安全策略会被本内系统排除。因此其不可行不能证明所有Q147修复或整个NDU目标不可行。

### 全state价值不减的证明

有限DAG上，如果候选每state选择共同安全动作，则逆拓扑归纳给出
\[
V_\ell^{\pi_q}(s)\ge V_\ell^{\pi_0}(s)
\]
对全部state和两条原law成立。归纳步先用候选后继值不减，再用相应动作的baseline优势非负。

等价的有限DAG性能差恒等式为
\[
\Delta V_\ell(r)=\sum_s d_\ell^{\pi_q}(r,s)\,A_\ell^0(s,\pi_q(s)).
\]
这里必须用候选访问概率，不能用baseline occupancy替换。有限无环状态每个最多访问一次；其他状态定义应保留原期望访问计数语义。这不是未见世界、任意混合law、连续时间或真实交易收益的证明。

## 3. root严格增益必须保护到达路径

仅在某个内部state改成正优势动作，仍可能得到root零增益。一个唯一目标应同时具备：

1. 所选动作 \(a_*\) 在目标state的两条law下均有严格正baseline优势。
2. 每条law有一条从原root到目标的正概率路径。
3. 路径严格前缀上的动作保持baseline，阻止其他修改截断该路径。
4. 目标动作按原first-index规则胜过所有合法对手。
5. 其他所有保护state仍满足共同安全条件。

若路径概率乘积为 \(p_\ell>0\)，则
\[
\Delta V_\ell(r)\ge p_\ell A_\ell^0(s_*,a_*)>0.
\]
候选可在路径之外选择其他安全动作；它们的非负优势不会抵消这个下界。两律可采用不同路径，约束取全部前缀的并集。

### 精确别名组与first-entry

同H49、mask、固定terminal-score字及numeric profile的state共享argmax，即使它们属于不同世界/支付上下文。目标动作必须属于整个组所有成员、两律的安全集合交集。

保护路径要避免提前进入这个强制目标组，否则“前缀保留旧动作”和“组内统一选新动作”会冲突。应优先选择first-entry的严格正优势witness。若只有后续组成员有正优势，必须另证新策略仍到达它，不能套用单路径下界。隐藏别名、纯terminal排序、目标/前缀冲突均应在LP之前作必要条件检查；失败只阻断这个目标和声明系统。

## 4. 固定Belief后的线性问题

固定upstream/H49/Belief49和terminal-score语义后，
\[
z_q(s,a)=u_{s,a}^{\mathsf T}q+c_{s,a},\qquad q\in\mathbb R^{147}.
\]
WAIT、READ、REPAIR分别占一个49维仿射块，terminal动作为固定常数。anchor对坏动作的一行为
\[
(u_{s,a_0}-u_{s,b})^{\mathsf T}q
 \ge c_{s,b}-c_{s,a_0}+\eta_{s,b}.
\]
较小编号坏动作需要预先冻结的正margin；较大编号保留非严格语义。保护路径及目标动作对全部合法对手使用相同的first-index方向。

把严格不等式换成固定正margin，又加入了一个保守内近似；不存在一个通用epsilon等价于全部严格可行点。无Q系数的常数行应精确判断，不能交给LP容差；非严格且恰相等的纯常数行不能为了统一格式被强加正margin。guard不能看见结果后逐次调小。

原parent radius、Belief trust、旧约束和RHS含义全部保留，不重新引入额外reference norm cap。要区分head196与全模型范数，不能把固定W1的贡献随意加入/移出原预算。若复用parent内接box，它仍是原球的保守子集；实际检查baseline是否在该box和新稳健系统中，不能仅凭其在原球内就默认新系统有baseline可行点。

## 5. RN-even F32储存与实际Actor是两个门

仅Q147经过原已资格转换器RN-even舍入F32，再精确提升F64；Belief49及全部非Q字段不变。这不代表全网络F32前向。

在固定有限box内预先求每坐标的全域界
\[
|\widehat q_j-q_j|\le\delta_j.
\]
对行 \(a_i^{\mathsf T}q-b_i\ge\eta_i\)，使用
\[
E_i=\sum_j|a_{ij}|\delta_j,\qquad
a_i^{\mathsf T}q-b_i\ge\eta_i+E_i.
\]
则储存点满足原margin。box也按delta向内收缩，使舍入点保持在原parent球声明的子集内。delta取自冻结box，不能对返回点反复重新调整；非有限或溢出拒绝。

必须区分LP浮点求解、连续/存储点精确有理数检查、原Actor的实际数值执行。若报告“连续点满足稳健构造前提”，必须把该点全部余量与 \(\eta_i+E_i\) 精确比较。只通过存储点的原exact门，不能倒推连续点的预留前提已实测验证。

储存误差界不覆盖dot/sigmoid/kernel舍入。若已有统一执行误差界 \(\xi_i\)，可额外收紧；否则仍必须保留原完整Actor及两law DP门，不能把理想仿射不等式说成全图数值证明。

## 6. 一次有界构造与验收

唯一目标从共同安全、两law可达、first-entry不冲突的完整机会集合中按冻结规则选取，例如优先两个明确路径下界的较小值，并固定并列规则。失败后不得沿排名无界换目标。

收益目的由安全/路径/目标约束定义。次级目标可沿用L-infinity最小改动LP，中心为576；最小范数只控制修改成本，不是NDU收益。一次solver、固定RHS/radius/guard、固定资源，没有自动调参重启。

建议顺序：

1. 冻结源码、数据/ledger、576与R3 B/upstream身份。
2. 以保存支付、转移、基线值提取优势并核全部baseline Bellman关系。
3. 核H49来源/数值互通、别名组、常数行、唯一目标/路径必要条件。
4. 冻结LP、量化余量、solver参数、预算和失败策略。
5. 保存唯一连续点并验其声明余量；一次RN-even产生并完整冻结实际存储点。
6. 原exact、parent/trust/旧约束及全部新安全/path/target行都通过，才一次完整原Actor与原law求值。
7. 验收全state两law不减、实际保护路径保持、选定root两law严格增加，同时报告相对576及此前939b的完整差异。
8. 即便成功仍是已曝光设计；新候选和准入规则冻结后，才建立另外的独立新评估。

若要求old49保留939b全部逐state收益，应明确更换那些世界的保护基线或加入额外保护行。这是更强且未必包含576的设计；不能暗中宣称默认576系统已经保证它。原33/49的模型版本、比较RHS和新advantage系统也不能混用。

## 7. 实际依赖与避免无效算力

保存的576/939b分数与DAG值足够定义优势问题，却不一定足够构造147维参数行；三个Q头输出不能唯一恢复49维hidden。

先只读核已有H49缓存、8202→13452和Fresh5等原state映射是否覆盖所需集合。若Fresh6未保存H49，应另立冻结事件，用原public43及保存mass33/bank9重算固定末端tanh/hidden/head，并逐字对照原576及939b保存输出。这是新的hidden/head forward，必须计数，不能写0模型算术；它可以避免重跑represent和训练，但不能省略真实依赖。

编译时合并精确相同score group，精确处理常数行，保留每行到world/state/law/优势/路径的来源。终验可按H49组复用三个精确affine score，避免每条比较重复147项点积；这项优化也须保持同一算术域与完整覆盖。

目前未计算新优势、H49、alias、目标、行数、可行性或成本；真正内存/墙钟上限应由冻结输入元数据决定，不把理论上限或旧实验耗时当作实测。

## 8. 原生planner与受限MCP

已有host语义目录标注Q147/B49边界；已资格BigInt checker可检查已登记线性批次；现有HIA typed patch和原Rust owner负责真正字节编辑/恢复。这些组件不等于HIA原生求解器。

新MCP准备层只接受operator固定plan/batch key及身份断言。新构造结果未完成独立验收前，Agent不能自填ApprovedEvidence登记，也不能拿旧all49证据批准新的保护设计。所有quality_admission、production_eligible、global_NDU_promotion继续为false。

本方向可证的目标是：在明确有限设计、固定表示/Belief和两原law下，找到Q-only、全state安全且有root严格增益的参数点。未建模的First-Passage/Reset、真实交易收益、其他表示家族及普适自动电路发现仍是独立问题。

