# Hepta WSP：表示冲突、保护约束与 NDU 策略改进

2026-12-21。本稿补充已完成的实际实验，给出可检查的扩族条件；没有执行新模型、LP、训练、回答评分或新增世界评测。下列引理是标准有限维线性代数与动态规划的明确应用，不主张新的普遍学习算法。

## 一、最新原文对本项目的具体启示

| 原文 | 作者报告与方法边界 | 对 Hepta 的用法 |
|---|---|---|
| Schmeisser等，2026-12-09，*From Diagnosis to Repair*，2612.14947v1 | 629次编辑会话中接受147次修复，146次只改输出层；允许偏置与禁止偏置的比较不同。 | 保留偏置、缩放、解析读出和定向梯度基线；成功修复不能自动证明已定位内部病因。 |
| Krüger等，2026-12-16，*Tool Use and Reasoning…*，2612.27474v1 | 14个开放权重模型能力不稳定；工具和推理预算影响结果，部分大预算结果来自符合条件后的重试。 | 分别记录GPT提出程序、工具计算、模型验证成本。 |
| Hou与Yamada，*MSP*，2612.20369v1，原文标注2026-12-13 | 同时研究权重与结构修复；零空间保护是固定注入界面的局部性质；部分控制有额外信息并经历事后改进。 | 分开登记权重、观测特征、路由、输出结构的改动；同信息权限下再比较方法。 |
| Civitarese，2026-12-17，*Reusable Neural Representations for HAR*，2612.28354v1 | 编码器构造不使用传感器数据，后续分类头仍通过标签学习；线性与非线性可访问性不同。 | 分开记账表示构造与读出学习；线性读出失败不等于表示完全无信息。 |

这些新原文的报告值不是本项目额外复现结果。既有HCSN实验、CoreWSP固定程序复现和Qwen原事件分别有独立来源与执行记录。

## 二、完整观测冲突时，读出权重的限制

设策略可读取的全部输入为 \(o(s)\)，包含实际传入的状态、记忆、Belief、动作掩码和时间信息。固定结构策略为 \(\pi_\theta(\cdot\mid o(s))\)。

**引理1。** 若 \(o(s)=o(t)\)，且两状态的可接受动作集合不相交，则任何只依赖该观测的确定性策略都不能同时满足两状态的要求。

证明：相同完整观测传入同一确定性程序产生同一动作，而该动作不能属于两个不相交集合。只发现一个中间张量相等不够，必须核对完整输入。

随机化也有明确下界。固定同一NDU目标及同一后续策略，只考虑两个动作 \(a,b\)，令
\[
Q_s(a)-Q_s(b)=\Delta_s>0,\qquad Q_t(b)-Q_t(a)=\Delta_t>0.
\]
相同观测使两状态选择 \(a\) 的概率均为 \(p\)。相对各状态最佳动作的损失分别为
\[
r_s=(1-p)\Delta_s,\quad r_t=p\Delta_t.
\]
因此
\[
\inf_{p\in[0,1]}\max(r_s,r_t)
=\frac{\Delta_s\Delta_t}{\Delta_s+\Delta_t},\qquad
p^*=\frac{\Delta_s}{\Delta_s+\Delta_t}.
\]
证明：两项分别递减、递增，其最大值在交点取最小。确定性策略的最小最大损失为 \(\min(\Delta_s,\Delta_t)\)。

该结论依赖完整观测相同、两个动作及比较目标/后续策略固定。当前NDU保存问题尚没有由本稿核验出满足这些条件的具体冲突对，不能用该引理替代实际LP不可行证明。

## 三、严格保护正常样本时，残差支路的可行性

采用行向量特征约定。正常特征为 \(C\in\mathbb R^{n\times d}\)，目标特征为 \(Z\in\mathbb R^{k\times d}\)，目标注入量为 \(T\in\mathbb R^{k\times m}\)。寻找 \(B\in\mathbb R^{d\times m}\) 满足
\[
CB=0,\qquad ZB=T.
\]
令 \(N=I-C^\dagger C\)，即 \(\ker C\) 的正交投影。

**引理2。** 该精确问题可行，当且仅当
\[
(I-AA^\dagger)T=0,\qquad A=ZN.
\]
可行时最小Frobenius范数解为 \(B_*=A^\dagger T\)，且 \(NB_*=B_*\)。

证明：保护约束等价于 \(NB=B\)，第二约束因而变为 \(AB=T\)。可解等价于 \(T\) 每列属于 \(\operatorname{range}(A)\)。Moore–Penrose解给出最小范数解；因为 \(\operatorname{range}(A^\top)\subseteq\operatorname{range}(N)\)，该解自动满足保护约束。通解是
\[
B=A^\dagger T+N(I-A^\dagger A)K.
\]
后项属于两个约束的零空间，并与最小范数解正交。

于是，若 \(C\) 满列秩，则 \(N=0\)，除 \(T=0\) 外没有严格保护的线性修复。若某个目标特征行落在 \(\operatorname{rowspan}(C)\)，该行所有严格保护残差均为零；增大参数范数无济于事。

保护有限正常子空间仍不等于保护整个输入分布。若实际写入为 \(\widehat B=B+E\)，则
\[
\|C\widehat B\|_F\leq\|C\|_2\|E\|_F,\qquad
\|Z\widehat B-T\|_F\leq\|Z\|_2\|E\|_F.
\]
浮点伪逆、估计秩及近零奇异值须另行控制；一次浮点SVD的“零”不能自动用作精确零空间。本稿没有新求解或HIA伪逆实现。

## 四、新增语义列的必要预算不等于修复成功

旧问题写成 \(G\theta\leq h\)，将变量边界并入约束行。若已有严格核验的 \(\lambda\geq0\)，满足
\[
G^\top\lambda=0,\qquad h^\top\lambda=-\gamma<0,
\]
则旧问题不可行。增加特征系数 \(v\) 后，
\[
G\theta+Ev\leq h,\qquad \|v\|\leq\rho.
\]
左乘 \(\lambda^\top\) 得
\[
(E^\top\lambda)^\top v\leq-\gamma,
\qquad \rho\|E^\top\lambda\|_*\geq\gamma,
\]
其中 \(\|\cdot\|_*\) 是预算范数的对偶范数。

因此 \(E^\top\lambda=0\) 时旧见证继续排除扩族；非零时只产生必要预算
\[
\rho\geq\gamma/\|E^\top\lambda\|_*.
\]
这个条件没有生成候选，也未证明其他约束可同时满足。必须固定特征归一化；改变特征尺度会改变系数范数的实际含义。本节是固定非齐次Farkas系统：若原问题以齐次形式或以收益变量η及比率η/t表达，须先固定正目标η或明确规范化，再建立满足所列等式的G、h、λ；不能直接把旧η或η/t代入ρ的公式。

实际保存分支的旧线性问题为40589×148。若五个新增可观测列分别作用于三个Q通道，新增15个系数。177世界均已参与设计/验证，全部视为已见。C_B的严格见证与S_B的数值不可行结果须分开；未核验的S_B对偶残差不满足本节前提。五列真实公式、版本和选择器语义以原包为准，不能用示例交互项或world ID替换。

## 五、由局部修复到全局NDU的条件

设有限时域递推为
\[
V_t^\pi=\mathcal T_t^{\pi_t}V_{t+1}^\pi,\qquad V_T^\pi=U_T.
\]
固定环境、效用参数、折现、成本记账和终端支付。假设每个 \(\mathcal T_t^a\) 对后续价值保序。

**引理3。** 若候选策略对全部所需状态和时间满足
\[
\mathcal T_t^{\pi'_t}V_{t+1}^\pi\geq V_t^\pi,
\]
则在该闭合状态域上 \(V_t^{\pi'}\geq V_t^\pi\)。

证明：终端价值相等。由下一时刻不等式和保序性，
\[
V_t^{\pi'}=\mathcal T_t^{\pi'_t}V_{t+1}^{\pi'}
\geq\mathcal T_t^{\pi'_t}V_{t+1}^{\pi}\geq V_t^\pi.
\]
反向归纳完成证明。状态域必须包含两策略可能到达的后继，只检查原策略轨迹不够。

若只有
\[
\mathcal T_t^{\pi'_t}V_{t+1}^\pi\geq V_t^\pi-\varepsilon_t
\]
且算子在sup范数下为 \(K_t\)-Lipschitz，\(\varepsilon_t\geq0\) 是全部所需状态的一致上界。假设算子域对逐点min闭合（例如同一价值box或全部有界价值向量），并包含比较的价值函数，则
\[
V_t^{\pi'}\geq V_t^\pi-\delta_t,\qquad
\delta_t=\varepsilon_t+K_t\delta_{t+1},\quad\delta_T=0,
\]
即
\[
\delta_t=\sum_{j=t}^{T-1}\varepsilon_j\prod_{i=t}^{j-1}K_i.
\]
证明中取 \(W=\min(V_{t+1}^{\pi'},V_{t+1}^{\pi})\)。下一步下界给出 \(\|W-V_{t+1}^{\pi}\|_\infty\leq\delta_{t+1}\)，且 \(V_{t+1}^{\pi'}\geq W\)。域对min闭合，故可依次应用保序性和Lipschitz界，不要求移位函数跑出合法域后仍可计算。有限时域不要求 \(K_t<1\)，但大的乘积会放大每步数值或价值估计误差。

对Hepta而言，First-Passage/Reset、Call/Put、Belief、Continuation Q必须组成同一时间、条件信息、状态转移和费用定义下的比较算子。若编辑NDU目标参数，仍须在冻结的外部目标上评价候选，不能同时修改评分定义。

Q32共享输入收益差已完成的原生有限案例验证，覆盖其中一个舍入/裁剪算子。它不自动提供所有后续价值界、状态覆盖和真实环境条件。产品条件Z是条件协方差方程的解，也不等于参数梯度或上述策略改进条件。

## 六、后续实施顺序

先核对实际完整输入的状态可区分性，再检查固定权重族在范数和保护约束下的自由度。可在原表示内修复时，比较偏置、缩放、解析读出与同范围梯度方法。严格保护空间为空，或观测不能区分所需状态时，才进入明确登记的新特征/结构族，并维护语义和参数版本。

新族需要同一预算下的联合候选，再由另行冻结、未参与候选构造的数据评价目标收益、保护损失与资源。旧见证失效、求解器退出、代码执行成功、有限数值案例通过，各自保留准确含义。本稿没有启动新增LP或新增世界测试。

## 来源与既有工作

- [From Diagnosis to Repair，原文](https://arxiv.org/html/2612.14947v1)
- [Tool Use and Reasoning，原文](https://arxiv.org/html/2612.27474v1)
- [MSP，原文及局部保护命题](https://arxiv.org/html/2612.20369v1)
- [Reusable Neural Representations for HAR，原文](https://arxiv.org/html/2612.28354v1)
- [条件Z源码复核和误差推导](https://github.com/TrillionniumFoundation/hepta-runtime/commit/8707f3d41bb70490862951fd5e369f11d5fcdadf)
- [ACT因子执行合同推导](https://github.com/TrillionniumFoundation/hepta-runtime/commit/9a1c388ce193a03319e1719ade5f4f6f0decf730)
- [实际ACT联合统计量界](https://github.com/TrillionniumFoundation/hepta-runtime/commit/85f0c3e100b0b60b3de459ae92b45f7dc038220b)
- [S_B固定目标原问题与数值结果](https://github.com/TrillionniumFoundation/hepta-runtime/commit/1043351d59099dc381efc122fdf0f7cbc98dd3b4)
