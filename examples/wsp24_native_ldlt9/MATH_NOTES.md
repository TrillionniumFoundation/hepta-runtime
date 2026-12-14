# 固定9维、多右端项求解的数学与执行边界

## 唯一解与实际浮点实现

输入是已形成的有限对称矩阵 A（9×9）和 B（9×10），求解
\[
A\Delta=B.
\]
内核直接接收 A 的存储位，不隐式增加 ridge。若 A 已包含 λI，不能在调用前先减再加 λ，因为两次浮点运算可能改变对角位。

实数算术下，对称正定 A 有单位下三角 L 和正对角 D 的唯一分解：
\[
L_{ij}=(A_{ij}-\sum_{k<j}L_{ik}D_kL_{jk})/D_j,\qquad
D_i=A_{ii}-\sum_{k<i}L_{ik}^2D_k.
\]
对每个 h，依次解 Ly=B_h、Dz=y、LᵀΔ_h=z。一次分解供十列使用。

实际执行使用固定来源的软件 binary64 HIA 整数实现。每个乘法、加法及求和顺序均明确，没有额外 FMA。有限、正的 computed pivot 不等于原存储矩阵严格正定的形式证明；病态 SPD 也可能被舍入后的非正 pivot 拒绝。成功状态仍需独立残差与下游验证。

## 地址、初始化与延迟输出

| 区域 | Byte区间，右端不含 | 内容 |
|---|---:|---|
| Input A | [0,648) | 81词 row-major |
| Input B | [648,1368) | 10个连续9词向量 |
| Scratch L | [0,648) | 只读已写的下三角 |
| Scratch D | [648,720) | 9词 pivot |
| Scratch y | [720,792) | 当前RHS的9词 |
| Scratch X | [792,1512) | 10个分开的9词结果 |
| Output | [0,720) | 所有结果，RHS-major |

第i行分解只读当前行已经计算的较小列、以前完成的行及 pivot。Forward只读当前 RHS 已写的 y；back substitution只读当前 RHS 较大索引、已经完成的解值。没有读取未初始化的上三角，也没有跨 RHS 混用 y 或 X。最大输入、scratch、output的起始访问偏移分别为1360、1504、712，每次恰好8 bytes。

所有171个输入词先检 finite，再检查数值对称；正负零允许相等。所有十个 RHS 都完成后才写 external output。拒绝时 output 不变，但 scratch 可以留下部分工作。这依赖 caller buffers 有效、独立、不重叠且没有并发修改；提供的 ctypes API 用独立分配满足这些前提。不能把这一同步内存行为称为生产持久事务、crash atomicity或断电恢复。

## 数值验收

独立验证把 A、B 和实际输出存储词精确转成 Fraction，对每列计算
\[
\eta_h=\frac{\|A\widehat{\Delta}_h-B_h\|_\infty}
{\|A\|_\infty\|\widehat{\Delta}_h\|_\infty+\|B_h\|_\infty}.
\]
分子分母同时为零时定义为零。固定门为最大η不超过2×10⁻¹³。NumPy LU、Cholesky用于不同算法对照；同序 hardware binary64 LDLT用于逐位检查执行顺序，不能单独当作不同算法的证明。

Forward比较界固定为 max(5×10⁻¹²,64εκ₂(A))。这是预定工程比较条件，不是证明该因子64对所有矩阵都充分。条件数高时，小后向误差仍可对应可见的参数差，near-tie动作可能改变。真实模型必须报告实际折叠参数、logits和argmax差异。

## QVI坐标与parent gauge

科学实验固定8个feature、10个类别、90词head。仅用5999个fit样本形成μ与
\[
s_j=\max(\sqrt{\mathrm{mean}(f_j-\mu_j)^2},10^{-4}),\quad
X=[(f-\mu)/s,1].
\]
原物理head为 W、b，标准化表示为
\[
\Theta=[\mathrm{diag}(s)W;\ b+\mu W],\qquad X\Theta=fW+b.
\]
Θ₀是按行扣除class mean后的Theta，仅用于target residual。令 Y=onehot−0.1、R=Y−XΘ₀，固定目标为
\[
\min_\Delta \frac1n\|X\Delta-R\|_F^2+0.001\|\Delta\|_F^2.
\]
它的实数normal equations为
\[
(X^TX/n+0.001I_9)\Delta=X^TR/n.
\]
λ限制标准化delta的全部9行，包含bias；它不是原物理head的norm cap。实际原生输入是宿主已经symmetrize并加ridge的存储A。

宿主折叠
\[
\Delta W=\Delta_{0:8}/s,\qquad
\Delta b=\Delta_8-\mu\Delta W,
\]
然后加到原parent W、b。不能把Θ₀+Δ直接作为新head，否则会丢掉parent原有common-class gauge。Represented update恰好为零时保留原词bits，包括−0；不另做recenter来隐藏有限精度误差。

Bias-only是10词支持；physical-weights-only是80词支持，其约束为Δ₈=(μ/s)Δ₀:₈，对应M=[I₈;(μ/s)]和8维reduced system MᵀAM。该8维问题不是本固定9维内核的能力声明。

严格凸目标的唯一最优解只属于这一个固定feature二次问题。它不等于原full166交叉熵训练最优、分类accuracy最优、NDU最优或交易收益最优。Raw和anchored是两个独立先前训练的parent；原生数值后端不得按official-test选择parent、改变ridge、放宽门或另挑结果。

## 真实联通责任划分

HIA负责9维factorization/ten-RHS substitution，以及已资格化word-patch的精确参数写入和inverse。宿主负责源/数据身份、特征提取的既有cache、μ/s、Gram/RHS形成、gauge折叠、完整HCSNQ001 schema、序列化、cached-feature readout及结果解释。前806 bytes（198 header加76词physics）必须逐字节不变。

Cached-feature replay不重新执行physical dynamics；固定head修改不触及产生这些features的76个physical参数。仍需把数值后端对照与真正全网络实现/质量实验区分开。任何普通返回路径上的inverse也不是生产指针切换或crash recovery的证明。
