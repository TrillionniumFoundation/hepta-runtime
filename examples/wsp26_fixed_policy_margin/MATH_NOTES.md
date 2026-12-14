# 固定 oldguard 的 affine margin 证书

## 数学对象与原策略语义

本题仅使用已经暴露的两个 world、原 1004 个状态和已固定 oldguard 动作表。可修改的是前三个 Q head，每行 48 个系数加一个 bias，共 147 个 binary64 词；Belief 的 49 个词以及其他参数固定。

对 editable 动作 a∈{1,2,3}，证书使用冻结特征 h 和存储参数 θ 的精确实数表达式：

\[
q_a^{\rm aff}(s;\delta)=\sum_j
 \operatorname{Frac}(h_{sj})\left(\operatorname{Frac}(\theta_{aj})+\delta_{aj}\right).
\]

Terminal 动作 0、4、5 的分数来自原完整 NumpyPolicy 的缓存输出，再精确转为 Fraction。这里不是“机器求和后的旧 Q 分数加 Hδ”；旧 Q 本身也由 h 和 θ 的精确点积构造。复用的 exact_rhs(term,theta,0) 正是这个含义。它不包括机器 reduction 舍入，也不覆盖改变 hidden、First-Passage/Reset 或 law 的效果。

设固定目标为 g(s)。只要目标或竞争动作 a 可编辑，就写出：

\[
A_{s,a}\delta+t\le b_{s,a},\qquad
b_{s,a}=q_{g(s)}^{\rm aff}(s;0)-q_a^{\rm aff}(s;0).
\]

竞争动作参数块取 +h，目标块取 −h，因此该式等价于目标至少高 t。所有 editable 比较都有同一个 t。程序逐行核对状态、动作、特征位、固定分数和系数方向，不把近似浮点 score 差冒充精确 b。

两个动作都固定时不添加 t，而在求解前遵守原 argmax 顺序：目标索引较小可平局，较大则必须严格胜出。固定比较失败时 Q 编辑无能为力，直接记录不相容并跳过 LP。t>0 使所有 editable 比较严格胜出；t=0 只是 closed relaxation，不能让较大索引赢平局。最终完整前向仍独立检查原 strict/weak 规则。

## 搜索盒和验收盒

本题固定

\[
m=2^{-16},\quad R_0=1/16-2^{-32},\quad
R_{\rm work}=R_0-2^{-32}.
\]

R0 使用 WSP25 的原搜索盒，不是它较大的 1/16 序列化验收盒。唯一一次 HiGHS LP 在 Rwork 中搜索：

\[
\max t:\quad A\delta+t\mathbf1\le b,\quad
\|\delta\|_\infty\le R_{\rm work},\quad 0\le t\le1.
\]

时间上限 30 秒。b 以最近 binary64 值交给数值求解器；精确证书使用未经此舍入的 Fraction b。success、infeasible、time limit 和浮点 residual 均不直接构成证明。没有重试、候选修补或参数搜索。

额外 2^-32 仅是加法预留，不声称保证任意参数尺度的舍入；实际加法和序列化之后仍检查 R0。所有最终证书都用 R0。Rwork 中找到的乘子可以用于 R0 上界，因为上界推导不依赖它来自哪个优化问题。

## 序列化后的 signed margin 与可行下界

实际候选先完成 binary64 参数相加、canonical JSON 写入和重载，再定义：

\[
\delta_j^{\rm actual}
=\operatorname{Frac}(\theta_j^{\rm new})
-\operatorname{Frac}(\theta_j^{\rm old}).
\]

它不是 solver 增量，也不是先浮点相减的近似。例如 binary64 的 1+2^-54 仍等于 1，actual delta 因而为精确 0。

只有 actual delta 满足 R0 盒，才计算：

\[
L_{\rm signed}=\min(1,\min_i(b_i-A_i\delta^{\rm actual})).
\]

为解释负值，定义

\[
F^*=\max_{\|\delta\|_\infty\le R_0}
       \min(1,\min_i(b_i-A_i\delta)).
\]

总有 L_signed≤F*，但原 LP 要求 t≥0。只有 L_signed≥0 才得到可行 primal lower bound；负值保留为 signed_margin，primal_valid=false，不截断成 0，不生成可行 primal-dual gap。越界则根本不生成候选下界。

L_signed≥m 证明这个实际存储候选在 ideal affine 问题中实现了要求的 margin。这一结论与机器完整 forward 是否实现同样动作分开报告。

## 任意 simplex 乘子的精确上界

对任意精确 y≥0、Σy=1 和任意盒内 δ：

\[
\min_i(b_i-A_i\delta)
\le y^\top(b-A\delta)
\le y^\top b+R_0\|A^\top y\|_1.
\]

因此

\[
U=\min(1,y^\top b+R_0\|A^\top y\|_1)
\]

满足 F*≤U。无需 Aᵀy=0、对偶最优或互补松弛。非零残差的 R0‖Aᵀy‖1 项必须保留。

实现读取 <= 行的 ineqlin.marginals，先将每个存储值精确转 Fraction，再取 z_i=max(0,−marginal_i)，以精确总和归一为 y。截断、归一化只是构造一个有效 witness，不是信任求解器的精度。若 marginals 缺失、非有限、长度错误或总量为 0，则只用平凡 U=1。t=1 cap 激活时零行乘子可能是正常情况。

| 精确结果 | 可以得出的结论 |
|---|---|
| L_signed≥m | 固定 oldguard 在 R0 盒内达到 ideal affine margin |
| U<m | 该固定策略在 R0 盒内不能达到 m |
| U=m | 不排除恰好达到 m |
| U<0 | 此固定策略的 closed t≥0 affine 类不可行 |
| 其他情形 | 未决 |

只有 primal_valid=true 才报告 primal-dual gap。signed 下界与 U 的差另标为 exact_maxmin_gap。没有 editable 行时，cap 给出解析最优 1，δ=0 足够；不调用 LP，不虚构空向量的 simplex 归一化。

完整 actual delta 和 y 保留在私有证据中，公共 JSON 记录精确标量、问题身份和 witness SHA。证书范围始终是声明的存储 affine 问题，不能扩展成所有有限精度执行器的不可行证明。

## 原模型与两个已知 law 的独立门

ideal L≥2^-16 和执行通过是独立条件。候选还要通过：

1. 完整 JSON 往返后 head 位一致；非 Q 数据及 Belief 行原样。
2. 原完整 NumpyPolicy 对全部 1004 个状态都选择固定 oldguard 动作。
3. 原 strict/weak tie 规则满足，固定 terminal 分数位保持。
4. 每一 editable 比较的实际分数差至少为 2^-17；差值由两个实际存储分数分别转 Fraction 后相减。
5. learned、independent 两个已知点 law 的每个状态值均不低于原 baseline。

点 law 沿用旧协议固定的概率归一化、branch fee 和完整 DAG 精确 backward evaluation。oldguard 的值哈希必须匹配旧记录；实际动作一致时，其值也须一致。这个过程没有重新选择策略，没有给未知真实 law 增加覆盖保证。

U<m 只排除这一固定策略的 margin/box 组合，不排除其他策略，更不能据此说 WSP25 全策略 MILP 不可行。全部门通过也只是回答本题可实现性，不等于 NDU 全局最优、泛化、盈利或线上采用。

## 实现及资格范围

本模块是宿主 Python/Fraction 与 SciPy 参考程序，不是新的 HIA 原生 LP 或完整全局 gate。既有 HIA LDLT、参数写入、单行 Bellman 内核分别在其他例子中验证。

本地仅运行 12 个手算、边界和合成序列化检查，以及 3 个拒绝测试：覆盖上界残差项、负 signed margin、U=m、空乘子、真空约束、盒越界、tie 和实际加法舍入。LP 调用、真实 checkpoint 读取、模型 forward 均为 0。

独立只读审阅见 [数学审阅](evidence/MATH_REVIEW.md) 和 [代码审阅](evidence/CODE_REVIEW.md)。审阅同样没有运行 LP 或模型。真实结果应由单次冻结云执行产生，不能由这些小资格案例代替。

