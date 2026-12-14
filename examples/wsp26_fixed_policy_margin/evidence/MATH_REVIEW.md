# WSP26 固定策略的带上限 affine margin：预代码数学审阅

范围：只审推导，并只读既有 guard_weight_compile 的 constraints/exact_rhs；未运行 solver、模型 forward 或训练，未修改生产源。本文件尚不构成对随后冻结 WSP26 代码的实现审查。

## 1. 精确对象与命名

对固定策略选定动作 a 与每个合法竞争动作 c，定义冻结 affine score：s_a(δ)=s_a^0+h_a·δ。规范行必须是 `A_i=h_c−h_a`、`b_i=s_a^0−s_c^0`，从而 `A_i·δ+t≤b_i`。只读既有 helper 后确认：editable Q 的 s_a^0 是精确 Σ Fraction(H_j)·Fraction(theta_j)；只有 fixed terminal 的 s_a^0 使用缓存机器 score 的 Fraction。因此准确对象是“冻结 H 的实数 affine Q head + 缓存 fixed-terminal scores”，不是给所有缓存机器 Q score 加 Hδ。

若复用此前 score 约束的 RHS，必须核实它没有已经减去旧 margin、包含 big-M 或经过浮点舍入。字段名 exact_rhs 本身不能保证它等于上述 b。b 应从保留的精确表达式取得；不能先在 float 中相减，再称恢复了精确差。A 的每个 H 元素用其实际存储浮点值的精确 Fraction 表示。

目标为 `T(R0)=max t; Aδ+t1≤b, |δ_j|≤R0, 0≤t≤1`，其中 R0=1/16−2^-32。名称应为“固定策略、冻结特征 affine head、参数盒内的带上限最大间隔”。若最优 t=1，它只说明未截断最大间隔至少为1，不能声称未截断最大间隔等于1。它不是 NDU 价值最优化、所有策略的最优性或真实机器 forward 的证书。

完整约束索引必须绑定状态、所选动作与竞争动作；顺序须和 exact b、A 及 LP marginal 对齐。完全固定的动作对另按原 score/tie 规则处理，不能因省略它们而默许固定策略选择不可能赢家。t=0 仅使 editable 比较弱获胜，不能自动保证 first-index argmax 仍选指定动作；严格正 margin 才去除这些 editable ties。

## 2. Primal 下界与负 margin

搜索在更小盒 Rwork=R0−2^-32 中进行。将候选真实序列化、重读后得到实际 δ，只要其精确值在 R0 盒内，就可以评价原 R0 问题，而不必仍在 Rwork 内。

令 `s=min_i(b_i−A_i·δ)`、`l=min(1,s)`。只有当 l≥0，(δ,l) 才是上述 LP 的可行 primal 点，因而 l≤T(R0)。若 l<0，原问题有 t≥0，这时 l 只能叫“已达有符号 affine margin”，不能叫可行 primal lower。不得把负 l clamp 到0；那会伪造违反约束的可行点。

应分别记录 signed_margin、primal_valid、primal_lower；primal_valid=false 时 lower 留空，不能计算声称的 primal-dual optimality gap。实际 δ 若超 R0、非有限或参数身份不符，同样不给 primal 证书。

如果没有 editable 行，约束真空，任何盒内 δ 和 t=1 都可行，T=1；不得对空集合直接 min 或要求不存在的 simplex y。

## 3. 任意 simplex y 的精确上界

设 y_i≥0 且 Σy_i=1，乘各行不等式后求和：

`t≤y·b−(Aᵀy)·δ≤y·b+R0||Aᵀy||₁`。

再结合 t≤1，得到有效上界 `U=min(1,y·b+R0||Aᵀy||₁)`。

这是盒的支撑函数，不需要 y 是 LP 最优 dual，不需要 HiGHS optimal 状态或 gap，也不需要 y 来自 R0 而不是 Rwork 的搜索。若 primal_valid，可用 Fraction 验证 `lower≤T(R0)≤U`；差 U−lower 是这个精确对象的证书 gap。若出现 lower>U，必须报告证据不一致而不是用容差抹去。

若 U<0，则结合 t≥0 可严格证明该固定策略的整个非负间隔可行类为空；无需可行 primal。若 U<m，严格证明该固定策略在 R0 盒内不能达到目标 m；U=m 不足以排除达到 m。不可据此排除其他策略或其它参数支持上的解。

U 取 min(1,...) 可以理解为取 simplex 证书与显式 t cap 两个有效上界中较小者。不要把 U 再 clamp 到0，否则会丢失 U<0 的不可行性信息。

## 4. 从浮点 marginals 构造 Fraction 证据

对 SciPy/HiGHS 的最小化 -t、A_ub≤b 形式，ineqlin marginals 通常非正。可以取每个有限值 `q_i=max(0,−marginal_i)`，将实际浮点 q_i 精确转成 Fraction，再以精确 S=Σq_i 归一化 y_i=q_i/S。所得 y 的非负性与和为1可直接验证，不依赖求解器容差。

顺序和维度必须只对应上述 editable margin 行；不能把 variable-bound marginals 或别种约束当作这些 y 的分量。NaN、Inf、缺失或维度不符必须拒绝。

若 S=0（例如 t=1 cap 已足够激活），不得除0；可直接给出平凡 cap 上界 U=1，并标明没有得到 simplex 证书。solver 无解/超时而没有有效候选或 marginals 时，也不能虚构证书；U=1 仍是原目标的平凡上界。

非负截断不保证保留最优 dual，但 S>0 时能产生有效的任意 simplex 证书。证书可能很松；不能用一次 LP 的 float objective、dual bound 或近零 solver gap 代替精确 optimality。

## 5. 两个参数盒与数值语义

LP 在 Rwork 求候选，最终证书针对 R0；float solver 的 Rwork 最优值不能直接命名为 R0 最优值。同一个 y 的未截断上界从 Rwork 改为 R0，恰增加 `(R0−Rwork)||Aᵀy||₁`；取 cap 后增量至多此数。

内缩可以留出序列化空间，但不是通用舍入保证：必须用重读参数实际 δ 做精确盒检查。若原权重很大，固定2^-32内缩未必覆盖其存储舍入。

H 是已经计算并缓存的实际浮点表示；editable Q 的证书则在这些 H 和存储 theta 上使用精确实数点积，fixed terminal 分数来自缓存。实际 δ 为新旧存储字的精确差时，b−Aδ 对应新 theta 的同一实数点积。它不自动等于重新执行 dot/bias 后的机器结果，不涵盖不同加法次序、FMA、上游表示/Belief/ACT 的重新计算、交易执行或未知 transition law。后续部署仍需原路径重放和独立价值/行为验收。

## 6. 审阅结论

所提 simplex 支撑函数上界正确，内缩盒搜索与外盒证书可以一致使用。必须补齐：负 signed margin 不能作 feasible primal lower；空行/全零 marginals 的边界；真实 exact RHS 的语义与 sign；t cap 与弱 tie 的命名；solver gap 与 exact certificate gap 的区分。
