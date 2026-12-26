# 固定 η 终端 NDU 相对价值：原生组合接口草案

状态：仅接口与数学范围设计；没有生成 HIA、执行资格、读取 checkpoint 或调用 Actor。待 root 的目标函数推导确认，以及前置 binary64 原生算术资格终态后，再封存独立程序与固定人工输入。

## 1. 准确任务

输入三个有限 binary64 数：`p ∈ [0,1]`、`C ∈ [0,2]`、`η ∈ [-1,3]`。η 是本次调用给定的固定标量；此程序不优化 η，不推断 p，不宣称实现全局 NDU 最优策略。

给定 γ=5，实数参考为：

\[
x=C-\eta,\quad
A=1+\frac52\big((x+1)_+-(x-1)_+\big),\quad
\rho=\frac52(1-|x|)_+,\quad d=2p-1.
\]

\[
q_{STOP}=0,\quad q_{PUT}=-Ad-\rho,\quad q_{CALL}=Ad-\rho.
\]

域内 `x ∈ [-3,3]`、`A ∈ [1,6]`、`ρ ∈ [0,5/2]`，因此 A 严格为正。此输出直接保留相对 STOP 的价值；不需要计算 `ρ/A`，也不增加除法原语。

还可得实数域 `A+ρ ≤ 6`：x≤−1 时为1，−1≤x≤0 时为6+5x，0≤x≤1 时为6，x≥1 时为6。结合 `|d|≤1`，两动作 q 均在 `[-6,6]`。这些是实数参考的范围，不将其直接当作所有浮点中间量的已验证逐位断言。

## 2. 固定逐操作浮点顺序

`add`、`mul` 使用前置原语的 RNE、gradual underflow 语义。neg 与 abs 仅翻转/清除已验证有限 binary64 的符号位。positive-part 对数值≤0 返回规范 +0；不会依赖无序 NaN 比较。

1. `x = add(C, neg(η))`
2. `left = positive(add(x, 1))`
3. `right = positive(add(x, -1))`
4. `hinge_diff = add(left, neg(right))`
5. `A = add(1, mul(2.5, hinge_diff))`
6. `rho = mul(2.5, positive(add(1, neg(abs(x)))))`
7. `d = add(mul(2, p), -1)`
8. `ad = mul(A, d)`
9. `qSTOP = +0; qPUT = add(neg(ad), neg(rho)); qCALL = add(ad, neg(rho))`

总计9次 add、4次 mul，另有有限域与 hinge/argmax 比较。所有常量1、−1、2、2.5都可精确表示。原语调用数是一个组合 kernel 内部的运算结构；不得与外部 native invocation 次数混淆。不会使用 FMA 或允许编译器重结合这些调用。

## 3. 拟定 ABI

`ndu_terminal_relative_eta_f64_rne_v1(readbuf, mutbuf) -> u32`

- 输入严格24 bytes：按顺序 p、C、η 的3个 little-endian u64 浮点位模式。
- 输出严格64 bytes：x、A、rho、d、qSTOP、qPUT、qCALL 的7个浮点位模式，最后8 bytes为动作编号 u64（0 STOP、1 PUT、2 CALL）。最后一词明确是整数，不是 binary64。
- 固定 tie rule：按 STOP、PUT、CALL 顺序，仅当新 q 严格更大时替换；+0与−0数值相等。
- 先验证所有输入有限、域与完整 buffer extent，再计算全部局部输出；全部成功后才写 mutbuf。任何拒绝保持整个输出原字节。
- 拟定状态：0 success；1 nonfinite input；2 outside declared domain；3 bad extent；4 arithmetic primitive error / impossible internal invariant。新状态表独立于前置算术包装器。
- 有效输出只接受无别名、独立 read/mut buffers，须由真实 host ABI 路由资格证明，不能只靠 kernel 文本。

## 4. 独立 oracle 与审计分层

同一固定输入用两份参考值：

1. **逐操作 Fraction → RNE oracle**：按上面每一步将精确有理数结果舍入到 binary64，完整保留 signed-zero 规则。native 的全部64 output bytes、状态、输入不变及失败输出不变，均与这一 oracle 比较。这是组合算术正确性的资格门。
2. **实数 NDU 参考**：将输入浮点词视为其精确有理值，直接按第1节实数公式计算。单独报告各 q 的精确误差、实数与浮点 argmax、并列情况、实数最优与次优 gap。不会把两份参考混为同一 oracle，也不会隐去靠近动作边界的差异。

若实数最优动作唯一，gap>2E 且 E 是三个 q 的共同绝对误差上界，则浮点 argmax 必须一致；仅有 gap≤2E 不推出错误，也不推出一致。每例的精确误差可形成输入局部证书；少量例的最大误差不自动成为整个连续域的上界。

待封存人工例覆盖：p端点/1⁄2、x的−3/−1/0/1/3、两个 hinge 的相邻浮点输入、动作阈值两侧、signed zero、最小 subnormal p、越域/NaN/Inf、short/long/empty buffers与错误原子性。此草案没有先筛选例或挑选 pass 输出，也没有已执行结果。

## 5. 与权重编辑和模型质量的边界

这一程序改变终端 decoder 语义，是一个新的算法组件。它不属于原147/4324词的 P641 编辑，不复用此前负质量候选作为新 decoder 通过证据。即使算术资格通过，也只证明固定域组合函数；迁入 Hepta Neuron 仍需绑定费用/状态/Belief来源、终端与 continuation 的调用位置、完整模型身份及隔离质量协议。旧147/4324编辑与 rollback 的历史结果保持不变。
