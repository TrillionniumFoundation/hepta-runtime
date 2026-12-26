# 固定 η 组合程序：条件性的全域舍入与动作界

本证明只针对 `INTERFACE_DESIGN.zh.md` 的固定运算顺序，假设各有限 binary64 add/mul 已满足 RNE 语义、比较精确、positive-part 按规定实现。它不是当前 native 调用已经通过的证明，也不涉及 checkpoint 或模型收益。没有执行任何例、Actor或原生程序。

## 1. 域与统一局部误差

输入为其浮点词所代表的精确有理数，`p∈[0,1]`、`C∈[0,2]`、`η∈[-1,3]`。帽号表示按拟定序列实际舍入后的值。

先用有界性证明所有算术操作的精确待舍入结果绝对值小于16，不预先假设误差界：

- `x̂∈[-3,3]`，因为精确差在此区间，端点可表示且 RNE 单调。
- `L̂=positive(RN(x̂+1))∈[0,4]`，`R̂=positive(RN(x̂−1))∈[0,2]`。由于 RN 与 positive 单调，L̂≥R̂。
- `D̂=RN(L̂−R̂)∈[0,4]`，故 `Â=RN(1+RN(2.5D̂))∈[1,11]`。
- `ρ̂∈[0,2.5]`，`d̂=RN(RN(2p)−1)∈[-1,1]`。
- `âd=RN(Âd̂)∈[-11,11]`；最后两个 q 的精确待舍入和在 `[-13.5,11]`。

上述各端点都精确可表示；这也排除了 overflow，并保证 Â≥1。对绝对值小于16的任何精确待舍入值，binary64 RNE 的绝对误差至多

\[
\epsilon=2^{-50}.
\]

因为最高可能 binade `[8,16)` 的 spacing 为2⁻⁴⁹，而 RNE 的半格为2⁻⁵⁰；更小的 normal 与 subnormal 误差不更大。这里保留了比逐操作精确分析宽松的统一界。

## 2. 相对实数参考的误差传播

令无帽变量按输入精确有理值直接计算第1节实数公式。positive-part 和 absolute-value 对绝对距离均为1-Lipschitz。

\[
|\hat x-x|\le\epsilon,
\qquad |\hat L-L|,|\hat R-R|\le2\epsilon,
\qquad |\hat D-D|\le5\epsilon.
\]

因此

\[
|\hat A-A|\le\frac52\cdot5\epsilon+2\epsilon
=\frac{29}{2}\epsilon,
\qquad |\hat\rho-\rho|\le\frac52\cdot2\epsilon+\epsilon=6\epsilon.
\]

对 d 保守地将乘2与减1都计一次误差，有

\[
|\hat d-d|\le2\epsilon.
\]

实际上域内乘2精确，可以进一步收紧，但本界不需要利用它。用 `|d̂|≤1` 和实数 `A≤6`，先分解

\[
\hat A\hat d-Ad=(\hat A-A)\hat d+A(\hat d-d),
\]

于是经过 ad 的一次舍入后，

\[
|\widehat{Ad}-Ad|\le\left(\frac{29}{2}+12+1\right)\epsilon
=\frac{55}{2}\epsilon.
\]

最后 q 加法再加ρ误差及一次舍入：

\[
|\hat q_{PUT}-q_{PUT}|,
|\hat q_{CALL}-q_{CALL}|
\le\left(\frac{55}{2}+6+1\right)\epsilon
=\frac{69}{2}\epsilon<35\epsilon.
\]

STOP 始终是精确+0。因此可登记保守的统一误差常量 `E=35·2⁻⁵⁰`，前提是实现与该固定序列和域完全一致。这是解析连续域界；不是从有限资格例的最大误差外推。

## 3. 有条件的动作一致性

若实数三动作中的最优者唯一，且它与次优者的 gap 严格大于 `2E=70·2⁻⁵⁰`，则浮点 argmax 与实数最优者相同。对任意竞争动作，其差至少为 `gap−2E>0`。

gap≤2E 的区域必须保留实际精确有理 oracle 的逐例结论，不能宣称稳定。实数并列的动作要另列；固定的 STOP→PUT→CALL tie rule 仅规定同一浮点程序的确定性，不保证跨越一次舍入后保持实数并列。

本证书认证的是给定 p、C、η 下的终端计算和动作比较。它不认证 p 的校准、η 的全局选择、C 的状态语义、continuation、费用过程或整模型质量。
