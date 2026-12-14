# Q32 数值核的可检查算术论证

这些论证以 HIA `u64` 加减乘的模 \(2^{64}\) 语义、逻辑右移、正确的 readbuf/mutbuf ABI 以及冻结编译器行为为前提。资格检验有限案例；它没有证明编译器本身。所有变量均先通过完整输入验证。

## 1. 不用 u128 的乘法分解

记 \(S=2^{32}\)。折扣原始词 \(g\in[0,S]\)，signed i64 输入值 \(x\in[-2^{63},2^{63}-1]\)。取 unsigned magnitude \(m=|x|\le2^{63}\)；负值使用 unsigned `0-word`，因此最小 i64 的 magnitude 正确等于 \(2^{63}\)，并没有 signed abs 溢出。

写成 \(m=hS+l\)，其中 \(0\le h\le2^{31}\)，\(0\le l<S\)。则

\[
mg/S=hg+\lfloor lg/S\rfloor + (lg\bmod S)/S.
\]

`part=l*g` 的上界为 \((S-1)S=2^{64}-2^{32}\)，严格小于 \(2^{64}\)。`high*g` 的上界为 \(2^{63}\)。二者组合出的 quotient 是 \(\lfloor mg/S\rfloor\le m\le2^{63}\)，所以求 quotient 的加法没有 unsigned overflow；当 \(h=2^{31}\) 时，唯一可取的 \(m\) 为 \(2^{63}\)、\(l=0\)。

以 `remainder=part&(S-1)` 判断：

- remainder 大于 S/2 时加 1；
- remainder 等于 S/2 且 quotient 为奇数时加 1；
- 其余保持 quotient。

这正是正 magnitude 的最近偶数舍入。因为 \(mg/S\le m\) 且 m 为整数，舍入结果不大于 m。正输入因此不超过 \(2^{63}-1\)；负输入允许 magnitude \(2^{63}\)，恢复符号得到最小 i64。最近偶数舍入关于 0 对称，所以先对 magnitude 舍入再恢复符号等于 signed ties-even。

独立参考采用 floor 除法：\(q=\lfloor z\rfloor\)，\(r=z-q\in[0,1)\)；按 \(r>1/2\) 或 \(r=1/2,q\) 为奇数决定 q+1。它直接覆盖负半整数，不使用上面的 magnitude 分解。

## 2. 数学加法与夹取

两个 signed i64 数 a、b 相加，unsigned 实际机器词 \(w=(a+b)\bmod2^{64}\)。若 a、b 符号相反，则数学和必处于 signed i64 范围。

同号输入的符号若与 w 的符号不同，恰好是 signed overflow：

- 两者非负而 w 为负：数学和大于 \(2^{63}-1\)，也一定大于合法上界 H，故真实夹取结果为 H；
- 两者为负而 w 非负：数学和小于 \(-2^{63}\)，也一定小于合法下界 L，故结果为 L。

其余情况 w 的 signed 解释等于真实数学和，直接用 `signed_less` 比较 L/H 即可。比较器先比较符号；同符号时 unsigned 排序与 signed 排序相同（负数词都平移了相同的 \(2^{64}\)）。

不能先把 overflow 后的 w 当作真实和再夹取。例如正溢出会看起来像负数；本实现先判断 overflow direction，因此避免这个错误。projection_count 在 overflow 时必加 1；无 overflow 时仅当夹取后结果不等于原和时加 1。边界恰好相等不计 projection。

## 3. 循环不变量与输出写入

在循环开始时，`current` 是已计算的下一时刻值，并处于 `[L,H]`。terminal 的范围由验证保证。第 1 节保证折扣乘积是合法 signed i64，第 2 节保证新值是正确数学和的夹取，故仍在 `[L,H]`。归纳得到所有 n+1 个输出正确。

n 在 1..512，所有输入偏移至多 8232，8 字节 load 不越过 8240；最大输出写偏移为 \(16+8n=4112\)，8 字节 write 不越过 4120。主循环恰好 n 次、每次 i 减 1，不存在数据依赖的无界循环。

`validate` 在任何 put 前检查每个事件；输出大小也先按 n 精确核验。可预期的输入拒绝路径没有写入。底层异步终止、硬件故障或编译器违背语义不属于这一结论。输入和输出的重叠由冻结 foreign wrapper 在进入内核前拒绝。

## 4. 同一夹取递推的累计舍入误差

将 raw word 除以 S 得到物理效用单位。比较本实现值 \(\widehat U_k\) 与**完全相同 stored terminal、instant、discount 和上下界**，但乘法不做 Q32 量化的实数递推

\[
U_n=t/S,\qquad
U_k=\operatorname{clip}_{[L/S,H/S]}
(i_k/S+(g_k/S)U_{k+1}).
\]

nearest-even 的乘法误差不超过半个 raw 单位，即 \(2^{-33}\) 物理单位。固定区间投影是 1-Lipschitz，且 \(\gamma_k=g_k/S\in[0,1]\)，所以

\[
E_n=0,\qquad
E_k:=|\widehat U_k-U_k|
\le \gamma_k E_{k+1}+2^{-33}.
\]

递推得

\[
E_k\le 2^{-33}
\sum_{j=k}^{n-1}\prod_{r=k}^{j-1}\gamma_r
\le(n-k)2^{-33}\le512\cdot2^{-33}=2^{-24}.
\]

空乘积为 1。终端误差为 0。活动夹取不会放大这一界，甚至可能降低误差。资格逐位置用 Fraction 计算同一个 real clipped recursion 并检查较宽但统一的 `(n-k)*2^-33` 界；显示的 float 最大误差只是诊断，验收比较不使用 float。

该定理没有把 clipping 改写为无 clipping 的累计收益，不能推出财富或固定-law 全局价值的同样误差界。若原始实数输入被量化、不同 law/状态改变即时值或折扣、或者需要 FBSDE driver，须单独加上相应误差传播与身份契约。

## 5. 外层验收必须补齐的语义

本数值核的输入不含事件 digest、observer/goal 版本、状态投影、候选参数 hash、动作合法集、law 身份或费用出处。通过数值资格不认证这些语义，也不等于 `recursive.rs` 的整个验证链已迁入 HIA。

外层至少须固定目标/参数/单位、终端函数、边界、事件顺序与摘要、实际候选 forward、行动与费用合同；若做固定未知 law 的鲁棒验收，应对每一个固定整条路径的 law 分别评估，再在 root 比较。不得把逐状态允许 law 切换的 rectangular Bellman 目标冒充固定-law 目标。本目录只补数值路径这一项，不改变此前已发布的全局-law 反例或模型证据。
