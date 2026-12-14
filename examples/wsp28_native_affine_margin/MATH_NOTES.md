# WSP28 数学域、包含证明与执行边界

本说明对应 [contract.py](contract.py)、[实际 HIA 源](affine_margin.hepta)、[冻结 kernel 协议](PROTOCOL_FROZEN.json) 和 [独立审阅](evidence/INDEPENDENT_REVIEW.md)。算法的有界整数推导与 compiler/loader 的可信实现前提分开；没有宣称整个编译链的形式化 refinement 已证明。

## 1. 被验证的对象

给定精确实数 \(a_i,d_i,b,m\)，要证明单行 margin：

\[
 g=b-\sum_{i=1}^n a_i d_i\ge m,\quad 0\le n\le147.
\]

宿主提供包含原值的区间。令 \(P=2^{29}\)、\(S=P^2\)。原生输入整数满足

\[
-P\le A_{i,l}\le A_{i,u}\le P,\qquad
-P/16\le D_{i,l}\le D_{i,u}\le P/16,
\]

\[
-16S\le B_l\le B_u\le16S,\qquad -16S\le M\le16S.
\]

解释为 \(a_i\in[A_{i,l}/P,A_{i,u}/P]\)、\(d_i\in[D_{i,l}/P,D_{i,u}/P]\)、\(b\in[B_l/S,B_u/S]\)，且 \(M/S\ge m\)。

所有端点顺序、范围和长度都在 native 内检查。m 的源域也在宿主检查；ceil 后的整数若不可表示必须拒绝，不能截断或回绕。n=0 时点积是零，直接返回 b 区间。

## 2. 四角与逐项累加的包含证明

矩形上的双线性函数 \(ad\) 对任一固定 d 都对 a 仿射，对任一固定 a 都对 d 仿射。先把 a 移到其端点，再把 d 移到其端点，即可达到最小和最大值。因此令

\[
 p_i^-=\min(A_{i,l}D_{i,l},A_{i,l}D_{i,u},
             A_{i,u}D_{i,l},A_{i,u}D_{i,u}),
\]
\[
 p_i^+=\max(A_{i,l}D_{i,l},A_{i,l}D_{i,u},
             A_{i,u}D_{i,l},A_{i,u}D_{i,u}),
\]

就有 \(p_i^-/S\le a_id_i\le p_i^+/S\)。逐项求和和减法给出

\[
 L=B_l-\sum_i p_i^+,\qquad U=B_u-\sum_i p_i^-,
 \qquad L/S\le g\le U/S.
\]

即使源 A、b 或 delta 之间有相关性，把它们放入更大的矩形也不会破坏包含；可能只会增加保守性。HIA 接受条件是 signed 比较 \(L\ge M\)。因此

\[
L\ge M\quad\Longrightarrow\quad g\ge L/S\ge M/S\ge m.
\]

未通过下界门不等于原点 margin 一定失败，尤其是窄间隔边界；它只表示该分辨率的区间未能证明要求。

## 3. 每个算术中间量的界

输入检查后，每个整数乘积满足

\[
 |A D|\le2^{29}2^{25}=2^{54}.
\]

任一前缀和绝对值至多 \(k2^{54}\)，最终至多 \(147\cdot2^{54}\)。b 端点绝对值至多

\[
 16\cdot2^{58}=256\cdot2^{54}.
\]

所以每个输出端点绝对值至多

\[
 (256+147)2^{54}=403\cdot2^{54}
 =7\,259\,802\,599\,321\,239\,552<2^{63}.
\]

乘积、任一前缀和、输出的各次减法都在 signed int64 数学范围内。extent 在检查 n≤147 后才计算，48+32n≤4752。数据字加载和写入使用已校验的完整字范围。

**内核不计算 U−L 或 L−M。** 宽区间的 U−L 或跨符号比较的 L−M 可以超出 signed int64，即使每个单独端点合法。因此 HIA 使用显式 signed 顺序比较；宽度和误差统计在宿主 Fraction/大整数中计算。

## 4. u64 指令与 signed 语义

现有 HIA authoring 使用 u64。负数采用二补码，add/sub/mul 的 wrap 指令实现模 \(2^{64}\) 运算。上述界证明每个目标 signed 结果都能表示；模运算得到的 64 位字正是该整数的二补码，而非丢失有效结果位的近似。

signed_less 先比较最高位。符号不同则负数更小；符号相同则普通 u64 顺序与 signed 顺序一致。bounded(x,M) 接受低端 [0,M] 或高端 [\(2^{64}-M,2^{64}-1\)]，其数学域正是 [−M,M]。INT64_MIN 在本合同所有较小域之外，会被拒绝。

这个约定与把浮点数强制转整数不同。没有 native binary64 运算，也不把 Q29/Q58 结果伪称完整 binary64 验证。端点的精确源含义和向外转换由宿主负责。

## 5. 最小点外包的误差界

宿主首先使用明确的 Fraction 源值，再编码

\[
 A_l=\lfloor aP\rfloor,\quad A_u=\lceil aP\rceil,\qquad
 D_l=\lfloor dP\rfloor,\quad D_u=\lceil dP\rceil,
\]
\[
 B_l=\lfloor bS\rfloor,\quad B_u=\lceil bS\rceil,\qquad
 M=\lceil mS\rceil.
\]

域端点本身与网格对齐，因此原值在声明域内时，最小外包仍落在该域；不需要裁剪、归一化或向内舍入。每个 A/delta 区间宽度至多 \(P^{-1}\)，b 区间宽度至多 \(S^{-1}\)。

取任意同一矩形中的两点 \((a_1,d_1),(a_2,d_2)\)：

\[
 |a_1d_1-a_2d_2|
 \le |a_1||d_1-d_2|+|d_2||a_1-a_2|
 \le (1+1/16)P^{-1}.
\]

这里直接使用端点域 \(|a_1|\le1,|d_2|\le1/16\)，无需再添加一个交叉项。累加给出

\[
 0\le(U-L)/S\le n(17/16)P^{-1}+S^{-1}.
\]

最大 n=147 时约为 \(2.90922\times10^{-7}\)。若 m 不是 Q58 点，ceil threshold 还可引入小于 \(S^{-1}\) 的额外保守量；本次 WSP26 的 \(m=2^{-16}\) 已与 Q58 对齐。

该细宽界只适用于“每个源输入是精确点，取最小 floor/ceil 外包”。对本来就较宽的输入区间，只保留第 2 节的一般包含证明。资格中的最大宽区间确实远大于这个细宽界，并按不同条件验收，没有混用两个命题。

## 6. ABI 与输出不变

[固定 compiler 的 borrowed-byte wrapper](https://github.com/TrillionniumFoundation/Hepta/blob/4eb5d1242f49745f5bceb2134e2db5f189952478/hepta/hia_native_byte_abi.py) 在 Core 前检查长度上限、非空 null、地址数值 wrap 和存在 mutbuf 的范围重叠。真实分配来源和存活期仍由调用者保证；本轮只在合法分配内做别名拒绝测试，不用任意伪造地址证明 pointer provenance。

wrapper 的 extent 固定为 4752，才能容纳全部 147 项。wrapper 返回的 ABI error 在高 32 位；Core 的错误码位于低 32 位，正常成功返回 24。宿主 API 精确区分它们。

Core 的 validate 先读取、检查全部 header 和所有记录；此时没有输出写入。计算后仍检查最终两个端点的域和顺序，然后才调用 put 写 24 字节。所有可达拒绝都在写入前。输入合法却下界不足时，正常写入区间及 accepted=0，这是 gate 的结果，不是格式拒绝。

原始 4096 wrapper extent 在首次冻结前被独立审阅发现并修正，v1 未被计为合格 native 实验。新 v2 的 147 项和末项损坏边界均在首次冻结资格中真实执行。

## 7. 实际 checkpoint 的数学身份

WSP26 原行方向为 competitor 的 H 减去 target 的 H，b 使用 exact_rhs(term,theta,0)。editable Q 的基准分数是冻结 H 与存储参数的精确实数点积；fixed terminal 使用缓存固定分数。对应对象是“冻结 H 的实数 affine Q-head，加缓存终止分数”。

实际增量必须是

\[
 d_j=\operatorname{Frac}(\theta'_j)-\operatorname{Frac}(\theta_j),
\]

其中两边分别来自真实序列化存储词。不能先在 binary64 中相减，再把结果称作精确参数差。b 也不能换成 LP 为数值求解使用的 nearest binary64 RHS。

集成代码绑定全部原 source、A/H、b exact、metadata、target actions 和已知 graphs，再验证同一 candidate SHA、Q147 支持、实际较小 R0 和 Frobenius cap。1,500 行每行全部 147 坐标外包后进入 native kernel，不只挑成功子集。报告任何域拒绝、oracle 差异、包含失败或 gate 拒绝，不能修改区间再重试。

即便 1,500 行均通过，机器前向的 reduction 仍可能不同于理想实数 affine 模型。因此最后完整 NumpyPolicy 再执行 old1004，要求实际 margin \(2^{-17}\)、动作和原两种 law 价值身份一致。固定终止 tie 规则也由宿主验证；native 本行没有接管完整策略语义。

两种已知 point law 的保留不推出未知环境或任意中间 law 的保留。这是旧候选的原生 primal 验证联通，不是新一轮 LP、训练对比、全局 NDU 最优、完整 HIA 模型或生产接管。

## 8. 资格与可信边界

首次资格把 native 输出与独立 Fraction 四角算法比较，并对不超过四项的行枚举全部全局端点；源域与量化后域都对照。边界案例覆盖符号、147 项、空行、向外转换和拒绝时原字节保留。详细执行与独立审阅分别见 [qualification.json](evidence/qualification.json)、[INDEPENDENT_REVIEW_RECEIPT.json](evidence/INDEPENDENT_REVIEW_RECEIPT.json)。

这些测试不能替代整个 compiler、linker、loader、libc 和硬件的普遍正确性证明。可靠声明是：在明确的输入域和执行前提下，数学算法有包含及溢出推导，并且固定实际机器码通过了所列独立资格；真实模型集成另行冻结和记录结果。

