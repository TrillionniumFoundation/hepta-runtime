# 固定终端风险阈值的 Q16 原生决策核

## 目标与范围

使用已冻结实验的风险代理目标 `mean − γ·CVaRα − c·calls`，其中 γ=1/4、α=19/20，故 λ=γ/(1−α)=5。本核处理固定终端时刻、同一已付费用 f、同一全局辅助阈值 η 下的 STOP / PUT / CALL 比较。它不计算 Continuation Q，不重新选择 η，也不把条件风险的最优 η 当成全局风险的 η。

令最终二元事件概率为 p；CALL 的未扣费收益以概率 p 为 +1，否则为 −1；PUT 的收益相反；STOP 未扣费收益为 0。三者扣除相同费用 f。省略三个动作相同的常数 −γη 后，固定 η 的分数为

\[
Q_a=\mathbb E[R_a]-f-\lambda\mathbb E[(f-R_a-\eta)_+].
\]

该设定保留已付费用对全局固定阈值的影响，而不是在每个历史状态将其重置。

## 精确的终端比较

写 z=f−η、δ=2p−1，并定义

\[
h_-=(z-1)_+,\quad h_0=z_+,\quad h_+=(z+1)_+,\quad
d=h_+-h_-,\quad k=h_-+h_+-2h_0.
\]

直接展开两种二元收益的期望给出

\[
Q_{call}-Q_{stop}=\delta(1+\lambda d/2)-\lambda k/2,
\]
\[
Q_{put}-Q_{stop}=-\delta(1+\lambda d/2)-\lambda k/2.
\]

因此

\[
D=|2p-1|(2+5d)-5k
=2\{\max(Q_{call},Q_{put})-Q_{stop}\}.
\]

D 是比较量的两倍，不能把 D 本身当作 Continuation Q 的数值。`d∈[0,2]`，`k∈[0,1]`；d、k 均是 z 的 1-Lipschitz 函数。D>0 时方向由 p−1/2 决定；D<0 时 STOP 严格较优。相等时不声称唯一最优。

## 固定点表示与保守误差

取 S=65,536，独立向下量化 P=⌊Sp⌋、F=⌊Sf⌋、H=⌊Sη⌋，声明域为 p∈[0,1]、f,η∈[0,2]。记量化值为 p_q,f_q,η_q。保守地使用

\[
|p-p_q|<1/S,\qquad |(f-\eta)-(f_q-\eta_q)|<2/S.
\]

因为 |2p−1|≤1、2+5d≤12，故

\[
|D(p,z)-D(p_q,z_q)|
\le24/S+10/S+10/S=44/S.
\]

这是保守上界。两个独立 floor 误差之差还可给出更紧界，但本冻结核保持预声明的 44/S，不根据测试结果改阈值。

原生实现使用移位变量 Z=F+2S−H，所有中间数均用 u64。三个 hinge 的整数阈值分别为 S、2S、3S。令 d_int=S·d(z_q)、k_int=S·k(z_q)，则比较

\[
A=|2P-S|(2S+5d_{int}),\qquad B=5Sk_{int}.
\]

A−B=S²D(p_q,z_q)。当 `A>B+44S` 时接受对应方向，当 `B>A+44S` 时接受 STOP；其余返回 ABSTAIN。合法输入域中 A≤12S²、B≤5S²，连同裕量都小于 2^36，计算没有 u64 溢出。方向接受时 P 不在中心格点；floor 不会把已接受的方向跨过 1/2。

任意非法输入 `P>S`、`F>2S` 或 `H>2S` 最终返回 INVALID。全部算术为 wrap，总定义的比较/select 不会因非法输入先触发算术异常；非法中间回绕不被当成合法决策。

## 原生、VM 与证明范围

返回码为 STOP=0、PUT=4、CALL=5、ABSTAIN=6、INVALID=7。Core 有单函数、单基本块和 49 条操作。237 个预冻结案例包括固定网格、裕量邻域、7 个非法输入及 4 个此前已暴露的实际状态见证。实际见证的 η=117/100 是机制诊断中选定的共同阈值，不是新 holdout 上选择的超参数。

live 安装中 237 案例的 baseline/candidate native 与 VM 四路全部匹配；baseline 与 candidate 是相同不可变 ELF，故结果为 unchanged、无 adoption。此有限案例结论与上面的实数误差推导相互补充，但它们不替代从任意 Core 输入到最终 ELF 的独立全输入证明。

原 live lowering_refinement 返回 unsupported；较新、未修改的离线检查器对该 branch ELF 的三项 15 秒查询均为 UNKNOWN。后继显式 CMOV 计划将机器路径从 256 降为 1；风险乘数 5→6 的负控返回 SAT/refuted，正例及非法返回值负控仍为 UNKNOWN。所有源、机器字节、查询、成本和未完成状态分别保留；后续组合证明需要独立记录，不得倒填这些历史状态。
