# ACT 上游变化的条件可达上界

本稿在本事件唯一数值计算之前写定。允许 scorer.1/scorer.3 改变前三项统计量，固定 ACT 首层并允许末层预算内编辑。结论限于带显式 anchor 误差的理想实数图，不是 GPU 全图数值证明或质量改善。

## 来源与假设

部署 laya/common.py SHA256 为 `09367ede4c900fba2116e3dfdfe857dce63aa717e773b63f91051a1bc1191e7f`。ACT 是 Linear(772,256)、GELU、Linear(256,2)。pooled=h[:,0] 包含 encoder、type embedding 与可选 head。scorer logits 转 float，屏蔽槽位设有限 -1e4，然后 softmax(logits.detach())。detach 不删除数值依赖。

尾四维依次是 top1、top1-top2、ent、k/255；k=有效 marker 数量 clamp 到至少 2，ent=-sum(p*log(max(p,1e-9)))/log(k)。固定输入/mask 时第四项不变。本事件读取首层零基列 768、769、770 的 256×3 个 F16 数值，不含列 771。

假设 pooled 的 768 维、ACT 首层及其 bias、末层 bias 固定；有限 logits 的理想 softmax 产生归一概率；GELU 是 g(x)=x*Phi(x)。部署 nn.GELU() 以及实际 Torch 默认 approximate="none" 源码已核对，但不构成 kernel 误差证明。

有效末层编辑 Delta P 只允许前 64 列，且 ||Delta P||_F<=||P||_F/200。F32 两因子、合并及 admission 的舍入差异未在此证明。scorer 自身预算不用于界，故可覆盖更大的理想输出集合；encoder/type/head/ACT 首层变化不在范围内。

epsilon 绑定整 256 维捕获 F32 hidden h_obs 与**同一固定 pooled/k、原始理想 ACT0+GELU anchor** h_0^*：||h_obs-h_0^*||_2<=epsilon。本事件不测量该误差。它不是新旧 scorer 差，也不是仅前 64 维误差。

## 统计量盒与 hidden 变化

top1 与 top1-top2 在 [0,1]。p 非负、和为 1，clamp 常数 epsilon_c>2^-30、k>=2，因此

\[
0\le-\sum_jp_j\log\max(p_j,\epsilon_c)\le\log(1/\epsilon_c)<30\log2,
\quad0\le ent<30.
\]

理想 10^-9 及其 F32 表示均大于 2^-30，由脚本精确检查。有限 padding 可以贡献熵，不能假定 ent<=1。故新旧前三项差的绝对值逐分量不超过 d=(1,1,30)。

GELU 导数 g'(x)=Phi(x)+x*phi(x)。因 |x|phi(x)<=1/sqrt(2*pi*e) 且 pi>3、e>8/3，有 |g'|<5/4。令 J 为固定首层尾三列，v=(5/4)|J|d。于是 |h_new^*-h_0^*|<=v，可以写 h_new^*=h_obs+e+u，||e||_2<=epsilon、|u|<=v。

## 联合末层界

w=P_0-P_1，beta=b_0-b_1，I 为前 64 维。两行编辑差 delta 满足 ||delta||_2<=sqrt(2)||Delta P||_F。令 r_up=||P||_{F,up}/200，rho=sqrt(2)_up*r_up。

\[
\begin{aligned}
m_{new}^*&\le w^Th_{obs}+\beta+|w|^Tv+\|w\|_2\epsilon
+\rho(\|h_{obs,I}\|_2+\|v_I\|_2+\epsilon)\\
&\le c_{0,i}+c_1\epsilon,\\
c_{0,i}&=w^Th_{obs,i}+\beta+|w|^Tv+\rho(\|h_{obs,i,I}\|_{2,up}+\|v_I\|_{2,up}),\\
c_1&=\|w\|_{2,up}+\rho.
\end{aligned}
\]

这由三角不等式、逐坐标盒界及 Cauchy-Schwarz 得到。同时对统计量盒与末层范数球取界，无需假定所有组合可实现。

## 严格阈值与允许 anchor 误差

T>0 时，理想 ACT 概率达到 5/6 必须 margin>=T*log5。由正项级数

\[
\log5=2\sum_{j=0}^{\infty}\frac{(2/3)^{2j+1}}{2j+1}
>2\sum_{j=0}^{3}\frac{(2/3)^{2j+1}}{2j+1}>8/5.
\]

最后比较由精确有理数验证。固定 mu_low=T*(8/5)，逐状态 slack_i=mu_low-c0_i、epsilon_allow_i=slack_i/c1。若 c1>0 且 0<=epsilon<min_i epsilon_allow_i，则所有 72 个保存状态的理想 margin 都严格低于 ACT 阈值。额外 OOD gate 进一步收缩 ACT 集合。若最小 allowance 非正，则本次没有得到非负 epsilon 充分条件，不调盒、预算或精度重跑。

另报告最小 allowance 的数学 floor。只有 floor>=0 且 floor 严格小于 allowance 时，epsilon<=floor 才被标记为非严格形式的充分条件；不能以显示小数替代精确比较。

## 数值方法、范围与协议勘误

所有 F16 尾列、F32 hidden/head/bias 和 T 都精确提升为 Fraction。范数使用整数 isqrt 构造最小 128 位 dyadic 向上界 q/2^128，验证其平方>=原有理数、前一格点平方<原数。乘加与验收保持有理数；decimal_approx 仅用于展示。六个无数据边界例覆盖 0、1、2、极小/极大二进有理数及 7/11。

只调用 action_head_diagnostic.load 解码和校验，不调用 fwd/run/direct/pgd/main，不导入部署模型或 Torch。计数为 0 encoder/full-model forward、72 saved-hidden linear arithmetic rows、0 optimizer、0 new parameter candidate、0 training update、0 live mutation。不可覆盖的 start 文件阻止同一事件重跑。逐行结果与原输入留在私包，Git 只存源码、证明、冻结信息与汇总。

原冻结协议 SHA256 `4c08135b9c1887d6b88b201fc57146565e9c88fee58db690cc736273b862482c` 保持原字节。其 selected_numeric_data_loaded_before_protocol=false 措辞过强：1536 字节原始 uint16 words 已在协议前捕获落盘，转换后数值/界分析尚未开始。因此明确 data_capture_preceded_protocol=true、bound_numeric_analysis_started_after_protocol=true；不称数据盲预注册。源码冻结完成之后才执行唯一计算，不按结果调参。

最初 /workspace 创建目录遇到 ENOSPC，只导致文件写入失败，未开始数值计算；改用独立 /tmp 目录。后续工作区空间恢复不改变公式、冻结输入或科学问题。文件准备失败不计作第二次科学实验。

本计算未使用标签、未生成新样本，不是 fresh OOS 或质量对比。它对“旧固定 hidden 界不覆盖上游 scorer 改变”的范围缺口给出条件扩展。实际 anchor 误差和 F32 特征、softmax/log/GELU/linears、低秩因子及 admission 的舍入尚未统一界定。允许 epsilon 的正余量可以为后续独立冻结的误差验证提供预算，不能在验证前宣称实际全图不可达。
