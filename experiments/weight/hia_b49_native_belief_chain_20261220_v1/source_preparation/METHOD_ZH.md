# B49 原生 clip / sigmoid / 双终端：数学与验证合同

## 当前结论

本包已经写出完整 HIA 源，不依赖主机 exp 或 div，使用既有三个 RN 原语和整数长除法。源码准备只执行了一次精确有理数常量证明和一次 HIA 文本生成；尚未装配、链接、加载或调用本新内核。不得把源码准备结果写成实际 native 资格。

研究候选仍是原 B49 F32 字，未做新参数搜索。独立同平台 PAIRED2288 的真实结果是 BP4 2267/2288、候选 2186/2288、5 修复与 86 回退；原 SAME50 的 46→50 不能推广。该结果文件 SHA e8f808cfe34af37bc36e46e8b8d866babca27aa0cb25f80efbcdeaab7396b062，来源 research_resume21/paired2288_execution_local_v1/wsp601614-belief49-paired2288-20261220-v1/scientific/RESULT.json。本原生链继续用于验证计算与保留拒绝坏候选的事实，质量和生产标志保持 false。

## 1. 实际 HIA 能力边界

资格闭包位于 hia_common/execution_preparation_v2/compiler。实际 program schema 是 hepta.hia.program.fp64_words_research.v1；不能将其改称通用 program.v10。选择的 x64 emitter 对 FP word 只接受：

- f64.bits.add.rne。
- f64.bits.mul.rne。
- f32.bits.widen.rne。

每一项都在 SSE2 内保存完整 MXCSR、安装 0x1f80（round-to-nearest/ties-to-even、gradual underflow、异常屏蔽）、执行对应指令，然后恢复原 MXCSR。没有 exp/div/sigmoid opcode。源码方案不扩展 compiler，也不修改已资格 Q147 核。

已读当前普通 upstream catalog（runtime e3fcc20a3bc17c0ae59a36dbec20edd542e495b2，hia/authoring/public_hia_service_upstream/hepta/hia_opcodes.py，Git blob d707bf40cd234920954d5adf9fa1ec8069e8c731）也不能提供这些超越函数；它与上述研究闭包不同。这里复用研究闭包，不把普通 catalog 的可用性扩大。

## 2. Head 的实际算法

对 48 个保存隐藏字 H_i，按 i 增序计算：

a_0=+0，p_i=RN64(w_i H_i)，a_{i+1}=RN64(a_i+p_i)，z=RN64(a_48+b)。

F32 权重通过既有 exact widen 提升。共 48 次乘法、49 次加法、49 次 widen；不融合 FMA，也不采用 BLAS dot 次序。H49 最后一字必须为 +1，bias 仍单独加。

令 u=2^-53，eta=2^-1075，S=sum |w_i H_i|+|b|，gamma_97=97u/(1-97u)。在全部有限 F32、|H_i|<=1 的 ABI 域，S<49·2^128<2^134，所有中间值远小于 F64 溢出阈值。一个保守的全域误差是：

|z-z_exact| <= gamma_97 S + 97 eta/(1-97u)。

这是对精确实数线性式的界，不是对某次 NumPy dot 的误差承诺。实际 NumPy 与 native logit 字异应单列；若要证明它们的输出动作相同，须再核实际比较 slack，或将两侧各自误差同时加入。

## 3. Range reduction 与固定多项式

z 的符号在整数位域中读取，a=min(|z|,700)。clip 对实数值是 1-Lipschitz。三个固定 F64 字：

- ln2_hi = 3fe62e42fee00000。
- ln2_lo = 3dea39ef35793c76。
- inv_ln2 = 3ff71547652b82fe。

n=floor(RN(RN(a·inv_ln2)+1/2))。这个 floor 直接由非负 F64 的指数与尾数位移解码，未调用主机浮点转换。n 转 F64 使用精确 (2^52+n)-2^52。随后按以下顺序执行：

r=RN(RN(n·ln2_hi-a)+RN(n·ln2_lo))。

exp(r) 使用 degree-16 Taylor 的 Horner 式；每个 1/k! 系数由整数/有理数 nearest/ties-even 转换得到。它是固定解析系数，未用 checkpoint、误差扫描或训练拟合。

P=c_16；k=15..0 时 P=RN(c_k+RN(rP))。随后 t=RN(P·2^-n)。

常量证明只通过整数和 Fraction 完成：

ln2=2 sum_{j>=0} 1/[(2j+1)3^(2j+1)]。

取前 64 项，下界 L 为精确部分和，尾项上界
9/[4(2N+1)3^(2N+1)]，N=64。由端点有理数验证 inverse residual、split residual 和全部误差不等式。常量证明不是对本新内核做调用。

具体条件链：

1. inverse residual <=u；实际 split residual <2^-85。
2. 0<=n<=1010，|n ln2-a|<.347。
3. hi 尾数低 21 bit 为零；乘整数 n 的有效位数最多 42，故 n·hi 精确。
4. 乘低项和两次加减包括绝对下溢 eta，给 |r-(n ln2-a)|<u。
5. |r|<7/20。

Horner 的系数误差用 u sum |c_k r^k| 控制，32 次操作误差用 gamma_32 与 32 eta/(1-32u) 控制，degree-16 截断尾用
[1/(1-R)] R^17/17!，R=7/20。
再以 exp(r)>=1-R 除之，得到相对误差 <128u。不是省略舍入后的 Taylor 理论截断误差。

证书还验证 P>1/2、P<2。n=0 时 r=-a，所有 Horner 中间量落在 (0,c_k]：对每级 c_k-R c_{k+1}(1+u)-eta 及最终加法舍入做精确正下界检查；负乘积与 RNE 单调性保证该级 <=c_k。因此最终 P<=1。n>=1 则 P<2、2^-n<=1/2。因此全域 0<t<=1。

因为 n<=1010、P>1/2，乘 2^-n 的结果仍正常，缩放精确；不能将任意 power-of-two 乘法不加条件地称为精确。结合 range residual，t 相对 exp(-a) 的误差 eta_t<130u。

## 4. 不新增 div 的正确舍入倒数

d=RN(1+t) 属于 [1,2]。d=1 和 d=2 两端分别返回 1 和 1/2。对其余 d，写作 d=m·2^-52，2^52<m<2^53。

初始化 q=0、r=2^52。每轮将 q、r 翻倍；若 r>=m，令 r-=m、q+=1。执行 53 轮。循环不变量：

q_k m+r_k=2^(52+k)，0<=r_k<m。

最终 q=floor(2^105/m)。比较 2r 与 m 得到舍入方向；相等时仅在 q 为奇数时进位。被打包的 significand 为 q，实际 fraction 是 q-2^52，exponent=1022；不能把完整 q 按 OR 直接塞进 fraction。

r 翻倍小于 2^54，q 翻倍后小于 2^53，均在 u64 内。内域最近于 1 的 d，其精确缩放商小于 2^53-1，舍入不会进到 2^53；端点由独立分支处理。结果严格为 RN64(1/d)。这与先前近似 Newton 的误差合同不同，本实现没有执行 Newton。

## 5. 稳定 sigmoid 与双 terminal 的全域误差

非负 z 使用 p_hat=RN64(1/d)；负 z 使用 p_hat=RN64(t·RN64(1/d))。后一分支避免求 exp(+a)。它与原 NumPy 的 exp(-z) 具体实现和除法路径不同，不能承诺逐位相等。

对于 t=e(1+delta)，e=exp(-a)，|delta|<=eta_t：

|p(t)-p(e)| <= eta_t/[4(1-eta_t)]。

d 的一次 RN、正确 RN 倒数以及负分支的一次 RN 乘法，其合计绝对误差 <4u。乘法结果为 normal，因为 t>2^-1011、倒数>=1/2。故

|p_hat-sigmoid(clip(z_native))|
< eta_t/[4(1-eta_t)]+4u
<2^-47。

概率在 [0,1]，因此乘 2 精确。两个终端独立计算 RN(1-RN(2p_hat)) 与 RN(RN(2p_hat)-1)。最后加减的绝对舍入误差不超过 u+eta，于是相对于理想双终端：

terminal_absolute_error <2 probability_absolute_error+u+eta <2^-46。

若参考的是精确 head 的 clipped sigmoid，则另加 head_error/4 到概率界、head_error/2 到 terminal 界。未给 NumPy exp 假定一个未验证的全域 ulp 界。

p=.5 时两个最终表达式都产生 +0；本实现直接分别求值，不通过改符号位伪造另一端。符号反对称的数学关系与实际 signed-zero 字身份要分别记录。

## 6. 双层独立验证

第一层是保留的整数 IEEE oracle：逐 add/mul/widen 复现 RNE 原字。对 n 转浮点采用直接 rational rounding，倒数采用任意精度整数除法，不复刻 target 的 magic-word 或 53 轮长除法。它验证算法执行字节；不能单凭它说明近似 sigmoid 接近数学 sigmoid。

第二层独立超越函数包围不使用 ln2 reduction 或 target polynomial：

- x=a/2048，小于 1/2。
- exp(-x) 的交错级数 degree32 给上界、degree33 给下界。
- 投影到 192-bit fixed-point，11 次向外舍入平方，得到 exp(-a) 的包围。
- 用单调的 1/(1+t) 或 t/(1+t) 转换成概率包围，再变换两个终端。

这个参考只做整数/Fraction 算术，无 host exp。在 a=700 等极小指数端，192-bit 投影未必保留 exp 的相对精度，因此它只检验概率和终端的绝对误差界。全域指数相对误差由前述解析常量证书承担。不能把独立包围称为原始 NumPy 位同参考。

## 7. 首个新 native 门：待审、尚未执行

固定 14 个 target 调用：

- 1 次 probe32：16 个固定非负 F64 字及各自负号，含 signed-zero、subnormal、normal 边界、ln2/2 邻字、1、2、20、700 邻字和最大有限值。
- 1 次合成 head12：固定 49 F32 参数，含 F32 最大数/反号、最小 subnormal、简单系数；12 个固定 H 行覆盖抵消、饱和、下溢和零。
- 12 次拒绝：元数据、零计数、超界计数、绑定、高参数位、最后非有限参数、最后 H 超界、最后增广字、短 input/output/header、最后非有限 probe。

合计 12 个原生 B49 行、44 个原生 sigmoid 行、12 个整数 head reference、44 个整数 sigmoid reference、44 个独立真实 sigmoid 包围。全部为合成数据，实际 checkpoint 行为 0。对每个 target 调用记录前置持久 intent、实际状态、全输出与输入前后、readonly/canary、MXCSR；所有拒绝验证精确错误码和完整输出未改。

只有这一新模块的一次 assembly 和一次顶层 emission；复用的 emitter 内部还有一次 emission，总计 2。无 Rust/旧 684 源重建、旧 24/27/59 复跑、模型主体、Actor、DP 或参数搜索。完整 executable driver、编译闭包、请求和资源上限冻结并经 root 审阅后才执行；本文件不构成当前执行指令。

## 8. 真实保存 H 的后续范围

已有 CURRENT_H48.f64le 共 878592 B，SHA09503668f821fa85c051c132f5f508fdaf5c999c57f40fedc3c0e1d39f634c0f；它是当前 BP4 2288 输入来源，不是 R3 13452 或旧 LP design H。新的 PAIRED2288 已独立重算并得到同字 H，仍保留两次运行各自来源与数值 profile。

未来真实门要固定候选原字、H、2288 行身份、实际 baseline/candidate 分数和全保护比较；不重新算 body，不把复制旧 terminal 算作原生 Belief。若 native 改变了原 NumPy 动作，必须报告差异及原因，不能选择更好的一侧来声称原候选通过。原 86 回退仍是质量拒绝事实；本次功能门不清除该事实，也不授予 NDU 值转移或生产资格。

