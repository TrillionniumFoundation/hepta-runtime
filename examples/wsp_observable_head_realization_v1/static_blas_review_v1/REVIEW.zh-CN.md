# 原 Actor 的 Q147 全域机器误差证书：静态可行性审查

## 结论与审查范围

**目前尚未建立原 NumPy / OpenBLAS Actor 在整个 Q147 参数盒上的机器误差证书。** 已冻结源码、依赖文件身份及母本 A 的逐词门，可以支持具体候选的原 Actor 完整前向验收；它们不能自行推出全域 \(\gamma_k\) 界、全域 Belief 机器常量，或“相同 H 词必有相同机器动作”的无条件结论。

“尚未证明”不是发现了数值异常。没有证据表明当前输出必然受地址、布局或其他 Q 行影响；目前也没有完整证明来排除这些可能影响。固定 BLAS 函数名不等于固定该函数内部及整个 matmul 调用的算术语义。

本次只读取冻结文本、公共 NumPy 源码及原有二进制元数据。**新模型、数组读取/解码、NumPy/SciPy 导入、求解器、DP、native、编译、主机/H 调用均为 0。** 未重复母本捕获、资格或科学实验，未修改研究 ref。以下形式推导不是实际二进制资格。

## 1. 冻结对象与实际运算

公开准备包 runtime blob `cde2f1f4e496ac1369852d5fa2911bb97b438a21`，123163 B，SHA256 `db2297fbf504b9fd6ec563438c1913197c5c527f059338f7649b0dff15dc8d2b`，已发表提交 `b7569ddad3abba00b0ad09571acf8a9a5526599c`。没有修改其中已冻结文件。

原私有 Actor carrier 为 heptatrader blob `207fe78d9eeeef4bba6d0b63e36743e1745129eb`，31554 B，SHA256 `4e1a2d76398730c731a0aa25bf96c2bd4ab1d7958ea9c1576ff02f01602abe19`。本报告只公开身份与接口分析，不复制完整私有源文。

原 Actor 先生成 48 维 tanh 隐状态，再做 **4×48 矩阵乘 48 维向量，最后另加 4 维 b2**。前三个输出是三个 continuation Q；第四个经 clip、exp、加法和除法形成 Belief，再生成两个 terminal 分数。STOP 为字面量 0。Q147 是前三行各 48 个系数及 1 个 bias；B49 保持存储词不变。

数学上补 H 的第 49 维为 1 是合理的仿射表示，**不能据此把原执行改称一个 49 项 F64 dot，也不能直接指定 \(\gamma_{49}\)**。

`actor_tap.py` 在原 tanh 结果处加命名表达式，返回喂给原 w2 matmul 的同一 ndarray 别名；删除 instrumentation 后逆 AST 等于原选定 AST。因此没有另跑 hidden、也没有换成缓存 H 的另一种 matmul。它不证明 instrumented 和 uninstrumented 程序在全参数盒内位等价；保留引用会改变生命周期，A 的实际逐词门仍是点态证据。

## 2. NumPy 2.3.5 源码的条件路径

本审查读取 v2.3.5 标记指向的固定提交 `c3d60fc8393f3ca3306b8ce8b6453d43737e3d90`：

| 文件 | Git blob | SHA256 |
|---|---|---|
| `numpy/_core/src/umath/matmul.c.src` | `39427a9d46ee097ea0d5c606b277db61ae046ee2` | `571eef661153f9cbfaa0d07e0003628898fe9424120c9ffc218ef73a6a2a245f` |
| `numpy/_core/src/umath/loops_arithm_fp.dispatch.c.src` | `94bc24811e1ddaad39b5af8db77ee273ad6f08ee` | `75352da4b6a7bd3140d3893b969e3d17038446c9e25c15130f78c340238c95de` |
| `numpy/_core/meson.build` | `efa3d1529386e5d911ccb3ea0b24f740e7a8ff93` | `b470d6ad9d0eeb7419049458973d468356ae3fae42050b3fd66bb703a700efc1` |

4×48 @ 48 对应 dm=4、dn=48、dp=1。在 HAVE_CBLAS、DOUBLE dtype 及 BLAS-compatible strides 条件下，源码进入 matrix-vector 分支、调用 DOUBLE_gemv，并非一般 GEMM。通常 C-contiguous W2 的映射是 CblasColMajor / CblasTrans、N=48、M=4、lda=48、alpha=1、beta=0；向量步长还取决于原 stride。不满足该条件时有其他循环。

这是**对应源码的条件分派结论**。当前二进制哈希没有把这份源码、编译选项、符号绑定、实际 OpenBLAS 内核连成证明，不能称已经观测到当前调用必走某个微内核。

随后 add ufunc 分别给四个元素加 b2，其源码也有 stride、overlap、SIMD 分派。原 Python 表达式保留两个 ufunc 的边界；本审查未假定跨调用做 49 项整体归约。NumPy 官方文档只说可用时使用优化 BLAS，不承诺唯一归约顺序。

## 3. 现有身份与证明缺口

依赖固定为 Python 3.12.16、NumPy 2.3.5，重要文件如下：

| 角色 | 大小 | SHA256 |
|---|---:|---|
| NumPy OpenBLAS `libscipy_openblas64_-fdde5778.so` | 25034001 B | `ee2039cf13a45e1e89f04d0cea9585657d93ffaa425594e1935161013fdf4e12` |
| NumPy `_multiarray_umath` | 10808937 B | `ba96467ae494babaf7c3458b09cc03c4200c2e10010860d80e452ffb8b01c8cd` |
| Python ELF | 13363368 B | `ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796` |

`run_capture.py` 在导入前把多个线程环境变量设为 1，并绑定单 CPU；验证网络 dtype/shape/有限性及 H 的 48 维 F64、有限性与 \(|H|\le1\)。它对 A 的六 score、Belief/logit、动作和表示 stream 设实际词/哈希门。

以下是尚未消解的证明义务，而非观测到的错误：

| 事项 | 当前边界 | 合格的闭合方式 |
|---|---|---|
| 实现身份 | 有文件哈希，没有完整源码到指令算术绑定 | 固定构建并审实际指令，或证明所有可达实现均属于受证算术族 |
| BLAS 内部路径 | 版本和线程环境是设置意图 | 证明有效 CPU/内核分派、归约族、有效线程行为；可覆盖多种顺序，不必唯一 |
| 布局和别名 | dtype/shape 已检查；全域 stride/alignment/overlap 不变式未证 | 由构造源码或元数据合同证明；若因素无关则证明无关，无须冻结绝对地址 |
| FP 环境 | 单核不等于所有 worker 的同一 FP 状态 | RNE、FMA/收缩、FTZ/DAZ、必要时 x87 语义，无并发写 |
| 全域范围 | A 的有限性不证明全盒安全 | 外包全部乘积/部分和及 subnormal；排除溢出、NaN |
| 上游 H | 非 Q 词固定、A 上捕获 | 全域机器 H 不变式，或统一 H 误差界；逐候选门只证该候选 |
| B49 到 terminal | B49 词不变 | 全 D 上该行及 sigmoid/terminal 全链常量证明，或非零误差包络 |

“不记录”不能推导“输出一定会变化”。部分条件可以直接由源码推得，不必事事增加运行探针；本报告不启动此类探针。

## 4. 可用的条件误差定理

令 D 是**实际存储 F64 参数**的域，每词半径按新存储词与母本词的精确实数差定义，不按序列化前 proposal 的差定义。当前准备中的 editable 半径为
\[
R=\frac{268435455}{4294967296}<\frac1{16}.
\]
对固定状态 i、行 r 和参考 H，令
\[
s_{ir}(\theta)=\sum_{j=1}^{48}w_{rj}h_{ij}+b_r,\quad
B_{rj}=|w^A_{rj}|+R_{rj},\quad B^b_r=|b^A_r|+R^b_r,
\]
\[
S_{ir}=\sum_j B_{rj}|h_{ij}|+B^b_r.
\]
本审查不读取父词或 H 数组，没有计算实际 \(S_{ir}\)。

### 条件

须对 D 上每个允许调用证明：

1. 输入是指定存储 F64 实数；H 的参考条件见后文。
2. 使用 binary64 round-to-nearest ties-to-even 和渐进 underflow。没有未计入的混合精度、近似指令、FTZ/DAZ 或 FP 模式修改。
3. 原表达式各乘积/偏置按规定参与一次；后续是有界加法树或 FMA 累积。任何额外缩放、分块修正均已纳入算术图，不因“它是 BLAS”而忽略。
4. 每输出最多 m 个舍入位置，\(mu<1\)、\(u=2^{-53}\)；所有中间操作无溢出/NaN，不仅最终结果有限。

令最小 subnormal \(\eta=2^{-1074}\)。局部模型为
\[
\operatorname{fl}(x)=x(1+\delta)+\epsilon,\quad
|\delta|\le u,\quad |\epsilon|\le\eta/2.
\]
对上述乘积叶节点加求和/FMA 的算术族，
\[
|\widehat s_{ir}-s_{ir}|
\le\gamma_m S_{ir}+\frac{m\eta}{2(1-mu)},\qquad
\gamma_m=\frac{mu}{1-mu}.
\]

**证明。** 展开每个原始项的传播系数：每条路径最多 m 个 \(1+\delta\)，其相对扰动不超过 \(\gamma_m\)。每个 additive underflow 误差最多经同类路径放大 \(1/(1-mu)\)，位置至多 m 个。对各原始项和误差求绝对值上界即得结论。此展开使用所规定的求和算术图；若实现有其他数值变换，须另证，不能只据数学 BLAS 接口套用。

例如一个**新指定** scalar 核按 48 次单独 RN 乘法、48 次从零累加、再一次 RN bias add，保守取 m=97。这个 97 是新核的证明参数，**不是本报告给原 BLAS 认定的参数**。FMA 可以改变结果与舍入次数；只要整个可达路径族经过证明，可以统一取该族的 m 上界。

无溢出须覆盖所有部分和。简单求和族可用所有项的绝对值及舍入误差包络证明；最终相消后很小不能保证中间安全。“训练权重通常很小”不是证明。

### H 不完全固定时

若只知各候选实际 H 与参考 H 的逐坐标差满足 \(|H^\theta_{ij}-h_{ij}|\le E^H_{ij}\)，还须加输入扰动项
\[
\sum_j B_{rj}E^H_{ij},
\]
且舍入幅度界改用 \(|h_{ij}|+E^H_{ij}\)。只有全 D 上 H 词不变已证，才可设这一项为零。非 Q 权重不变意味着理想上游函数不变；重新加载/分配上下文是否保留机器词，仍须证明。单个候选完整 forward 的 H 门只证该候选。

## 5. FTZ/DAZ、underflow 与范围

Intel 官方区分 DAZ（subnormal 指令输入视为零）和 FTZ（subnormal 结果置零），二者不同于标准渐进 underflow。相对项 \(\gamma_m S\) 不能单独覆盖这类执行。

设最小 normal \(\lambda=2^{-1022}\)、输入 flush 映射 T，则可先给输入变化界
\[
|T(w)T(h)-wh|\le\lambda(|w|+|h|)+\lambda^2.
\]
还要计 bias 输入 flush。这只处理输入，**没有处理每个中间节点的 flush**，不可当完整核界。

严谨路线是绑定算术图，对各节点依次做有理数向外区间：DAZ 输入、精确运算、RNE 外包、FTZ 映射及误差传播；或者全域证明所有相关输入和中间结果均 normal 或精确零。参数盒内相消/近零不能用 A 的数值行为排除。\(\eta/2\) 是精确有理误差常数，无须它本身能存成 F64。

`np.seterr`、二进制哈希和单次输出一致性不替代 FP 环境契约。没有观测 FP 状态也不等于状态错误；当前只是没有全域证明。

## 6. “相同 H”何时推出相同实际选择

### 充分条件与反例

两次调用有同一整套 head 参数词、H 词和 bias，相同确定算术语义（或所有可达分派位等价已证）、相同 terminal 变换、合法动作和 first-index 顺序，无并发修改与特殊值，则逐计算节点归纳得到相同 score 词和动作。

需要考虑的是**影响算术语义的上下文**：dtype、shape、stride、leading dimension、别名/overlap、alignment 类、CPU/二进制分派、FMA/归约、有效线程与 rounding/FTZ/DAZ。源码若证明某因素无关，就可以从等价键删去；不应盲目把绝对地址当新模型输入。固定 DGEMV 函数名并不自动证明该完整契约。

仅有数学表达式一致不够。三个乘积 \(1,2^{-53},-1\) 在 RNE 下有
\[
\operatorname{fl}(\operatorname{fl}(1+2^{-53})-1)=0,\qquad
\operatorname{fl}((1-1)+2^{-53})=2^{-53}.
\]
与分数 \(2^{-54}\) 的竞争动作相比，winner 不同。这是手算反例，不声称原 OpenBLAS 实际采用了其中某种顺序。

### 共享 C 和全域排除

相同 H 允许共享**理想实数仿射参考** \(C_{ia}(\theta)\)。即使机器上下文尚未证明相同，也可以共享这个数学参考，同时为各调用保留各自机器误差。

不能把 C 偷换成共享的**实际机器 score**，然后凭冲突标签排除原 F64 参数盒。WAIT index1 与 REPAIR index3 在理想共同 score 上的相反 first-tie 要求不可兼容；升级成原机器不可行需要上述等价性，或覆盖所有调用的有效误差排除证书。

若 \(|q^{machine}_{ia}-C_{ia}|\le e_{ia}\)，实际选择 a 的必要闭约束为
\[
C_{ia}-C_{ib}\ge-(e_{ia}+e_{ib})
\]
对每个合法竞争 b 成立。对更早的 b，机器实际需要严格大于，但放松成上述弱式仍是合法 outer。不得随意加入正 margin 排除近 tie 原本可行的存储词。

当前准备稿的“同 H 标签冲突”须限定为理想仿射几何，或补齐原机器条件。已有完整候选 forward 门不因这项限定失效。

## 7. B49 固定与 terminal 常量

Q147 只改前三行、B49 词保持相同，保证第四行的**理想仿射函数**不变。如果另证整个 head 调用中该行算术与候选 Q 改动无关、logit 输入词相同且 sigmoid/terminal 全链保持同一确定程序，terminal 机器词才在全 D 固定。

目前没有证明这种全域独立性，也没有证明独立性失败。**不得据元数据缺失断言其他 Q 行污染了 Belief；也不得只据 B49 同词把全域 terminal 误差设为零。**

为保留 outer 包含性，可以选固定有理参考常数 c，证明全 D 上
\[
|q^{machine}_{terminal}(\theta)-c|\le e.
\]
允许 e 很松。例如，若另有全链 \([-1,1]\) 范围证明，可取 \(e=1+|c|\)。本报告没有把该条件当成当前二进制全链已证。没有有效包络时，应放松或移除相关 head 约束，不能默认为 e=0。

若由 logit 误差推 terminal 界，理想 clip-sigmoid 的 Lipschitz 常数不超过 1/4，理想 terminal 映射不超过 1/2；还须加实际 exp、加、除、倍乘、减法的机器误差。理想 Lipschitz 常数不是 libm/ufunc 的实际准确性证书。

对**一个候选**，原 Actor 完整 forward 可直接核 logit、Belief 和 terminal 返回词与父本一致；通过即获得该候选的点态事实，不能反推整个 D 恒定。

## 8. 候选验收与确定算术 HIA 头的分工

| 路径 | 能证明什么 | 不能证明什么 |
|---|---|---|
| 原 Actor 实际候选完整 forward | 该序列化候选在固定 states/profile 上的表示、score、动作与 terminal；实际存储 delta、冻结词 | 未试候选的统一误差、全盒最优/不可行 |
| 理想仿射 LP/MILP/闭式提案 | 对明确 surrogate 的解；有已证误差外界时可构造原模型上界 | 没有机器外界时排除原 F64 解 |
| 放松 head 的固定 law Bellman outer | 其余假设及误差已证时，更松的值上界 | 共同权重实现性、真实未知 law 收益 |
| 新确定算术 HIA head | 新模型 \(M'\) 的显式运算和误差，须独立实现与资格 | 自动成为旧 NumPy 模型 M 的证明 |

最小推进顺序：

1. 继续原完整 Actor 的逐候选验收。序列化后审计实际 Q147 差、B49/非 Q 全词，覆盖所有 protected states；terminal、表示、动作门是点态证据。
2. 若候选实际动作表与已证目标策略逐态相同、图/评价对象身份一致，可因策略相同复用已存值/PDI，不需重新 DP 伪造新增证据。仍限已曝光的有限状态和固定 law。
3. 有用的全域原模型 upper 需补原二进制算术族、上下文、H/terminal 以及范围证明。未补齐时不得用未证 \(\gamma_k\) 报严格 gap 或原模型不可行。
4. 可另设计新 HIA head：明确每项产品、累积顺序、独立 bias、RNE/FTZ 或固定点规格；独立实现、证明、构建、资格后命名 \(M'\)。既有 Q32 branching-DAG value kernel 不自动证明 F64 head。本报告没有执行这些步骤。
5. 迁移先验收 \(M'\) 母本动作；若所有 protected states 的动作与图同旧模型，可按“相同策略”复用值，不能宣称 score 词或执行器等价。要声称修复原 M，仍须在 M 验收候选。用 margin 桥接 M 与 \(M'\) 需要两边有效误差界；否则只能做有限候选的实际动作比较。

## 9. 交付状态

已完成：固定源码路径识别；条件 GEMV 与独立 bias 分解；原有元数据证明边界；条件误差定理及证明；同 H 的机器前提；terminal e=0 的条件；点态验证和新 HIA 迁移分工。

未完成且未声称完成：当前 OpenBLAS 全域误差证明、实际指令或 FP 状态观测、全域 H/terminal 常量证明、新候选/forward、HIA head 实现/资格、实际 MILP、模型提升或 NDU 收益。本报告是可审的证明义务与条件方案，不是实验 PASS。

## 10. 一手资料

- [固定 NumPy matmul 源码](https://github.com/numpy/numpy/blob/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/numpy/_core/src/umath/matmul.c.src)
- [固定 NumPy 浮点算术源码](https://github.com/numpy/numpy/blob/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/numpy/_core/src/umath/loops_arithm_fp.dispatch.c.src)
- [固定 NumPy 构建源码](https://github.com/numpy/numpy/blob/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/numpy/_core/meson.build)
- [NumPy 2.3 matmul](https://numpy.org/doc/2.3/reference/generated/numpy.matmul.html)
- [NumPy 2.3 global state](https://numpy.org/doc/2.3/reference/global_state.html)
- [OpenBLAS runtime variables](https://www.openmathlib.org/OpenBLAS/docs/runtime_variables/)
- [Intel FTZ/DAZ](https://www.intel.com/content/www/us/en/docs/dpcpp-cpp-compiler/developer-guide-reference/2025-0/set-the-ftz-and-daz-flags.html)
- [NumPy thread safety](https://numpy.org/doc/2.1/reference/thread_safety.html)

文档用于接口、分派与 FP 模式事实；条件定理和边界划分是本次推导，不宣称文献首次。NumPy tag 对应源文本与已固定二进制之间的构建绑定尚未证实，所有相关路径陈述均保留该限定。
