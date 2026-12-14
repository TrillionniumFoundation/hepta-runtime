# WSP27 数学对象、编码残差与接受门

本说明对应 [PROTOCOL_FROZEN.json](PROTOCOL_FROZEN.json)、[bridge.py](bridge.py) 与 [run_incumbent.py](run_incumbent.py)。它解释为什么“已知策略有一份正确的权重实现”“数值 MILP 在容差内接受初始解”和“新候选的实际策略满足价值条件”是三件需要分别检查的事。

## 1. 保持原优化问题身份

沿用 WSP25 原问题，记存储的目标为 c、稀疏矩阵为 A，行界为 l、u，变量界为 a、b，整数域为 I。数值优化对象是：

\[
 \min_x c^\top x,\qquad l\le Ax\le u,\quad a\le x\le b,\quad x_I\in\mathbb Z.
\]

原 c 已将四个 world/law 根价值的等权最大化转成最小化。原 score 比较使用 \(m=2^{-16}\)，参数搜索盒为

\[
 R_0=\frac1{16}-2^{-32}
 =\frac{268435455}{4294967296}.
\]

WSP27 不改变这些项，不添加“目标至少达到 incumbent”这一新行。只有最终实际模型的后验接受门要求平均根价值不低于输入候选。

| 变量或行 | 数量 |
| --- | ---: |
| Q 参数增量 | 147 |
| 动作 one-hot 变量 | 3,788 |
| 两种 law 的价值变量 | 2,008 |
| 全部变量 | 5,943 |
| one-hot 行 | 1,004 |
| editable score 行 | 5,212 |
| Bellman upper 行 | 7,576 |
| Bellman lower 行 | 7,576 |
| 全部行 | 21,368 |

矩阵有 323,755 个非零存储项。原 2,147 次已知 law 解析动作剪枝、3,012 次固定终止动作排除及其变量界保留。联合身份涵盖 CSC data、indices、indptr、c、integrality、变量上下界和行上下界；它不只比较矩阵形状或总行数。源 H 和两种 point graph 的身份也单独核对，避免相同维数掩盖数据变化。

所有数目及原源码见 [冻结协议](PROTOCOL_FROZEN.json) 与未修改的 [原 planner](vendor/wsp25/planner.py)。

## 2. 三种不同的 x

### 2.1 实际序列化模型

令 \(\theta_j\) 是母本 Q 参数的存储 binary64 数，\(\theta'_j\) 是 WSP26 候选对应存储数。语义增量定义为

\[
 \delta_j^{\mathrm{sem}}
 =\operatorname{Frac}(\theta'_j)
 -\operatorname{Frac}(\theta_j).
\]

必须先把两个存储数分别精确转换，再做有理数减法。先执行浮点减法再转 Fraction 会丢失我们要测量的差异。

输入候选的范围包括完整 checkpoint。代码检查除 Q147 外的对象不变，Belief 第四行逐位不变，并核对 canonical JSON 身份。这里有理数差的来源是实际保存的参数，不是未落盘的优化向量。

### 2.2 精确语义向量

对每个状态 s，已知策略 \(\pi(s)\) 的合法动作 one-hot 为

\[
 z_{s,a}=\mathbf 1[a=\pi(s)].
\]

两种已知 point law 各自的价值由原有限无环图递推。对有后继的分支采用原奖励和分支费用约定：

\[
 V^\pi_\lambda(s)
 =r_\lambda(s,\pi(s))
  +\sum_k p_{\lambda,k}
     \left(V^\pi_\lambda(s_k)-f_{\lambda,k}\right).
\]

终止行使用原终止奖励；不另增 continuation 或 reset 解释。所有已绑定概率、奖励和费用在该语义层以 Fraction 运算。将 \(\delta^{\mathrm{sem}}\)、z 和这两组 V 放入原 variable_map；每个原列必须恰好赋值一次，重复、遗漏和未知域均拒绝。

### 2.3 传给后端的 binary64 向量

后端需要数值数组，因此每个语义坐标只转换一次：

\[
 x^{64}_j=\operatorname{RN}_{64}(x^{\mathrm{sem}}_j).
\]

语义向量和数值向量分别封存哈希，并报告转换误差。一个实际参数差不一定能由单个 binary64 精确表示。例如旧参数 \(2^{-80}\)、新参数 \(1/4\) 的精确差为 \(1/4-2^{-80}\)，但差转为 binary64 为 \(1/4\)。本例相加仍重构新参数；不能假定所有参数均如此。

因此另以原序列化函数执行

\[
 \theta_j^{\mathrm{rebuild}}
 =\operatorname{RN}_{64}(\theta_j+x^{64}_j)
\]

并要求整个重构 checkpoint 的 canonical SHA 等于输入。它测量的是求解器初始 Q 增量与已经验收模型之间的联通，不以小范数误差代替身份相等。

## 3. 两种精确性不能混为一谈

### 冻结 H 的 affine 间隔

WSP26 的 `exact_rhs(..., 0)` 使用冻结特征 H 与母本参数各自的 Fraction，形成精确实数点积。fixed terminal scores 则沿用缓存的固定分数。故理想证书的对象是：

> 冻结 H 的实数 affine Q-head，以及缓存的固定终止分数。

它不是“机器缓存 Q 分数再加 \(H\delta\)”的近似对象。WSP27 重新计算输入候选的精确间隔，要求与 WSP26 原证书相同且达到 \(2^{-16}\)。完整 NumpyPolicy 的浮点归约和所有原物理算子另行执行，要求实际 editable 比较至少 \(2^{-17}\)。理想证书不取消机器前向验收。

### 存储 MILP 的精确残差

对交给后端的 \(x^{64}\)，还可以把 A、x、每个有限界的实际存储浮点数分别转成 Fraction，再精确计算行值：

\[
 s_i^{\mathrm{stored}}
 =\sum_j \operatorname{Frac}(A_{ij})
             \operatorname{Frac}(x^{64}_j).
\]

行违约定义为

\[
 \rho_i=\max(0,\ l_i-s_i^{\mathrm{stored}},
                    \ s_i^{\mathrm{stored}}-u_i),
\]

无穷界对应项省略。变量界和距离最近整数的偏差同理检查。此“exact stored”证书精确描述的是存储二进制系数，不把它们自动提升为未舍入的符号模型。

原 CSC 浮点乘法与另一次 CSR Fraction 累加均检查全部行，并单独报告宿主累加的舍入差。接受初始编码的门是各类最大违约都不超过 \(\tau=1/100000000\)，即预声明 \(10^{-8}\)。

若 \(\rho_i>0\) 但 \(\rho_i\le\tau\)，容差门可通过，但严格不等式已违约。因此：

- `within_declared_warmstart_tolerance=true` 仅指冻结容差；
- `strict_exact_encoded_primal_feasible=true` 要求所有精确存储行、界及整数偏差均为零。

负数或小数表示误差不会被人为抹掉。公开报告保留最大值和正违约数量；所有逐行正违约及其有理数残差留在私有 witness。

## 4. 后端提交和返回状态

本轮与原 SciPy 使用相同内置 HiGHS 模块。构造 `HighsLp` 后，通过 `getLp()` 读回并逐项核对 shape、目标、offset、minimize sense、CSC 和全部界/整数类型。`getOptions()` 验证五个原选项和冻结默认值。完整 seed 经 `HighsSolution.col_value` 提交，并读回 byte-check。

`setSolution` 返回 kOk 不是数学可行性证书，也不证明 MIP 搜索已经把此解认作可行 incumbent。该返回码只进入接口记录；独立预检先于真实 `run()`，求解器运行后的状态另行判断。

只允许一次真实 `run()`。返回候选要求模型状态属于代码允许检查的最优或预算终止状态，info 有效、primal solution status 为 feasible、solution.value_valid 为真，且完整向量长度正确、数值全部有限。每个条件分别留证据，不只检查一个 success 布尔值。

HiGHS 的目标为 \(-\bar V\)。报告中的 raw objective 与 dual bound 保持最小化符号；它们不能直接与正向效用混读。`mip_gap` 是比例值，日志可能再乘 100 显示百分数。尽管 `mip_rel_gap=0`，保留的 `mip_abs_gap=1e-6` 和数值可行性默认值仍存在。报告不据此声称精确全局最优或零有理数间隙。

官方固定源及独立读取回执在 [接口审计](evidence/interface/INTERFACE_AUDIT.zh-CN.md)；这些实现细节对应真正冻结的二进制，而不是另一个 highspy 版本。

## 5. 后验门的基准和逻辑

令 A 表示母本，G 表示输入 oldguard 策略，C 表示求解器返回后经实际序列化、完整前向得到的候选策略。两种 point law 记为 \(\lambda\)，两个暴露 world 记为 w。

原 WSP25 的全状态保留门要求

\[
 \forall w,\lambda,s,\quad
 V_{C,w,\lambda}(s)\ge V_{A,w,\lambda}(s).
\]

新增的 oldguard 比较只有四个根的平均：

\[
 \bar V_C=\frac14\sum_{w,\lambda}V_{C,w,\lambda}(s_{0,w})
 \ge
 \bar V_G=\frac14\sum_{w,\lambda}V_{G,w,\lambda}(s_{0,w}).
\]

第二个式子不推出任一单独根的保留，更不推出相对 G 的全状态保留。例如一个根增加 \(\varepsilon\)、另一个减少 \(\varepsilon\) 可以使平均不变。因此代码直接用两者相对母本的根差相减，报告

\[
 \Delta^{C-G}_{w,\lambda}
 =\Delta^{C-A}_{w,\lambda}
  -\Delta^{G-A}_{w,\lambda}.
\]

若候选完整前向的动作在所有状态都等于 x 选择的动作，才复用所选策略的 exact_values，核对与验证器输出的精确价值 SHA 一致，随后报告相对 G 的每状态正、零、负计数及最小变化。动作不一致时不把所选动作的价值冒充实际模型价值；此时原完整验证门也会拒绝。

最终接受的合取为：

1. 返回数值向量通过同一编码容差审计；
2. 原 WSP25 完整验证器的支持、参数界、动作、实际间隔及母本保留门全部通过；
3. 实际候选平均根价值不低于输入 G。

相对 G 的细分状态计数只是报告，不参与筛选，也不改变已冻结优化模型。拒绝时保留候选身份、原因和私有 witness，不再修改参数重试。

## 6. 小型资格所覆盖的内容

手算例保留 147 维参数区间，但只有两状态、两 point law。根动作包括 STOP、wait、固定 submit；后继状态只有固定终止动作。wait 的 branch fee 为 \(1/8\)，后继奖励在两种 law 分别为 1 和 \(3/4\)，所以选择 wait 时：

\[
 V_1=1-\frac18=\frac78,\qquad
 V_2=\frac34-\frac18=\frac58,\qquad
 \bar V=\frac34.
\]

合成后端返回的最小化目标应为 \(-3/4\)，已记录为首次资格的结果。该例通过完整模型回读、完整 seed 回读和返回解审计；它不是 1,004 状态原模型实验。

另外分别构造了 fractional one-hot、参数界违约、选中 Bellman 行违约，以及小于容差但严格为正的残差。最后一种必须出现“容差通过、严格精确可行不通过”，防止两种状态被实现误合并。非有限 x、重复列赋值和不支持的整数类型直接拒绝。测试也覆盖了上文不完全可表示的参数差与实际重构一致的案例。

这些资格证明相应路径已真实执行，并不证明所有可能矩阵、所有 HiGHS 状态或其他平台二进制都正确。真实问题是否通过初始门，仍由云端首次运行回执决定。

## 7. 可以证明的范围

这里能精确核验的是已绑定的存储参数、冻结 affine H、两种已知有限 point graph、以及所传存储 MILP 的逐行残差。两个 point law 都通过，不推出整个连续 law 区间、任意状态相关扰动或真实环境都通过；多步策略价值对局部转移参数通常并非简单单一仿射函数。

本目录也没有加入新的状态信息、修改事件图或解决 First-Passage/Reset 的结构表达问题。一个新的 optimizer 初始解无法增加模型看不到的信息。HIA typed patch、软件 binary64 线性求解和 bounded Bellman row 的独立原生执行证据可以支持未来组合，但本实验中的完整优化、Fraction 图递推和模型验证仍在宿主执行。

因此实际结果应表述为“冻结已知 law 和暴露开发状态上的候选及验证”，保持浮点求解状态、精确策略价值证书与未知环境收益三者分开。

