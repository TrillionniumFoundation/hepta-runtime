# Reset 秩一公式、尺度 gauge 与 fit53 材料化接线：独立静态审阅

结论：原秩一定理在声明的固定线性、严格次随机条件下成立；原 finite renewal 生成元还有一个精确的正尺度对称性。此对称性不产生收益改善，不能把参数冗余记为模型缺陷。实际 fit53 部署使用 core.tables，不能把 raw 参数编辑自动认作有效推理编辑。本次仅阅读源和原77项说明算例结果，未重跑它们，也未读新 checkpoint 数值或运行模型。

## 1. 原 Reset 定理的范围

对固定状态充分的系统 \(q=r+Mq\)，要求 \(M\ge0\)、全部可行编辑后行和均不超过同一个 \(c_0<1\)。若被改行确有固定系数 \(a_i\) 乘 Reset 概率行 \(K_i\)，把质量由 j 移到 k 的完整概率可行区间为 \([-K_{ik},K_{ij}]\)。Sherman–Morrison 恒等式给出的分母连续且在整个可行区间非零，在零点为1，故处处正；导数符号固定，单坐标端点最优成立。奖励沿同一坐标线性变化时，增加的即时项也按原文进入分子。

三个适用限制不可省略：

- 必须固定 \(a_i,r\)、其它行、初始权重及完整策略；任意物理 Reset 均值/方差编辑一般不是这条单行仿射路径。
- 原 core.tables 是无折现 CTMC 转移表，理想行和为1。不能直接令无限时域 \(M=\mathrm{core.tables}\) 并套严格次随机逆矩阵。有限 deadline DAG 或独立正折现的周期系统须另行绑定。
- \(C=0\) 仅保证该初始权重的目标恒定，未必每个状态价值恒定。均值改善也不推出 CVaR/亏损概率改善。

原公开77检查与源码的固定两状态精确例相符，证明的是说明算例；本审阅没有把它们提升为 fit53、Pocket4、HIA 或真实 Reset 编辑的执行成绩。

## 2. 当前生成元的精确尺度对称性

令 active 节点 \(u_i=-1+2(i+1)/(n+1)\)，\(x_i=b u_i\)，\(i=0,\ldots,n-1\)。两边界为 \(\pm b\)，所以最外 active 节点与相邻边界距离均为
\[
d_x=\frac{2b}{n+1}.
\]
当前 generator_from_physical 的边界跳转使用这一完整 \(d_x\)。它不是“中心单元距边界 \(d_x/2\)”的另一个离散化；此前 half-cell 反例不能作为修改这里边界率的依据。

对 drive \(d\)、reliability \(\rho\)，漂移为
\[
\mu_d=\beta+g d(2\rho-1),\qquad
a_\pm=\frac{\sigma^2}{2d_x^2}\pm\frac{\mu_d}{2d_x}.
\]
diffusion 字段是标准差 \(\sigma\)，不是扩散系数 \(D=\sigma^2/2\)。

对任意正数 \(c\)，作
\[
(b,\sigma,g,\beta,m_+,m_-,s)\mapsto
c(b,\sigma,g,\beta,m_+,m_-,s),\quad \gamma\mapsto\gamma.
\]
于是 \(d_x\mapsto c d_x,\mu_d\mapsto c\mu_d\)，全部 active 左右率不变。重置 Gaussian 的标准化端点为
\[
z_{\pm,j}=\frac{e_j-m_\pm/b}{s/b},
\]
其中归一化 Voronoi 边界 \(e_0=-1,e_n=1\)，其它边界由相邻 u 的中点给出。因此每个 z 和相应截断 Gaussian bin 概率不变；recovery rate \(\gamma\) 及两重置行也不变。完整生成元 Q 完全相同，故对原 dt 有理想 \(e^{dtQ}\) 相同。

初始 prior_distance、发射符号和三个预测阈值都在归一化坐标上；public、confusion、历史、网络参数保持不变。由每步质量推进、正发射归一化和未来无新观察推进的归纳，mass、bank、hidden、belief、Q 及策略输出在理想实数模型中保持不变。改变真实环境或改用绝对阈值时，不能照搬该结论。

这不是重新计算 torch/NumPy 表后的逐位 F64 结论。sigmoid、tanh、Gaussian 实现、matrix_exp 与舍入可能使重新材料化的词不同。表本身若已与 raw 不一致，符号证明也不能证明现存表的来源一致性。

## 3. 八个 raw、七个有效物理方向的精确含义

生成元经由
\[
(\sigma/b,\ g/b,\ \beta/b,\ m_+/b,\ m_-/b,\ s/b,\ \gamma)
\]
七个组合分解，所以表示映射的微分秩至多7。对有限 raw、learn_boundary=True 和原光滑参数化的实数内点，raw→八个物理量的 Jacobian 非奇异；尺度轨道可在足够小邻域内由 raw 实现。

可行尺度开区间为
\[
\max(.8/b,.35/\sigma)<c<
\min(1.2/b,.8/\sigma,.9/|g|,.2/|\beta|),
\]
零 gain/bias 对应上界项省略。其它归一化 Reset 范围和 \(\gamma\) 不变。这个开区间包含1。具体 raw 修改由 boundary/diffusion 的逆 sigmoid 和 gain/bias 的逆 tanh 给出；reset±、reset_sd、recovery_rate 的 raw 保持不变。这里不是把所有 raw 直接乘 c。

在完整三个 drive \(-1,0,+1\) 的生成元 bundle 上，可证明局部秩恰为7：active 两率恢复前三个比值，refractory 对角恢复 \(\gamma>0\)。每个截断 Gaussian bin 的密度可写成 \(f(u)\propto\exp(\theta_1u+\theta_2u^2)\)。若参数方向使所有至少三个非空 disjoint bin 概率的一阶变化为零，则二次 score 多项式减其均值在每个 bin 内都有零点；非零二次多项式不可能有三个不同零点，因此该方向为零。单 Gaussian 的均值/正 sd 到 \((\theta_1,\theta_2)\) 的 Jacobian 非奇异。两均值共享 sd 的两行因此贡献恰三个独立方向。

这个 rank7 结论针对生成元 bundle。有限时刻表、实际可达状态、被压缩特征或固定 head 可能识别不到全部七维。固定 boundary、其它模型 family、原参数化边界、F64 饱和或正则项均需分别处理；预测尺度不变不意味着任意正则化训练目标不变。

## 4. 实际源码接线

| 层 | 已读取的原函数 | 实际数据依赖 |
|---|---|---|
| 学习 renewal core | joint_kernel.py 的 physical_from_raw、law、generator、transition | raw→physical→Q→torch.matrix_exp |
| 学习策略 | joint_model.py 的 Policy.representation / forward_row | full mass + scheduled bank + public43 → 85→48→4 |
| 材料化 | Policy.export(durations) | 为所有登记 dt 和三 drive 写 tables；同时存 generators/raw/physical |
| 部署 | joint_deploy.py 的 NumpyPolicy.__init__ / represent / predict | 非GRU分支只读 core.tables；raw/generators/physical 不进入该推理路径 |
| 独立 law | joint_law.py 的 IndependentLaw.generator | 独立 NumPy/SciPy 实现，同一 dx 与标准化 Reset bin 结构 |

全部四份原源 commit、blob、SHA 及原秩一定理/77检查身份列于 SOURCE_BINDINGS.json。部署路径的材料化断口是具体的：只改未消费的 raw 元数据不会改变所读的表；真正物理编辑必须重新材料化并单独验证全部实际表、完整 Actor 和固定外部规律的 NDU 风险。原内部信念转移不能被当作可任意编辑的真实环境转移。

## 5. 本包的可执行接口及剩余事实

exact_rate_compare.py 只用标准库整数和 Fraction。它把八个已冻结 physical F64 词解释为精确 dyadic 值，比较三个预设正尺度的左右率、两个 Reset 的标准化 Gaussian 端点和七个比值。它不调用 sigmoid、Gaussian CDF、expm、矩阵推进或模型；不输出新 checkpoint。相同标准化端点通过上文定理推出理想 Reset bin 相同，不能伪称已数值验证 Gaussian 表或任何 F64 完整前向。

输入还需根节点冻结实际小 metadata 的来源和八词提取绑定；当前没有代填旧值。程序记录全部三个尺度，包括越出 raw 内点范围者；后者只记代数恒等式，不作为可部署参数点，不换尺度补跑。尺度选择不依赖任何收益。

执行计划目前为零次；旧77项不重跑，父本不编辑。实际 checkpoint 的 family、raw/physical、generators/tables 来源一致性和未消费字段的元数据事实由独立原件捕获绑定。根节点已通知有一份新A metadata审计完成，但本agent未读取其原结果；不能把转述当本审阅独立验证。尺度 gauge 是可消去的参数冗余，不能称当前收益不足的原因或已经修复。
