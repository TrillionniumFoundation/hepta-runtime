# 一般 NDU 到 fit53：固定 law 的全局价值、保持定理与验证器合同

日期：2026-12-14。本文是固定源码版本的静态审阅、数学推导和两个极小精确反例。没有读取 checkpoint 或训练数组，没有调用模型、solver、Rust 或 HIA，没有修改生产参数。既有两个 law 耦合反例只引用其已发布 v2 证据，本轮重执行次数为零。

## 1. 可以确认的结论与版本边界

**fit53 的当前目标是风险中性的端点任务奖励减未来费用；它可以作为一般 NDU 的一个受限特例，不能代表一般 NDU 的全部定义或实现。** 此结论来自实际目标合同、五个固定 Python 源，以及 NDU 的独立规范/实现，不能仅由名称推断。[R01][F01][F02][F03][F04][F05][C01][C02]

| 层次 | 固定身份 | 本文确认的作用 |
|---|---|---|
| private-ci 当前审阅点 | commit `fcc0dc0884ac35ffb1685f84a2d038536606ffb8`；tree `3dfc029cb0d096fc10493c8f30ccb6ecae10fe00` | 一般 NDU 规范、Q32 递推和有限候选/图价值接口 |
| runtime 当前审阅点 | commit `e21787afe8d32e016883521560621ad44d29017c`；tree `ce93c7fd0c809eee26c55acfe813276ea365fb79` | Rust Bellman、权重 guard、语义 replay/certificate、fit53 目标合同 |
| fit53 冻结历史源码 | private-ci commit `5669aa349fde9eb0b6692dbfaa55a1b9897f6e69` | `tools/hcsn/wsp_native_value_20261105/value_edit/` 下五个实际数值源 |
| 历史来源绑定和已有反例 | runtime commit `f27041eb8c90284553b99d183af0829055fee94d` | WSP27 冻结来源绑定；root 的两个 law 耦合反例 v2 |

五个 fit53 源的 SHA256 均匹配已发布 WSP27 来源绑定。本文没有把这些历史文件伪称为 `fcc0` 当前 main 中的文件。全部 29 份读入文本的 UTF-8 字节数、SHA256 和 Git blob SHA1 都已独立核对；清单见 [SOURCE_IDENTITY.json](SOURCE_IDENTITY.json)。这些校验是来源完整性检查，不是运行原算法的证据。[B01]

三个最直接的工程结论：

1. 权重编辑的主验收量应是**固定评价 law 和固定外部目标下，完整候选策略的初始价值变化**。拟合损失、单点优势、隐藏表示误差或求解器目标只能作辅助指标。
2. 固定未知 law 的全局目标必须在整条轨迹和初始状态分布上保持同一个 law。逐态或逐时换 law 的 robust Bellman 解的是不同的不确定性合同。
3. 当前可以写出有限图的精确价值/误差证书和单调递推保持定理；一般随机 NDU 的条件矩、连续时间离散化误差、偏好过程、未知环境有效性仍需自己的证据。

## 2. NDU 本体、实际实现与加性特例

### 2.1 一般 NDU 的规范对象

固定版本规范用前向偏好和后向效用描述一般对象：

\[
dP_t=b_\theta(t,P_t,O_t,C_t,R_t,A_t)\,dt+
 \sigma_\theta(t,P_t,O_t,C_t,R_t,A_t)\,dM_t^P,
\]

\[
dU_t=-f_\phi(t,P_t,O_t,C_t,R_t,A_t,U_t,Z_t)\,dt+
 Z_t\,dM_t^U,\qquad U_T=G(P_T,Y_T,J).
\]

这里 \(J\) 是固定目标，\(Y_T\) 是独立观测的终端结果，前后向驱动的联合约定需要明确；\(Z\) 是效用的噪声敏感度，不是 \(\partial U/\partial\theta\)。条件回归的一般关系是 \(Z\Sigma=B\)，不能无条件用 \(B/dt\) 代替。规范本身明确区分“规范要求闭合”和“实现已完成”。[C01]

其离散控制表述是：

\[
S=(X,H,P,B,\theta),\quad u=(a,v),\quad
S^+=F(S,a,v,\xi),\quad
U_k=\mathcal R_J(S_k,u_k,\operatorname{Law}(U_{k+1}\mid\mathcal F_k)).
\]

\(v\) 是有边界的候选参数更新；选中的部署参数在一次运行内冻结。训练、推理、评价和迁移的物理成本按注册单位计入一次；目标、外部观察标准和硬约束不能成为可随权重编辑的坐标。有限预算下优化 \(U_0\) 是目标，不是已找到全局最优的证明。[C01]

本轮没有重新核验 NDU 论文全文中的定理。仓库对三篇 NDU 论文的 source lock 是发布方摘要级别，规则明确禁止把摘要锚点当成完整定理或 Hepta 实现有效性的证明。[C09]

### 2.2 仓库已经实现的几个不同对象

| 代码 | 实际计算对象 | 不应扩大的结论 |
|---|---|---|
| `recursive.rs` + `fixed.rs` | 有限路径、标量、零噪声 Q32：逐步舍入后投影的递推；最多 512 个事件 | 不等于学习完成的随机 FBSDE，也不自动等于不裁剪的现金流期望 |
| `model.rs` + `scoring.rs` | 绑定目标/单位的多轴贡献、聚合、Pareto 或固定权重 scalarization | 输出分数不等于长期独立收益已提高 |
| `sngr_graph_shadow.rs` | 有限 DAG 中的加性任务奖励减资源费用；chance 节点取期望、decision 节点选动作 | 不含一般非线性 NDU，不得把 chance 的 max 当期望 |
| `shadow_system2.rs` | 阈值触发和配置给出的价值增量/风险衰减 fixture | 配置的预计增益不是模型实测增益 |
| `generation_rollout.rs` | 有界离线候选结果导入；实测运行成本单独计量 | 不执行自主长期策略，也不认证外部结果来源 |
| runtime `weight_bellman.rs` | 给定六动作、拓扑有序图的 binary64 Bellman 计算 | Rust 实现不等于完整 HIA；自洽残差不等于实数最优性或未知 law 保证 |
| runtime `weight_guard.rs` | 给定行上的 F32 线性 head 候选/约束/失败恢复 | 局部负 MSE 或提供的动作值改善不等于独立 holdout 或全局 NDU 改善 |
| runtime `weight_semantic_certificate.rs` | 一个 supplied schedule 的因果语义 replay 与选定 continuation 见证的连接 | 不认证外部 law，不证明整网不可达或任务价值提升 |

以上均来自源码静态审阅，本轮没有运行相应测试或原生函数。[C02][C03][C04][C05][C06][C07][C08][R02][R03][R04]

### 2.3 加性期望的严格退化条件

假定标量递推的注册合同恰为

\[
V_k^\pi(s)=\mathbb E_\ell[
 r_k-c_k+V_{k+1}^\pi(S_{k+1})\mid s,\pi],
\quad V_T^\pi=G(Y_T),
\]

且目标、评价 law、状态和信息集固定，费用只计一次，没有活动的投影，没有额外风险/偏好非线性，算术精确或误差另有界。由条件期望的塔式法则和逆向归纳：

\[
V_0^\pi=\mathbb E_\ell\!\left[
G(Y_T)+\sum_{k<T}(r_k-c_k)\right].
\]

因此 fit53 的“端点 reward−fees”与该特例一致。在连续时间表达中，相应的纯费用生成元可取 \(f=-c\)，且其他非线性项不存在。若注册的是折扣版本，展开式包含沿路径的折扣乘积；不能把 \(\gamma^{duration}\) 擅自放进一般 NDU。

非线性终端 \(G\)、依赖 \(U,Z,P\) 的一般生成元、财富/风险路径依赖或每步投影，都可能改变策略排序。即使物理奖励的期望提高，也不能跳过原效用合同重新评价。第 9 节给出两个精确、极小的排序反例。

## 3. 五个 fit53 数值源的实际公式

### 3.1 `joint_law.py`：有限 renewal CTMC，而非已知真实世界

独立环境实现的 31 个内部格点另加上下两个参考状态。内部相邻跳率是

\[
q_{i,i+1}=\frac{\sigma^2}{2\Delta x^2}+\frac{\mu}{2\Delta x},
\quad
q_{i,i-1}=\frac{\sigma^2}{2\Delta x^2}-\frac{\mu}{2\Delta x},
\quad
\mu=\text{drift_bias}+\text{gain}\cdot\text{drive}.
\]

上下参考状态以 recovery rate 经截断高斯 bins 返回内部；转移为 \(P(\Delta t)=\exp(\Delta tQ)\)。所以底层 law **有自主 renewal/recovery 动力学**；不能因当前目标不是 first passage 就声称底层没有 reset 机制。这是有限空间 CTMC 的独立实现，不是精确 Brownian 模拟，也不是从真实市场独立识别出的 law。[F03]

部署 encoder 和 `OwnTableLaw` 则使用 checkpoint 中已存的转移矩阵；它们不重新执行物理生成元。评价 head 编辑时，必须固定评价环境的 law。若同时改变模型内 law 再用改变后的 own-law 自评，只能得到不同环境间的两个数值，不能作为同一任务上的改进证明。[F02][F04][R01]

### 3.2 `joint_task.py`：同一个 deadline-six 标签和三类费用

状态包含 tick、剩余读取预算、pending 请求及 due 时刻、传感器 broken 标记、观测历史、elapsed 和实际累计 charges。READ 的观测发生在完成边界；提前 SUBMIT 仍预测 \(Y=\mathbf1\{X_6>0\}\)。REPAIR 修复传感器，并不对潜在 CTMC 状态实施 reset。[F01][R01]

给定固定 law \(\ell\) 和观测历史，其后验先经转移，再按 due 时刻的观测 likelihood 归一化；终端概率为

\[
p_\ell(s)=\Pr_\ell(X_6>0\mid h_s).
\]

合法终端动作的期望奖励是

\[
q_{\rm STOP}=0,\quad
q_{{\rm SUBMIT}_0}=1-2p_\ell(s),\quad
q_{{\rm SUBMIT}_1}=2p_\ell(s)-1.
\]

对 WAIT、READ、REPAIR，未终止动作都会推进一个 tick，支付该步 latency price × duration；READ 另付 read price，REPAIR 另付 repair price。源中的 Oracle 递推为

\[
Q_\ell^*(s,a)=\sum_e p_\ell(e\mid s,a)
 \left[V_\ell^*(s_e)-c_e\right],
\qquad V_\ell^*(s)=\max_{a\in A(s)}Q_\ell^*(s,a),
\]

其中代码中的 \(c_e\) 是 successor 与当前累计 charges 的浮点差；终端评价器返回 reward−累计 charges。此处 reward 是正确/错误二元提交的 \(+1/-1\)，不等于实际交易货币 PnL。Oracle 仅对所供 CTMC、decoder 和任务合同成立，decoder 可由 TRAIN 拟合，不能称为未知真实 law 下 oracle。[F01]

### 3.3 `joint_deploy.py`：解析表示与学习决策 head 是不同层

部署输入是 public43、posterior mass33 和 endpoint bank9，随后

\[
h=\tanh(W_1[\mathrm{public},m,\mathrm{bank}]+b_1),\qquad
o=W_2h+b_2,
\]

\[
\widehat p=\sigma(o_3),\qquad
\widehat q=[0,o_0,o_1,o_2,1-2\widehat p,2\widehat p-1].
\]

bank 的九项是三个 horizon 与三个 threshold 的端点事件概率。`bank[7]` 是分析性的 deadline-six 正侧概率；学习到的 \(\widehat p\) 是第四行 head 的 sigmoid，二者不能混为同一对象。解析转移/后验正确，并不使 continuation 三行自动成为正确 \(Q^\pi\) 或 \(Q^*\)。[F02][R01]

这也划清了 Call/Put 双通道的适用边界：当前二元端点事件互斥且穷尽，因此两个概率互补，两个提交奖励互为相反数。有限截止时间的 first-exit 存在未触界 survival；renewal 下“曾触上界”和“曾触下界”甚至可以同时发生。未经事件定义证明，不能把这些通道直接强制成 \(1-p\)，也不能把当前关系称作一般金融 put-call parity。

### 3.4 `planning.py`：structural DP 与原网络是不同策略

`compile_own` 由完整 Markov 支持构建 supplied-checkpoint-law 的 Bellman 表；`WorldPolicy` 可用原 head、解析 terminal belief 替换的 P 模式，或整个表策略 J 模式。J 的准备、序列化和加载成本单列；它不是一次修改原 head 权重的结果。[F04]

Oracle 的压缩 key 不含 sunk charges，而实际 actor 特征保留实际 path charges。对于理想实数、线性现金平移不变且未来费用只依赖其余状态的任务，删除 sunk charges 对**未来最优控制值**可成立；但它不自动对任意依赖 charges 的学习策略成立。现有合同还保留代表状态的 charge 存储字对下一次浮点减法的影响，所以更不能把理想 Markov 压缩直接当成所有 actor/数值路径的逐位等价。[F01][F04][R01]

### 3.5 `task_graph.py`：固定 incumbent 值与锚定训练目标

该模块用完整状态（包括 charges）建 DAG。固定 incumbent 动作后，

\[
V^\pi_\ell(s)=
\begin{cases}
r_\ell(s,\pi(s)),&\pi(s)\text{ 终端};\\
\sum_e p_\ell(e\mid s,\pi(s))[V^\pi_\ell(s_e)-c_e],&\text{否则}.
\end{cases}
\]

其 continuation target 使用 \(Q^\pi_\ell\)，而非直接重新训练一个全局最优 critic。令 \(b\) 是原预测分数选择的最佳 terminal 动作，锚定目标为

\[
y_a=\widehat q_b+Q^\pi_\ell(s,a)-r_\ell(s,b).
\]

这保留了相对于原预测 terminal 的比较基准；它依赖 incumbent 和固定 own-law，不能单凭更小的拟合误差证明 candidate 的完整轨迹值更高。训练行权重混合 incumbent occupancy 与均匀支持，这有助于覆盖但并不等于下节的策略改进条件。[F05]

源码中“完整期望”指枚举有限分支、没有 Monte Carlo 抽样；实际 value 数组仍是 binary64。`float(reference)==float(value)` 的相等检查，不等于对实数期望、费用语义或未知 law 的精确证明。[F05]

## 4. 可用于权重编辑的保持定理

以下均是数学推导，前提是固定评价合同和可核对的完整支持；没有声称真实 checkpoint 已满足其前提。

### 4.1 加性有限图的全局性能差恒等式

对同一固定 law、初始分布、合法动作和奖励/费用，令

\[
A_\ell^\pi(s,a)=Q_\ell^\pi(s,a)-V_\ell^\pi(s).
\]

在有时间状态的有限 DAG 上，定义 \(d_\ell^{\pi'}(s)\) 为候选策略的期望访问次数，则

\[
J_\ell(\pi')-J_\ell(\pi)
=\sum_s d_\ell^{\pi'}(s)
 \sum_a\pi'(a\mid s)A_\ell^\pi(s,a).
\]

证明：沿每条候选轨迹把优势写成即时净奖励加下一步 baseline 值减当前 baseline 值；取条件期望后中间项望远镜消去，终点留实际总奖励，起点留 baseline 初始值。随机策略的随机化必须符合原信息集，不能观察不可见的 law 索引。

**关键是候选 occupancy，不是 incumbent occupancy。** 单纯降低 incumbent 加权回归损失，不控制候选到达的新状态。若所有候选可达状态上平均优势非负，则全局值不下降；若某个严格正优势状态被以正概率访问，且其余项非负，则严格上升。这个线性恒等式不应直接套到一般非线性 NDU。

### 4.2 单调递归效用的策略改进

设共同有限状态/历史支持上，固定每个 law 的策略评价算子 \(\mathcal T_\ell^\pi\) 对所有 continuation 值单调。若

\[
\mathcal T_\ell^{\pi'}V_\ell^\pi(s)\ge V_\ell^\pi(s)
\]

对所有相关状态成立，且终端效用合同相同，则

\[
V_\ell^{\pi'}(s)\ge V_\ell^\pi(s)
\]

处处成立。证明是在 DAG 上逆向归纳：已知下一层候选值不低，单调性保证代入候选 continuation 后仍不低于一次 baseline-continuation 检查的结果。

这涵盖已证明单调的注册递归 aggregator，而不要求它线性。对于 Q32 路径实现，固定非负 discount 下最近舍入与固定区间投影都单调，故同一合同内的点态 instant/continuation 改善可传递。一般 FBSDE 需要自身比较/适定性及离散实现条件；本文没有从其名称推导这些条件。无限时域也需要另加收敛/收缩条件。[C01][C02][C03]

若参数改变了隐藏状态、偏好或资源转移，必须在共同的完整历史空间或已证明充分的扩展状态上定义上述算子；不能使用旧的冻结 H 来假装新 representation 已被评价。

### 4.3 状态压缩与功能等价的保持条件

压缩 \(z=\phi(h)\) 只有在每个 law、每个合法动作下保留合法集、终端效用，以及下一压缩状态与费用/观测的**联合条件 law**，且 aggregator 只依赖这些量时，才可由逆向归纳保持价值。一般非线性效用只保留均值不够。待评价策略也须对 \(z\) 可测；否则该压缩只可能适用于 planner，不能评价原策略。

若一次权重编辑在所有相关完整历史上保持动作分布，并保持环境交互和注册的实际计算/延迟费用 law，那么轨迹分布相同，任意固定递归效用也相同。这可用于检查功能等价重参数化。若只保持少量探针、旧 visited rows 或矩阵范数，则前提尚未得到证明；若推理成本变了，也必须按原效用合同重新计入。

## 5. 精确递推误差界：先明确比较的是哪个数值对象

### 5.1 Q32 路径递推：最多 \(2^{-24}\) 的舍入累积界

固定存储字表示的 instant \(i_k\)、discount \(0\le\gamma_k\le1\)、上下界和 terminal。以相同输入的实数投影递推为参考：

\[
U_k=\Pi_{[L,H]}(i_k+\gamma_k U_{k+1}).
\]

实际程序只在 Q32 乘法处作最近、ties-to-even 舍入；累加使用 i128，然后按相同边界投影。一次乘法的绝对量化误差至多半个 Q32 单位，即 \(2^{-33}\)。投影是 1-Lipschitz，因此对成功返回的合法路径：

\[
E_k:=|\widehat U_k-U_k|
 \le \gamma_kE_{k+1}+2^{-33},\qquad E_n=0.
\]

展开为

\[
E_0\le 2^{-33}\sum_{j=0}^{n-1}\prod_{i=0}^{j-1}\gamma_i
\le n2^{-33}\le 512\,2^{-33}=2^{-24}.
\]

空乘积取 1。这个界允许投影活动；但比较的参考对象仍是**同样逐步投影的实数递推**，不是未投影的现金流和。若输入本身来自近似转换，还须另加 instant、discount、terminal 及边界转换误差；不能把它们藏入这个舍入界。溢出/非法输入的拒绝不产生合格值。[C02][C03]

两个方案的已算值差若严格大于各自误差界之和，才可据此证明相应实数递推值的严格改进。该证明不涉及随机条件矩估计、连续时间离散化、偏好识别或模型泛化。

### 5.2 有限图：用存储字精确残差给出事后误差证书

先锁定参考图。对存储 binary64 数据可用 `Fraction(float_word)` 解释其精确有理数值。固定策略 \(\pi\)，令 \(T^\pi\) 是该参考图的实数算子；将实际输出的浮点值也解释为有理数 \(\widehat V\)，定义

\[
\rho_s=\widehat V_s-(T^\pi\widehat V)_s.
\]

对 continuation 节点和 terminal 节点，分别定义可计算上界

\[
E_s=|\rho_s|+\sum_{e\in(s,\pi(s))}p_eE_{s_e},
\qquad
E_{\rm term}=|\widehat V_{\rm term}-r_{\rm term}|.
\]

因为 \(p_e\ge0\)，逆向归纳得到 \(|\widehat V_s-V_s^\pi|\le E_s\)。这不依赖“每次运算看起来稳定”的猜测。若每行概率精确归一、每阶段残差不超过 \(\epsilon\)，还可粗化为相关路径上残差阶段数乘 \(\epsilon\)；有限无折扣 DAG 不需要也不能套用 \(\epsilon/(1-\gamma)\) 的无限时域公式。

对初始分布 \(\mu_0\)，令 \(E_\pi^0=\sum_s\mu_0(s)E_s^\pi\)。若

\[
\widehat J_{\pi'}-\widehat J_\pi >
 E_{\pi'}^0+E_\pi^0+\tau,
\]

则该参考图上的真实改进严格大于 \(\tau\)。精确求出两份有理值可使上述误差包络不再需要浮点残差近似；但仍须保留该参考图的语义边界。

### 5.3 概率归一化与费用望远镜不能悄悄更换合同

现有 Python/Rust 图接口检查概率和接近 1，通常不自动归一化。[F01][F04][F05][R02] 因此必须区分：

- **原始存储权重图**：按原存储 \(p_e\) 求和。上述误差递推成立，但若行和不严格等于 1，它首先是有限加权递推，不能不加限定地称为精确概率期望。
- **精确归一化存储图**：取 \(\bar p_e=p_e/\sum p_e\)。这是另一份明确的参考图；可作精确有限概率模型，但不是原浮点程序的逐位重放。
- **外部真实 law 的区间模型**：还需要可验证的概率/费用覆盖与统计或结构依据。仅有存储字身份不足以认证真实 law。

费用也有独立的精确关系。令 \(C_k\) 为实际累计 charge 的存储字，\(c_k\) 为图中存储的浮点差，\(F\) 表示精确有理解释，则

\[
\eta_k^c=F(c_k)-[F(C_{k+1})-F(C_k)],
\]

\[
\sum_kF(c_k)=F(C_T)-F(C_0)+\sum_k\eta_k^c.
\]

因此 “reward−图边 fees” 与 “reward−最终累计 charge” 在实数解释下也可能相差 \(-\mathbb E\sum\eta_k^c\)。要从图证书转成终端 Owner charge 语义，可另加 \(\mathbb E\sum|\eta_k^c|\) 的包络；从累计 charge 转到理想声明费率还需绑定每次累加和乘法的舍入误差。terminal reward 的浮点构造、posterior 归一化和事件概率构造也需各自对接。

普通 binary64 最近舍入在有限结果、渐进下溢且无 overflow 的合同下可用

\[
|\operatorname{RN}(x)-x|\le 2^{-53}|x|+2^{-1075}
\]

作局部保守界，再沿实际运算序传播；精确残差通常更紧。这个基础界不能直接为平台 `tanh/exp` 提供正确舍入保证。目标合同明确把这些函数和 reduction 顺序绑定到平台，并否认无条件跨平台逐位保证。[R01]

### 5.4 一般 aggregator 的误差传播必须单独证明

若注册 aggregator 在已声明工作域满足

\[
|\mathcal R_s(x)-\mathcal R_s(y)|
 \le \sum_j L_{s,j}|x_j-y_j|,\qquad L_{s,j}\ge0,
\]

则局部实现/输入误差 \(\eta_s\) 可传播为

\[
E_s\le\eta_s+\sum_jL_{s,j}E_j.
\]

这里的 \(L,\eta\) 必须覆盖实际依赖，包括条件 \(Z\)、协方差求解、偏好状态及投影；不能从加性图的概率权重直接复制。没有这样的工作域和证书时，验证器只能返回 unsupported/inconclusive，不能给“一般 NDU 已证明改善”。

## 6. 固定未知 law 与 rectangular Bellman 的时间一致性

### 6.1 全局对象及两种不同的不确定性合同

记同一可观察历史策略为 \(\pi_\theta\)。先在整个 episode 中固定 \(\ell\)，得到完整根价值 \(\mathcal V_\ell(\theta)\)。对 fit53 的线性初始混合：

\[
\mathcal V_\ell(\theta)=
\sum_{s_0}\mu_0(s_0)V_\ell^{\pi_\theta}(s_0),
\qquad
J_{\rm fixed}(\theta)=\inf_{\ell\in\mathcal L}\mathcal V_\ell(\theta).
\]

一般 NDU 的初始混合必须使用注册的根 aggregator；不一定是以上线性求和。对 law 取 inf 也是另加的鲁棒目标选择，并非 NDU 名称本身就指定它。

逐状态、逐时刻独立取最坏转移的 robust Bellman 允许对手把不同 law 的条件片段拼接起来。只有当允许的 uncertainty set 对相应历史条件下的拼接封闭，即满足声明的 rectangular 条件，且信息/动作顺序一致时，它才是那个问题的动态递推。固定未知参数通常引入跨时和跨状态耦合；把这些约束丢掉会扩大对手。

若原固定 law 集合包含在该扩大的不确定集合内，在同一目标和策略信息结构下得到的 worst-case 值可作保守下界，但其最优策略不必是原问题最优。也不能把一次离线 precommitment 的固定-law 最优，自动称为每个后续历史重新求局部 minimax 时都时间一致。

### 6.2 只复用已经发布的两个精确反例

已有 root v2 的第一个例子含两个初始状态、两个固定 law、STOP 和两个 submit。逐态 minimax regret 策略的全局 regret 为 \(1/11\)，而共享的全 submit1 策略在每个 law 上为 \(1/20\)，并有匹配对偶下界。其差为 \(9/220\)。这表明逐态折中不是固定 law 下的全局最优，即使还没有动态访问分布变化。[X01][X02][X03]

第二个例子只在初始选择 SAFE 或承诺两步的 CONTINUE。固定 law 下继续的总收益均为 0；逐时换 law 的四条路径合计为 \(0,2,-2,0\)，最坏变成 −2，因而错误目标会选择收益 −1 的 SAFE。它没有中途退出动作。本文直接引用已发布 v2 的精确结果，未重新执行原程序，也未把它们计为新增实验。[X01][X02][X03]

### 6.3 Belief 能修复什么，不能隐瞒什么

若有已声明先验、正确观测 likelihood，Bayesian 控制可把隐藏物理状态和固定 law 的联合 posterior 纳入状态，在同一线性期望或合格递归效用下进行条件更新。策略看到的是由合法历史形成的 belief，不是不可见真实 law 标签。

对非矩形的 robust prior/model set，仅保留逐坐标 posterior 区间并每步取最坏值，一般丢失跨历史可实现性约束。需要保留相容性/耦合信息，或明确采用保守 rectangular 外包络。有限博弈中 least-favorable prior 的 minimax 交换还需要线性支付、适当凸紧随机策略等前提；不能直接推广到任意一般 NDU。

## 7. 可检查的全局权重编辑验收量

### 7.1 首先冻结评价函数，避免模型改写自己的评分环境

一份可审查候选需要绑定：父/候选参数完整字节及实际存储词差、架构和 forward、状态/历史顺序、合法动作/first-maximum tie 规则、固定目标和外部 observer、评价 law 集、初始分布或根 aggregator、费用/单位、数值 profile、搜索/验收数据身份。若改变 representation 或 law estimator，需从合法历史重建候选实际 forward；不能复用旧 H 并宣称整网验证。

评价使用同一个外部 law \(\ell\) 比较两策略。以下不构成改进证明：

\[
\mathcal V_{\widehat\ell_{\theta'}}(\theta')
 >
\mathcal V_{\widehat\ell_{\theta}}(\theta)
\]

——除非另有合同把两者环境差异一并纳入控制问题和固定外部评价。一般 NDU 的 utility estimator 也不能通过修改自身输出量纲或成功标准制造收益。[C01][C10]

### 7.2 两种不同而可验证的接受规则

设已得到每个固定 law 的根价值包络
\([\underline{\mathcal V}_\ell,\overline{\mathcal V}_\ell]\)。

**规则 A：已注册的最坏 law 目标改善。**

\[
\min_\ell\underline{\mathcal V}_\ell(\theta')
 >
\min_\ell\overline{\mathcal V}_\ell(\theta)+\tau.
\]

这证明该有限 law 集上的 robust scalar 目标改善，但允许某个非最坏 law 退化。因此需要单独注册 retention 或 subgroup 限制。

**规则 B：每个 law 都保持。**

\[
\underline{\mathcal V}_\ell(\theta')
 -
\overline{\mathcal V}_\ell(\theta)\ge0\quad\forall\ell.
\]

再要求所选严格改进量超过 \(\tau\)。它更强也更保守；精确配对差值或相关误差界可减少独立区间相减的保守性。不能把规则 A 的 PASS 写成规则 B。若主目标仍是最坏 law 值，规则 B 之外还需规则 A；仅一个非最坏 law 严格改善，不足以保证最坏 law 严格改善。

若评价只有采样，以上上下界还需覆盖数据依赖的候选选择、相关轨迹和重复比较；TRAIN/development 搜索结果不能直接标作未使用的独立 holdout。算力成本按原效用单位记录：一次研究成本、一次部署迁移、每次推理成本应分别报告；只有预先注册了摊销期/单位后才能转成同一个效用扣项。一般非线性效用的费用应进入状态/aggregator，不能随意在最终标量外减一个价格。

### 7.3 HIA 验证器的输入合同

[HIA_GLOBAL_VALUE_CONTRACT_V1.json](HIA_GLOBAL_VALUE_CONTRACT_V1.json) 是**建议合同，没有实现/运行新的 HIA 原语**。它把原生验证器限定为纯检查器，至少需要下列绑定：

| 输入 | 必须检查的关系 |
|---|---|
| 目标合同 | event/deadline、动作语义、\(G,\mathcal R\)、单位、费用、初始聚合和收益门槛固定 |
| law 合同 | law 是否整 episode 固定；有限 law 身份与来源；禁止把真实 law ID 注入 policy |
| 状态与图 | 所有相关合法分支、终止/拓扑、完整历史或充分性证书、实际 charges 与 pending |
| 参数与执行 | 父/候选完整 hash、actual stored delta、编辑 mask/radius、实际 forward、tie、候选 features |
| 数值对象 | 原始存储权重图/归一化图/真实 law 区间必须区分；binary、reduction、舍入和超越函数 profile |
| 价值证书 | 每 law 的候选与父根值、精确残差或外包络、费用语义对接、初始聚合 |
| 数据与成本 | 搜索/验收 split 身份、重复选择次数、各类实际资源成本、独立结果来源 |
| 资源/结果 | 事前状态/边/时限/内存 cap，超限拒绝；结果为通过、拒绝或未能证明；失败回执保留 |

对 argmax 区间，候选动作 \(a\) 必须严格超过所有更早编号竞争者的上界，且不低于所有更晚编号竞争者的上界，才能以区间证明同一 first-maximum 结果；或者直接以已绑定实际执行分数的存储字检查动作身份。两者必须明确各自的证明对象。

纯 verifier 的输出不应自动改 live pointer。候选安装需另有父版本 compare-and-swap、序列化 readback、实际门禁和失败时恢复原参数完整 hash 的事务层。已有 Rust guard/semantic-certificate 提供部分构件，但本轮没有把其源码存在转成 HIA 端到端通过或生产可用结论。[R03][R04]

## 8. 必要状态：按目标证明需要，而非把所有缺项都称为 bug

| 状态/固定上下文 | 当前 fit53 所需与已表达 | 一般扩展何时还需要 |
|---|---|---|
| 时钟、截止时间、剩余 budget | tick、deadline6、读取预算 | 不同 duration/截止和中断成本要进入完整转移 |
| 观测历史和 pending | request/source/due、观测时刻/值/reliability、broken | 延迟、缺失、选择偏差或不同传感器的相关性须进入 belief |
| 潜在物理状态及 law | 当前 supplied-law mass33、endpoint bank9；law 对评价固定 | 未知固定 law 要联合 belief 或相容 model set；不能注入隐藏真值 |
| hit/reset/age/survival | 原任务只评价端点；底层 law 可有自主 recovery | first passage、首次触界、重置次数、冷却时间等目标需要相应路径状态或充分后验 |
| Call/Put 事件定义 | 二元端点互补事件 | first-exit survival 或可重复触界时需联合/剩余质量，不能盲目补成 1 |
| charges、财富、库存、风险路径 | 实际 actor 保留 charges；原效用对费用线性 | 非线性财富效用、杠杆、库存、回撤、风险预算可能使 sunk 量仍影响未来选择 |
| 神经记忆/偏好 | 当前 fixed representation 与 head；不是一般偏好 FBSDE 的实测闭环 | recurrent H、动态 P、条件矩窗口及必要隐变量必须可重建 |
| 参数与优化状态 | 部署 \(\theta\) 单次运行固定，候选副本独立 | 在线参数控制需包含优化器状态、坐标 epoch、资源与更新规则 |
| 目标与数值合同 | 固定 event、费用单位、mask/tie、runtime profile | 一般 \(G,\mathcal R\)、discount/投影、observer 与初始聚合须独立绑定 |

表中“需要”以第 4.3 节充分性条件为准。原 fit53 没有实现某个不同任务的状态变量，不等于它在原端点任务上存在实现错误；把新 first-passage/NDU 目标加进来时才必须重新定义状态和验证。输入数据缺失、过期或数据源不通属于输入有效性/可行动作条件，不能用权重值证明替代。

## 9. 本轮唯一新增精确执行：两个极小区分反例

执行前固定 [EXACT_PROTOCOL_FROZEN.json](EXACT_PROTOCOL_FROZEN.json) 和 [verify_ndu_reduction.py](verify_ndu_reduction.py)，只执行一次。两个例子均由 Python 标准库 `Fraction` 导出并断言，不执行 Hepta 的 Rust 递推、模型、solver 或 native kernel。

### 9.1 期望金额提高，固定非线性终端效用下降

取固定 \(g(w)=w-w^2/8\)，工作域 \([-1,3]\)。其导数至少 \(1/4\)，二阶导数为 \(-1/4\)，所以单调且严格凹。

父方案确定取得 \(w=1/2\)。候选以各半概率取得 \(-1\) 和 \(3\)。精确结果：

| 量 | 父方案 | 候选 |
|---|---:|---:|
| \(\mathbb E[w]\) | \(1/2\) | \(1\) |
| \(\mathbb E[g(w)]\) | \(15/32\) | \(3/8\) |

金额期望增加 \(1/2\)，原固定效用却降低 \(3/32\)。这里只有一次决策、候选两个终端结果；它解决“是否可无条件用 reward 期望代替一般终端效用”的疑问，不代表 fit53 的实际缺陷或真实策略收益。

### 9.2 两事件投影递推的严格排序反转

固定 bounds \([-1,1]\)、terminal \(1\)、discount \(1\)。父 instant 序列 \((1,-1)\) 的未投影总和为 \(1\)，实际逆向值为 \((U_0,U_1,U_2)=(1,0,1)\)。

候选 instant 为 \((-3/4,1)\)，未投影总和提高到 \(5/4\)，但投影递推为 \((1/4,1,1)\)，即 \(U_0\) 下降 \(3/4\)。候选发生一次投影，父方案没有投影。全部数均可被 Q32 精确表示，discount=1 的乘法没有舍入误差。

对于同 bounds、discount=1 的单事件递推，值就是 \(\operatorname{clip}(i+terminal)\)，是总和的单调函数，无法产生这种严格反转；两事件是该合同下的最小长度。这解决“Q32 路径递推可否只核对未投影总和”的疑问，不是对实际 Rust 二进制的资格测试。

结果见 [exact_attempt_v1/RESULT.json](exact_attempt_v1/RESULT.json)：2/2 PASS，单 CPU，程序内序列化前 wall 为 0.001461317006032914 秒；外层 10 秒超时、CPU 3 秒、地址空间 128 MiB。所有 checkpoint/data/model/solver/Rust/HIA/weight-edit 计数为 0，旧 law 反例重执行为 0。该时间仅描述这次极小算术核对，不是训练或模型验证成本。

## 10. 对后续闭环的具体约束

这轮闭合的是**目标定义和证明接口**：五源的实际目标已追溯，投影/一般效用与加性目标已分离，固定 law 的全局值与局部 minimax 已分离，数值误差对象和可接受的证书形式已有公式。

下一次真正的权重候选仍需回答：

1. 修改的是哪个被证实有容量的参数域，实际存储字是否满足原约束；
2. 实际完整 forward 是否得到待验证的合法策略，representation/状态是否仍充分；
3. 在固定评价 law 和费用语义下，其完整初始价值是否通过原注册门；
4. 对外部 law/数据源/保留任务的证据是否足够，哪些只是有限 supplied-law 结论；
5. 相同评价预算下，相比传统训练是否有质量和实际总成本优势。

HIA 可以把这些条件做成有界、可重放的原生检查器；一般 NDU 可以为选择“继续搜索、编辑、训练或停止”提供更完整的资源效用目标。当前新增文件给出的是可实现合同和数学条件；它们本身不等于已经完成 GPT 自主电路发现、一般 NDU 求解、生产安装或未知环境盈利。

## 来源

下面链接均固定到本文审阅的 commit；完整字节与 Git 身份见 `SOURCE_IDENTITY.json`。源码存在、单测源码存在和文档状态均未被计为本轮运行通过。

[C01]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/docs/learning/NDU_FBSDE_SPEC.md
[C02]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/recursive.rs
[C03]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/fixed.rs
[C04]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/sngr_graph_shadow.rs
[C05]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/shadow_system2.rs
[C06]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/generation_rollout.rs
[C07]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/scoring.rs
[C08]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/model.rs
[C09]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/docs/learning/PAPER_TRACEABILITY.json
[C10]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-objective/src/objective_function_v1.rs
[C11]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/docs/modules/utility.ndu/TECHNICAL.md
[C12]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/docs/modules/utility.ndu/STATUS.md
[C13]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/src/lib.rs
[C14]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-ndu/RECURSIVE_UTILITY.md
[C15]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/AGENTS.md
[R01]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_semantic/target_contract.json
[R02]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_bellman.rs
[R03]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_guard.rs
[R04]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/src/mcp/weight_semantic_certificate.rs
[R05]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/e21787afe8d32e016883521560621ad44d29017c/AGENTS.md
[F01]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_task.py
[F02]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_deploy.py
[F03]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_law.py
[F04]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/planning.py
[F05]: https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/task_graph.py
[B01]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/f27041eb8c90284553b99d183af0829055fee94d/examples/wsp27_incumbent_value_planning/PROTOCOL_FROZEN.json
[X01]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/f27041eb8c90284553b99d183af0829055fee94d/examples/wsp19_checkpoint_research/reference/robust_law_counterexamples.mjs
[X02]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/f27041eb8c90284553b99d183af0829055fee94d/examples/wsp19_checkpoint_research/reference/ROBUST_NDU_LAW_COUPLING.zh-CN.md
[X03]: https://github.com/TrillionniumFoundation/hepta-runtime/blob/f27041eb8c90284553b99d183af0829055fee94d/examples/wsp19_checkpoint_research/reference/ROBUST_LAW_COUNTEREXAMPLES.json
