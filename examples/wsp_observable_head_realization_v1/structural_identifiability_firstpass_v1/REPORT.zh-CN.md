# 结构可辨识性、First-Passage 边界与权重编辑的精确适用域

## 本次结论

本报告把三种不同对象分开验证：声明的连续随机过程、仓内有限状态实现、实际检查点产生的任务价值。已有解析式正确，不能推出有限状态实现对该连续过程无误；有限状态误差修正，也不能推出检查点的 NDU 或收益一定提高。

本次新结果是两个可证明的限制和一个可执行的局部结构修正：

1. 固定有限齐次 CTMC 的首达分布，无法仅靠改变有限速率，对所有正时间精确等于从固定正距离出发的非退化 Brownian 首达分布。
2. 若两个任务历史已映射到相同的完整可编辑层输入，任何固定确定性读出权重都不能区分二者。
3. 仓内声明的基准网格在首中心点不满足连续生成元的一、二阶局部矩。本文给出同时匹配两矩的非均匀网格速率，并以 BigInt 有理数完成 74 项检查。它是结构修正候选，尚无新 Torch 前向、训练、连续任务收益或生产采用结果。

新文件 boundary_moments.mjs 和 EXACT_RATIONAL_RESULTS.json 是完整可复核算术。74 项包括 20 个网格/扩散系数组合的三项恒等式检查；不把这些算术检查记作模型实验。

## 1. 当前代码及证据边界

审查的 hepta-private-ci main 为 eb47f31b7977bb6c4a4ad1050d7bd7a2b2a21ab7。对应源文件：

- [contract.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/eb47f31b7977bb6c4a4ad1050d7bd7a2b2a21ab7/tools/hcsn/unified_cell_r12_20261031/contract.py)，Git blob 78412efdc932eb4be374de95ad847208fc166018。
- [PROTOCOL.json](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/eb47f31b7977bb6c4a4ad1050d7bd7a2b2a21ab7/tools/hcsn/unified_cell_r12_20261031/PROTOCOL.json)，Git blob 8c42853f554a275c449e4637cf1fc3be0a197a79。
- [ACTUAL_MODEL_REVIEW.md](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/eb47f31b7977bb6c4a4ad1050d7bd7a2b2a21ab7/tools/hcsn/unified_cell_r12_20261031/theory/ACTUAL_MODEL_REVIEW.md)，Git blob 05710454329f282640e90fd19c2e3a39fff31b0e。
- [weight_edit.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/eb47f31b7977bb6c4a4ad1050d7bd7a2b2a21ab7/codex-rs/hepta-neuron/src/weight_edit.rs)，Git blob 3deb8df3bb722d27858d9dd0929b35af0ba8ed06。
- [planner_weight.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/eb47f31b7977bb6c4a4ad1050d7bd7a2b2a21ab7/codex-rs/hepta-control-plane/src/planner_weight.rs)，Git blob e5771d11c1d9d130e2082a105d04b6d8cded7d20。

有限模型包含每个内容 bit 的 8 个 active 格点和 2 个 recovery 相位，共 20 状态。当前源实现普通上风相邻速率，首格点的向下速率进入 recovery；不是直接把连续首达解析式作为转移核。F/G 在此实现中为诊断输出，没有据此建立两个独立活动通道。这一代码事实与有限 semigroup 算法是否正确是不同问题。

仓内旧审查报告记载：有限 CTMC 三种 semigroup 实现彼此误差约 10^-15，同时连续首达在所列小时间上的偏差可达约 0.274。这里仅引用旧报告的结果；其原 raw 文件尚未独立定位，不能将旧表当作本轮重新执行的原始实验。

本轮新数值均来自以下声明实参数恒等式，不依赖旧审查表，也不声称等于 Torch 参数反变换后的逐词 binary64 值。

## 2. 为什么有限齐次 CTMC 纯调参不可能精确修复全部短时首达

设连续过程 X_t=x+mu t+sigma W_t，x>0、sigma>0，tau=inf{t:X_t<=0}。对任意固定整数 m>=1，

P(tau<=t)=o(t^m), t↓0。

证明：当 |mu|t<=x/2 时，命中事件蕴含 min_{s<=t} sigma W_s<=−x/2。反射原理给概率上界 2 Phi(−x/(2 sigma sqrt(t)))；高斯尾界至多为 C sqrt(t) exp(−x²/(8 sigma² t))。指数衰减快于任意幂，因此结论成立。mu=0 时直接使用同一界。该证明不需要首达密度公式。

现在取固定有限齐次生成元 Q，从某个不在吸收集的确定状态出发。若存在通往吸收集的正速率路径，令 k 为最少跳数。Uniformization 可取 lambda>=max_i(−Q_ii)，离散转移 P=I+Q/lambda。到达吸收集的概率为

exp(−lambda t) sum_{n>=0} (lambda t)^n/n! (P^n)_{i,abs}。

最短路径定义使 n<k 项为零、n=k 项为正，因而首达概率 c t^k+O(t^{k+1})，c>0。若没有可达路径，吸收概率恒为零。两种情况都不能等于上述非退化连续首达分布的全部正时间值。

因此，保持有限齐次状态空间和图结构，只调整 sigma、maturity、liquidity 或有限速率，不能消除此种全时间精确性差异。结论不排除：远离 t=0 的逼近、网格/相位加密、半马尔可夫等待时间、时间非齐次模型、解析首达核或增加状态。尤其不能据此宣称所有权重编辑无效。

对当前首格点，把首次进入 recovery 视为吸收事件后，直接吸收率为 down>0，故有限模型 F'_CTMC(0)=down；连续模型的所有右侧幂阶都消失。这个短时形状差异属于模型类差异，不是一次梯度训练能保证解决的系数估计问题。首次命中需使用 killed/absorbing 事件链；原链中可以离开 recovery 再返回 active，某时刻 recovery 占用概率不是首次命中 CDF。

## 3. 首格点矩条件：明确的结构误差与修正

令 D=sigma²/2、mu=theta0−theta1−sigma²/2。连续 killed diffusion 在内部对 f(x)=x 和 f(x)=x² 的生成元分别为

Lx=mu， Lx²=2D+2mu x。

当前网格中心 x_i=(i+1/2)h。首点 x0=h/2，到吸收边界 0 的距离 a=h/2，到下一中心点的距离 b=h。源实现仍将常规 down 作为吸收率。

声明基准 theta0=0.08、theta1=0.02、sigma=0.3、h=0.1，给出 mu=0.015、D=0.045、x0=0.05。当前 up=4.65、kill=4.5。

| 检查 | 当前离散值 | 连续目标 | 离散减目标 |
|---|---:|---:|---:|
| Lx | 0.24 | 0.015 | +0.225 |
| Lx² | 0.08175 | 0.0915 | −0.00975 |
| 仅 kill 翻倍后的 Lx | 0.015 | 0.015 | 0 |
| 仅 kill 翻倍后的 Lx² | 0.0705 | 0.0915 | −0.021 |

仅修第一矩不足以称为边界修复。对左右不同距离 a,b，设向左（吸收）速率 qL、向右速率 qR。解

−a qL+b qR=mu，
a² qL+b² qR=2D，

得到

qL=(2D−mu b)/(a(a+b))，
qR=(2D+mu a)/(b(a+b))。

第二个方程与第一个方程共同保证 Lx²=2D+2mu x，而不是把 x² 的原点增量误写成方差条件。基准给出 qL=11.8、qR=6.05；对前两矩均精确。

率非负的充要条件是 −2D/a<=mu<=2D/b。当前 sigma∈[0.15,0.4]、mu=0.06−sigma²/2，故 sigma²>=0.0225、|mu|<=0.04875。若区间长 0.8、n>=8，则 b<=0.1、a=b/2，|mu|b<=0.004875<0.0225，因此此参数盒内两率始终正。这个论证覆盖整个参数区间，不只检查五个采样点。

本次 20 个有理数组合用 n∈{8,16,32,64}、sigma∈{0.15,0.2,0.3,0.35,0.4} 检查率非负、一阶矩和二阶矩。它补充全区间解析证明，而不替代证明。

若在内部等距网格也使用同一矩条件，得到 qL=D/h²−mu/(2h)、qR=D/h²+mu/(2h)。有限 CTMC 必须满足非负率；不能在强漂移或粗网格下无条件采用该中心式。本文给出的参数盒满足该条件。上边界反射、reset 注入、回收相位、整个网格收敛阶和任务价值还需各自验证。加密网格时 x0(h)=h/2 也会改变起始物理距离，不能把这些不同初值的结果当成固定 x>0 的收敛验证；收敛消融必须固定物理初值或明确并验证初始分布投影。

### 可证伪的下一次结构消融

在生成新训练数据之前，先冻结原参数与比较对象，比较：原首边界、只翻倍 kill、两矩匹配首边界、匹配内部和边界、逐级网格。至少同时报告短时 CDF、吸收时间矩、概率质量、rate 非负性和费用。

连续参考必须具有相同的上边界：有限区间反射不能直接与半直线 Brownian CDF 混作同一精确问题。若用足够远的上界逼近半直线，需要单独给出越界概率上界。不能以半直线误差下降代替匹配边界问题的证明，更不能在看见旧域收益后修改 fresh12。

## 4. Reset 与 Call/Put 事件的语义必须先冻结

以下目标对应不同状态及输出空间：

| 事件目标 | 所需输出约束 | 仅终点符号能否决定 |
|---|---|---|
| 固定时刻终点在阈值哪侧 | 两个互补事件（约定等号） | 可以 |
| 首次离开区间的侧别及未离开 | 上、下、生存三个互斥事件 | 不可以 |
| 截止时刻曾命中上/下阈值 | 两个可重叠事件 | 不可以 |
| 截止时刻两侧命中的联合状态 | never、upper-only、lower-only、both 四状态 | 不可以 |

曾命中上边界与曾命中下边界可以同时成立，因此直接设置 put=1−call 通常不对应这类标签。给定两个 marginal pU,pL，联合 both 概率还须落在 max(0,pU+pL−1) 与 min(pU,pL) 之间；两个 marginal 不能唯一确定联合过程。

Reset 后当前 x 相同，不代表首达历史相同。若任务需要 ever-hit，状态应保留命中 bit；若等待时间不是无记忆分布，还应保留 reset age 或适当 recovery 相位。该历史信息已经丢失时，读出权重无法把它恢复出来。

当前内容 reset 采用“以 rho 保留原内容，否则从 K 个内容均匀重抽”。实际同内容概率是 1/K+(1−1/K)rho。K=2、rho=0.75 时同内容概率是 0.875，符合该程序语义；不能直接判定为 bug。只有在任务合同明确把 0.75 定义为“同内容总概率”时，才应反解 rho=(K p_same−1)/(K−1)=0.5。该参数化的可实现范围 p_same∈[1/K,1]；更低同内容概率需要不同转移族。

## 5. 状态别名：哪些问题不能靠读出层改权重

令完整固定可观察输入为 phi(h)，包括读出实际可访问的 mask、phase 和所有辅助输入，确定性读出为 g_W。仅隐藏向量相同但合法动作 mask 不同，不能推出最终动作相同。若 phi(h1)=phi(h2)，则对任意 W 都有 g_W(phi(h1))=g_W(phi(h2))。若正确目标在这两条历史上不同，则没有满足两目标的读出解。对随机读出也只能得到相同条件输出分布。

在固定 prefix 策略产生的占据权 d_s 下，先在相同合法动作 mask 内分组。对共同合法动作集合非空的某一别名类 C，可分状态策略与只能选择共同动作的策略之间价值损失为

sum_{s∈C} d_s max_a Q_s(a) − max_a sum_{s∈C} d_s Q_s(a) >= 0。

若所有 d_s>0 的状态没有共同最优合法动作，则损失严格为正；随机化不能提高这一线性目标的最优值。这里固定 prefix 和 Q 是必要条件。若上游策略随编辑改变，必须重算占据或用完整 performance-difference identity，不能沿用旧 d 作为全局证明。

这个限制针对完整可编辑层输入相同，不是某个中间摘要相同。CB85 投影改变了上游表示，不能把旧隐藏特征的秩结论直接套到新隐藏特征。旧固定隐藏矩阵若具有 48 个非 bias 差分列满秩，而 bias 差分列为零，只能推出精确 invariant affine readout 的 48 个非 bias 系数为零、bias 自由；不能写成 49 列满秩或全网络不可修复。

## 6. 保护约束下解析权重编辑的可解性

将固定输入行堆成 H，编辑权重增量 Delta。目标行要求 H_E Delta=R；保护行要求 H_P Delta=0。令 N 为 ker(H_P) 的正交投影，则所有保护可行编辑为 Delta=N Z。于是存在精确编辑当且仅当 R 属于 H_E N 的列空间，即

(I−(H_E N)(H_E N)^+) R=0。

满足时，一个最小 Frobenius 范数解可由伪逆给出；不满足时不能靠换一个求解器保证残差为零。H_P 满列秩时 N=0，只允许零编辑。这也解释为什么保护范围过强可能消灭可改进方向。

这一线性结论需要固定特征。对真实 F64 存储词、sigmoid、first-index tie、clipping 和状态动作 mask，最后必须重新执行实际参数模型核对。仓内 weight_edit.rs 使用有限维 QR/重正交和残差门，适合这一受限问题；caller 提供的 checkpoint/schema/objective 字段本身不是来源认证，也不能证明未列入保护行的端到端收益。

## 7. Continuation Q 与 NDU 的目标必须接到实际占据和尾风险

对有限时域、共同环境转移及 terminal 约定，候选策略的增益可写为候选占据下的基线 advantage 总和。逐状态 advantage 非负是均值改进的充分条件，但并非必要条件；它可能排除可通过早期投入换取后续大增益的策略。状态依赖的继续费用与合法动作要包含在同一目标中。

静态 lower-CVaR 不具有仅以原状态和普通均值 Q 递推的普遍 Bellman 性。需要保留收益分布、引入足够的累计收益/风险状态，或采用固定阈值 LPM 的可证明充分条件。原审查中已见 mean gain 与 IID tail deterioration 并存；均值通过不等于 NDU 风险合同通过。

实际 native AXIS1 验证已经保留 64 个根的 J、基线阈值 LPM 和 ES0 区间，属于固定旧图、两固定 law、原 mixture 权重下的风险保护。它不自动延伸到新世界、每个根分别不下降、随状态变化的 law 或真实市场 ROI。

当前 control-plane planner_weight.rs 的 readonly NDU 组合显式保留“未建立全状态净不劣”和“未建立全权重空间最优”的状态，缺少成本/价格/注册上下文时保持 Unpriced。数学目标 J、具有完整成本与风险定义的 NDU、pocket4 的真实现金收益须分别绑定；不能仅因某个代理分数增加便开启生产交易。

## 8. 对原生 Weight-Space Programming 的实施决策

解析结构应承担三个具体职责：

1. 定位可辨识的变量及事件合同：状态缺失、事件标签、边界构造与可编辑参数分开登记。
2. 将目标转成有限且可验证的约束：可编辑层的可解性、保护零空间、F64 词域、候选完整模型、占据及分布评价全部有实际绑定。
3. 将采用和回滚建立在实际参数文件、完整验证产物及独立 writer fence 上；未知或失败执行只能观察原 attempt，不能以新 key 隐藏重试。

当前根节点已经把 native 六次调用的完整 1,024-byte 状态和 2,048-byte 事件链逐字重建，并核对十二个有理数风险变化的 outward Q32 包含关系。该结果支持固定域 gate 消费与回滚协议，不代表生产 ModelStore、cache invalidation 或所有算法语义自动完成。

本报告新增的局部速率修正不会进入已冻结的 fresh12。下一次结构试验须以新协议、独立完整原件和固定比较目标执行；只有实际端到端质量与保护门通过，才能把“结构一致性改善”提升为“模型能力改善”。
