# CVaR 与共享占用流的完整联合上界

纯数学扩展；没有实例化阈值集合或运行solver，不向新32协议增加菜单。

## 1. 固定eta为线性目标

对固定eta，在terminal状态/动作定义

$$
h_{l,s,a}(\eta)=-E_l[(\eta-Y)_+\mid s,a].
$$

Y、原参考law posterior、累计费用及reward分布必须绑定。不得用被编辑的Belief head替代风险真值。continuation reward/edge fee在转换目标中置0，因为费用已进入terminal Y；否则会重复扣费。

从中间start评价增量收益时，应在Y中统一使用start之后费用，而不是混用全episode charges。对固定混合先验pi及终端动作占用x，

$$
\phi_\pi(\eta)=\eta+\alpha^{-1}
\sum_l\pi_l\sum_{s,a\ terminal}h_{l,s,a}(\eta)x_{l,s,a}.
$$

因此固定eta的共享策略MILP有线性目标；其LP dual上界只覆盖该eta，不覆盖全部CVaR。

## 2. 有限全支持阈值

设事前有限T包含所有admissible policy的terminal收益支持。原±1/STOP任务若费用语义固定，T可由所有允许终端的−C_s、1−C_s、−1−C_s构成；包含不可达或零概率值不会破坏覆盖。本文未读取数据或实际生成T。

每policy的最优eta可取其支持点，于是

$$
\max_{\pi\in\Pi}C_\alpha^{mix}(\pi)
=\max_{\eta\in T}\max_{\pi\in\Pi}\phi_\pi(\eta).
$$

如果每个eta都有有效上界U_eta，并证明T完整覆盖，则max_eta U_eta上界整个策略CVaR最优。单个U_eta不够。

## 3. 一次disjunctive MILP的精确表达

也可把全部固定阈值放入一个扩展式：

- z_k∈{0,1}、sum z_k=1，选择eta_k。
- 每k有占用x^k,d^k，其流源为mu*z_k，转移仍为固定P。
- 0≤x^k≤M*z_k，同时x^k≤M*y。
- 所有law/start/阈值块共用同一个动作binary y。
- 目标是sum_k eta_k*z_k + alpha⁻¹ sum_(k,l,s,a terminal) pi_l*h_lsa(eta_k)*x^k_lsa。

整数z使只有一个阈值流激活；整数y使其为同一真实可观测policy。其余流为0，所以扩展式精确。把z/y放松后得到outer LP，可用01的精确残差弱对偶给全目标上界；分数解不是真实共同eta或共享随机policy。

这避免了把连续eta与策略依赖路径概率直接相乘，却错误称为LP。代价是变量可能增加到|T|倍；必须另行冻结实例规模和有限预算，不能看到结果后挑阈值。当前没有新solver请求。

## 4. 保证NO与期望NDU的纸面反例

根已将独立合成例发布在 [observable information counterexample](https://github.com/TrillionniumFoundation/hepta-runtime/tree/b2c6c5f76f93335aa6e79108924604e27cfe5356/examples/wsp_observable_information_counterexample_v1)。本代理没有复跑其12策略或24分布。

设law均匀、WAIT费1/10，信号以3/4概率等于law。两law对每个信号仍有正支持，无法保证每条路径猜对；共同WAIT后按信号提交的每law期望却为2*(3/4)−1−1/10=2/5，高于STOP0。

这只是解释目标差异，不是对真实73状态的新结果。其尾部−11/10也说明均值改善不等于CVaR改善。真实graph是否有NDU空间，仍需原输入与单独注册的目标/约束。

## 5. 与原图/模型的边界

P和reference reward必须固定；不能通过编辑“参考law”本身让约束变容易。若参数更改会改变被定义为环境的转移，旧占用实例不再是同一任务。

旧GRAPH的terminal mean不必恢复原posterior的最后F64词。完整风险需要原概率源或明确新point-distribution定义；不能从(r+1)/2默默代换。当前GRAPH audit的0NPZ合同不因本推导改变。

模型readout可实现性仍按02处理：fit53的Q/±tanh(B/2)完整argmax非全仿射；任意策略MILP只是更宽上界。所有HIA量化和机器first-tie门仍独立。

若另行注册NDU为 a*E[Y]+b*CVaR_lower(Y)，且b>=0，固定eta时加入线性的均值项即可；最大化policy与eta仍可交换。若b<0、目标含其他非线性效用，不能沿用这一max/max等价式。本文没有新增或选择任何风险权重。

本文件0数据scan、0solver、0native、0candidate/seed/新32变更。尚无新的CVaR或NDU数值上界。
