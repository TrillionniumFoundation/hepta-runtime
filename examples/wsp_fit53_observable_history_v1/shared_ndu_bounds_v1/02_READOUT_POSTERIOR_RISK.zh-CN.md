# Readout 可实现性、联合 Belief 和路径风险

状态：纯推导。本文补充01的占用流上界，未新增数值、候选、seed或新32协议条目。

## 1. 共享策略上界通常比权重空间宽

occupancy MILP允许任意observation-fiber lookup policy，通常是冻结神经readout策略的超集。因此其上界可排除readout，但较高的策略最优值不证明参数能实现该策略。

当实际action score确为冻结特征上的仿射g_a(s;theta)时，可把y与参数关联。first-index argmax选a的理想实数条件为

$$
g_a-g_j>0\ (j<a,\ j合法),\qquad
g_a-g_j\ge0\ (j>a,\ j合法).
$$

把严格条件降为≥0得到closed outer relaxation，可用于上界，但可行解可能因tie而选错。固定tau>0则是保守inner条件，失败不能称为整个严格first-tie域不可行。

设margin=m0+c^Tdelta，delta_k∈[−rho_k,rho_k]，对固定门槛t，可写

$$
m0+c^\top\delta\ge t-M_{saj}(1-y_{f,a}),\quad
M_{saj}=\max(0,t-m0+\sum_k|c_k|\rho_k).
$$

y=0时右端不高于margin的已证明最小值，约束正确停用。过小M会错误排除参数、破坏上界；过大只松弛。无参数界时不能随意设置有限M。

这是冻结H的理想实数关系。F64参数物化、BLAS累加、非线性和mask/first-tie仍需实际机器门或严格误差外包络，不能由实数可行直接宣布实际通过。

## 2. fit53 完整Q/B选择不是全仿射

原joint_deploy返回

$$
Q_4=1-2\sigma(B)=-\tanh(B/2),\quad
Q_5=2\sigma(B)-1=\tanh(B/2),
$$

而三个continuation Q为仿射head。两个submit的理想方向可化为B符号；但continuation与±tanh(B/2)的比较非线性。

因此固定B后可用其绑定terminal constants研究Q-only仿射可实现性；联合Q/B需要严格非线性或经过证明的sigmoid/tanh分段包络。没有readout约束的策略MILP仍是有效超集上界；把pre-sigmoid B直接当terminal score则不是精确全head MILP。

极小理想正B可能在实际sigmoid中舍入到p=0.5，使两terminal分数为0并与STOP tie；STOP索引早时，实际动作不能只凭理想B正号判断。

原来源：hepta-private-ci@5669aa349fde9eb0b6692dbfaa55a1b9897f6e69 的 tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_deploy.py；精确blob/SHA见已发布history SOURCE_CATALOG。

## 3. 联合law posterior不是免费的oracle身份

未知但episode内固定的law可按合法先验和已声明模型更新。对同一可观测历史，posterior是同一函数；不能按evaluator当前使用哪条law切换。

对同时间observable fiber，occupancy层可写

$$
w_\ell(f)=
\frac{\pi_\ell\sum_{s:f(s)=f}d_{\ell,s}}
{\sum_j\pi_j\sum_{s:f(s)=f}d_{j,s}},
$$

前提分母正，start/world先验也明确。这是模型上的条件概率，不表示agent直接观察到law occupancy或真实L。完整历史下，共同策略的动作概率因子在同一可达历史的likelihood比中相消。

若f已含完整历史，joint posterior只改变表示，不增加信息；若f遗漏必要历史，追加充分Belief可形成新策略类，但需重新绑定。posterior不能每节点作为自由优化变量，否则破坏Bayes一致性。超出假设库的真实law不自动被覆盖，参考truth_raw也不自动是部署信息。

## 4. 风险和路径信息

普通占用流精确描述可加期望，通常不唯一决定方差、CVaR、最大回撤或路径事件。确定0和公平±1具有相同均值却不同下尾。

一些风险可在分析状态加入累积量、触发标志或scenario tree后表示；若标志是latent，策略y仍按原可观测fiber共享。分析器知道First-Passage/reset不能变成agent的oracle输入。

原state含charges，可支持部分终端成本分析，但不等于保存真实市场收益路径。即使任务定义SUBMIT为±1，精确风险也应绑定原posterior word：从已舍入的mean reward反推p=(r+1)/2，未必恢复原p的F64词。若选择把该反推p定义为新point model，必须公开这是另一个分布身份，不能悄悄替代。

First-Passage/Reset需要带事件标记的核或联合模式。endpoint transition matrix一般不确定窗口内first-hit、先后次序和reset次数。未提供的事件应保持UNAVAILABLE，不能填成False或真值。

## 5. 后续实例的最低数据合同

需原graph概率/费用/terminal reward、可观测fiber及mask语义、固定start/law/world权重、全部保护起点的baseline。若加readout，需H、真实score函数、物理编辑mask/box/tie及机器误差。若加风险，需实际reward/event分布和观测合同，不只均值。

以上是数学模型要求，未实例化新矩阵。原图当前未恢复；本推导0图/数组scan、0solver、0candidate、0seed变化，不改任何新32源或准入门。
