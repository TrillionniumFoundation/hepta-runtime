# 解析 Belief 接线与末端修复：价值和风险定理

## 为什么现在研究结构接线

实际 fit53 的 NumpyPolicy 将 43 个 public features、mass 和 9 个解析 bank features 拼接，经过共享 85→48 tanh 层，再输出三个 continuation Q 和一个 belief logit。当前 Q 必须知道费用、预算及可执行性；物理 posterior 的信息合同则不需要同一组控制变量。原 A 的 4,986 个物理信息类中有 2,981 类神经 belief/logit 变化，两种固定 teacher 都逐词不变；这已经过原始数据独立代入核验。

原解析 represent 在 non-GRU 路径给出三个 horizon × 三个 threshold 的 bank；horizon 序列为 min(t+1,6)、min(t+2,6)、6，threshold 为 −0.5、0、0.5。因此 bank[7] 是模型自身所定义的 sign(X_6) 正侧质量。它不是 first-passage probability，也不能在未经实测时称为任一 evaluator 的 true posterior。

原 A 预测公式与原始源见 private-ci commit 5669aa349fde9eb0b6692dbfaa55a1b9897f6e69 的固定 joint_deploy / joint_task；对应源码身份和依赖审阅已保留。这里的直接解析接线是新的候选图结构，不声称它已在原 B49 affine head 的权重支持中实现，更不声称已运行或获收益。

## 末端反链的精确根目标

设 T 为 tick6、未标记terminal但只剩 STOP/SUBMIT_0/SUBMIT_1 的决策状态。候选在 T 以外保持原 A 的全部动作；只在 T 改提交决策。于是到达 T 的概率及前缀已付费用逐字由原 A 策略确定，没有新策略反馈到前缀。

对每一固定评价 law ℓ，设 p_ℓ(s)=Pr(Y=1|s)，m_ℓ(s)=2p_ℓ(s)−1，d(s)∈{−1,0,1} 表示 SUBMIT_0、STOP、SUBMIT_1。以原归一化有限图的精确概率及存储 terminal rewards 为执行依据，则

    ΔJ_ℓ = Σ_{s∈T} ρ_A,ℓ(s) [R_ℓ(s,d_new(s))−R_ℓ(s,d_A(s))].

理想实数奖励 R=d·m 时化成 Σρ(d_new−d_A)m；实际存储binary64先形成reward词再转精确分数，应以第一式检查，不能把理想公式强行当成全浮点等式。对原多个根按预先固定权重再求和，仍是精确根目标。占用无需重求；候选不在前缀改动作是这个结论的必要假设。

这提供了低成本的结构实验：原三个 Q保持，原 p 在tick<6保持，仅tick6以解析bank[7]决定提交。必须测量实际bank及原A一致性，不能用teacher posterior填充缺失bank。若同时在所有tick替换p，则可提前改变STOP/SUBMIT与continuation的比较，前缀占用改变，必须重新完整评估，不能沿用末端公式。

## 一次方向翻转的风险性质

先取纯方向翻转 d_new=−d_A，且两动作都不是STOP。固定 s 下净终端收益只有 −1−c 和 +1−c 两点，c为相同前缀费用。原方向的正确概率为 q_A，翻转后为1−q_A。如果 q_A≤1/2，翻转后的正确概率不减，所以新条件收益分布对旧分布一阶随机占优。

证明只需分别检查位于两点以下、之间、以上的CDF：仅中间区间改变，失败概率从1−q_A降到q_A。故任意单调效用的条件期望不减；任意α∈(0,1]的lower-tail CVaR也不减。将相同前缀分布、费用以及到达s的概率混合，保持该全局一阶占优关系。

因此，若一个可部署规则只在原方向对所有被覆盖law都不优于随机时翻转，并在其余状态保持A，它可以同时提高原根均值并保护全部尾分位风险。严格根均值改善还要求至少一个正占用状态有严格正确率改善。两个固定law都通过只意味着对这两个law成立；若声称未知环境，也必须给出覆盖真实条件law的误差集合或校准证书。

若模型bank概率恰好为0.5，原first-index会选择STOP。STOP变化必须单独分析，不能归入上述方向翻转定理。对于原均值≤0的两点赌注，STOP的确定0可由Jensen证明对递增凹效用占优；从STOP改成非确定两点收益即使均值为正，也可能损伤极端lower-tail CVaR。

原绑定 risk.py（6476 B，SHA256 1fee1a7f472339d983850c0491a9a06d469c691ae293fa1e9e3974ea982e6266）确实从 stored posterior 构造 Bernoulli：非STOP terminal 在 1−charges 加正确概率、−1−charges 加错误概率。它并非把posterior均值作为唯一收益点。因此上述FSD推导可用于两种固定存储posterior law下的条件结算分布，前提是实际候选符号满足条件；不能外推成真实市场或未知law覆盖。源码还精确校验 risk expectation = normalized primary value + fee_eta + reward_roundoff − current charges；primary的stored fee、stored terminal reward和secondary的Bernoulli/charges必须逐项对应。first-index及合法掩码同样须逐词核验。

## 直接权重求解可以与结构判定结合

固定H时，同物理信息类的差分矩阵D必须满足Dw_B=0，才能让B读出logit精确不变。若D的48列满秩，原B49 head只剩常数bias。这是对固定表示的表达能力结论，继续训练同一head不能消除该精确结构阻塞。

对于可行的受保护线性编辑，令P描述应保持的读出方向，N为ker(P)的正交投影，K为目标输入特征，V为期望变化。λ>0时，

    Δ* = N Kᵀ (K N Kᵀ + λI)⁻¹ V

唯一最小化 ||KΔ−V||²_F + λ||Δ||²_F，约束PΔ=0。λ=0时精确可行性是(I−GG⁺)V=0，其中G=KNKᵀ。应先查秩和残差再拟合；实现使用QR/SVD或线性方程求解，不显式求逆。

这仍是固定特征的二次子问题，不给一般神经网络全局最优性。多层同时改动会改变K；参数量化、tanh和共享Q会改变模型的执行行为。任何候选都必须回到实际完整目标及原执行语义核验。

## 具体下一步的范围

D的实际秩证书与bank接线实验分开冻结；不新增隐藏的law输入、不把类均值或teacher当bank。首次候选应分别报告末端限定接线和全时刻接线，保留A、原B35/联合编辑及传统优化的全部正负结果。对末端限定臂先使用原占用代入证明，再对通过的实际候选核原风险；全时刻臂需要完整新策略评估。

目前这里是源代码支持的数学推导和实验设计，尚未创建或执行上述新图候选。

## 源级勘误记录

commit 1c5efe58cbee14f3110f99f72818685df63d5e0d 的一段说明误将原 risk.py 描述为posterior均值收益点。随后直接读取并核对全部6476 B原源码，确认它使用stored posterior构造±1 Bernoulli；本版修正该描述。误记来自文字理解，并非实验代码、原风险值、原比较或末端FSD数学发生变化。原错误版本仍在Git历史中，不删除。
