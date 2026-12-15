# 两个固定解析 Belief 接线臂：下一项结构修复实验

状态 DESIGN_ONLY_NOT_EXECUTED。本设计与modular rank任务独立；没有新forward、bank读取、DP、候选输出或参数改动。所有原32场景已经暴露，属于development。

## 1. 要回答的具体问题

当前A的共享85→48隐藏层同时携带控制资源信息和物理观测信息，B49读出在不少同C_B类内变化。rank证书只能限制同一固定表示中的精确不变性，不能代替一个有可能提高收益的候选。

本实验固定两个结构臂，不依据结果选择threshold、schedule、case、law或混合系数：

- BANK7_ALL：每个保留非terminal决策状态的Belief改接原non-GRU represent返回的bank[7]。
- BANK7_T6：仅tick6的决策状态改接bank[7]，tick<6逐词保持A。

A始终为对照。三个continuation输出、STOP分数、全部网络/物理表/先验/decoder/confusion不改。两臂使用相同已存在解析输入，不把teacher或隐藏law ID喂给策略；它们是typed readout/graph routing改变，不声称B49已实现同一函数。

## 2. bank[7]的精确定义与最小新捕获

固定joint_deploy源的horizons=(min(t+1,6),min(t+2,6),6)，每块threshold=(-.5,0,.5)。bank[7]就是第三块的threshold0分量，来自原mass和原transition tables向deadline6预测的正侧质量。它不是First-Passage事件概率，也未被证明等于任一真实posterior。

既有H49和原每worldrepresentation摘要不能反推出完整bank。H非可逆，不能从H或neural probability补值。必须有一次真实原Actor捕获：按原32world/state顺序，每状态只调用一次原ActualPolicy.predict(public,state)，从该返回值同时取q、belief、logit、mass、bank。绝不另调represent，也不使用原prepare_world内represent+predict的双算循环，不枚举新state或生成新graph。

最大新增Actor.predict调用15066，新增独立represent调用0、新H提取0。捕获保存完整9词bank及原mass/score/概率/logit的词身份。使用既有actual_policy_class的原AST加载选择，不替换成其他scaled-Q参考模型。

## 3. 先过A完整机器门，再形成任何候选

当前解释器、NumPy/BLAS/动态库、线程环境、CPU/glibc必须事前记录。不能因为版本号相同就宣称原ROG平台一致。全15066状态的A six-score、returned belief/logit、legal mask与first-legal-index动作逐词核原FORWARD；每world按照原world.py的更新顺序核mass+bank完整F64词摘要。参数原gzip与canonical SHA全部核对。

任何一词/摘要不一致，保留具体首个差别和计数，候选0、value/risk计算0；不改容差、不换score锚点、不重跑别的平台以挑一致结果。捕获通过说明本次A输出与原策略观察等价，不证明隐藏H或整个参数盒的跨平台身份。

bank[7]直接使用原返回F64词。若非有限或不在[0,1]，不剪裁、不归一化、不替换teacher；记录域失败并不创建相应接线候选。保留原mass/table行和误差作为诊断，不能为了让候选通过修复物理表或prior索引。

## 4. typed接线与tie规则

复制原q[0:4]的原词，令选中状态的p=bank[7]，用原Python float运算顺序形成q4=1−2*p、q5=2*p−1。按原legal mask和first-index最大规则产生动作；T6的continuation全部非法必须从保留mask核验。p恰为0.5时两terminal为0，STOP0按原tie胜出。

输出明确区分 neural_logit（原A的诊断量）与 routed_belief，不把未改out[3]冒称新Belief的logit，也不对0/1计算新inverse-sigmoid。返回中保留belief_source标签与原mass/bank身份。route_bank7.py给出未执行的最小typed适配器。

两臂共用一次A返回缓存，随后只是两次确定性接线遍历，不再运行网络。BANK7_T6在T外动作逐项等于A；BANK7_ALL可能提前终止或改变continuation竞争，不能沿用固定前缀占用的结论。

## 5. 两条law的价值和风险评价

输入直接复用原INPUTS中的两条完整raw graph、原legal mask/state顺序以及VALUES/RISK，不调用oracle、expm、图生成、训练或求解器。stored terminal reward与stored fee都按原F64词转精确Fraction。normalized point-law和raw-word非归一对象不混为一谈。

BANK7_T6先以原A occupancy核根差：
ΔJ_l=Σ_{s∈T6} d_A,l(s)(r_l(s,a_new)−r_l(s,a_A))。
用stored reward词而非强行用精确2p−1代替。仍可用一次该臂完整normalized value pass逐状态验证该式和原Aoutside；这是新的candidate DP，必须计量。BANK7_ALL占用会变，按原finite.values及occupancy分别完整评价，不把旧d_A当其占用。

最小统一预算为32world×2law×2臂=128个normalized value passes、128个candidate root-occupancy passes及128个risk-distribution passes。A的VALUES/RISK原件复用，不新算A，不运行原4臂compare包装器。暂不增加raw-word或floating DP；其缺席必须在结果中明示。

原risk.py（6476 B / SHA1fee1a7f472339d983850c0491a9a06d469c691ae293fa1e9e3974ea982e6266）对提交按stored posterior分配±1−terminal charge两个原子，STOP为−charge，再沿normalized边混合。保留fee_eta、reward_roundoff以及risk_mean与primary的完整修正恒等式。它不是未知真实Y的验证；不能平均两law的CVaR来冒称混合法则的CVaR。

风险固定报告原5%下尾均值、negative probability、zero-shortfall、variance与完整根分布；all-state指标照原scope分别报告。对于T6的纯方向flip，另外记录每law原正确率是否≤1/2，同cost Bernoulli FSD仅在该条件成立时使用；STOP变化单列，失败的FSD条件不冒称整臂风险失败，仍看完整原风险语义。

## 6. 比较与明确成功合同

两臂都完整报告64个root、四个split×law组、全state delta、奖励/费用/动作变化、C_B内bank不变性及teacher Brier。不得从结果后选一个更好的臂而隐藏另一个，也不新增lambda、阈值或teacher gating。

建议事前注册的development gate：
(1) A机器门与全部预算/恒等式通过；
(2) 四个split×law的平均root primary都不低于A，至少一个严格提高；
(3) 64个root的原law下lower-CVaR5%都不低于A，negative probability都不高于A。
这是一项新的保守root收益/风险合同，不回改过去all-state保护失败；all-state value/risk变化作为完整诊断，不能称用户NDU目标必需逐状态不降。该gate只用于下一次source冻结时根节点确认，不代表本设计获得执行权限。

两law分别通过不等于覆盖真实未知law，已暴露cohort也不给泛化证据。此时不自动部署，不改选中模型。若需与LP/PG/Adam公平比较，可引用同数据/同模型的既有原始结果并分列新增forward/DP/读写CPU；新结构改变了假设类，不能宣称是同一editable-mask内优于传统训练的严格实验。

## 7. 有限工作量与失败保全

建议单次1CPU、1GiB地址空间、CPU60s、science70s/alarm80s/outer90s，输入就绪后开始。disk准入256MiB，输出使用每world canonical JSON gzip（mtime0），保留完整logical字节SHA和gzip SHA；压缩后总上限64MiB、logical总上限256MiB、单件logical上限16MiB。原risk每policy≤1458原子/状态、≤250000累计原子，整体mixture arithmetic≤16000000；不得临场扩大。预算尚未执行，性能只是基于既有15k捕获和原32四臂测量的预估，不是本两臂已观测时间。

一次A捕获≤15066；两次接线遍历≤30132；新增模型训练/solver/图生成/状态枚举/seed均0；value/occupancy/risk各≤128；rank任务不包含在这里。所有source与runtime/input绑定应在执行前另行封存，本设计不新申请云allocation或发远程作业。优先既有合法就绪云；若选本地，baseline词门决定能否接续，不伪装原ROG profile。

按world保留已捕获数组/动作、所有失败门、原始stdout/stderr/owner收据和精确结果。超时或UNKNOWN只保留并观察原attempt，不以新key重发。现在只提交设计与纯接线源，不运行该实验。
