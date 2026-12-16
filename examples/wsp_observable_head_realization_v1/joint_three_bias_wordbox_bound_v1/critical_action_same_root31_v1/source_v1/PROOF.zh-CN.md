# 同根盒31批 critical-action 切分与完整动作掩码复用：证明与边界

## 1. 比较对象

本包是新的、尚未执行的有限上界搜索。它从原始三维根盒重新开始：原A三个continuation bias各在半径R=1/16内的全部有限binary64存储词，包含两个signed-zero词。已有AXIS1词bf8480383956717e的真实点值及实际t4对齐证明构成固定下界L；原独立核验的head-free64结果构成初始上界。139原输入角色、32世界、两条固定law、每根1/64、真实捕获的第二MatMult pre-bias t3、原固定terminal score、概率归一化和逐边费用均不改变。

当前模型为 q_{s,j}(b_j)=RN-even(t_{s,j}+b_j)，j=1,2,3；STOP和两submit score使用已绑定原词，合法mask及first-legal first-index固定。t不是q_A-b_A。两点全词对齐允许移交A/AXIS1已有值权威，不证明整个参数盒的原NumPy Actor上游不变。

原数值中点31批是保留的历史对照。本程序不加载其frontier、value向量或mask缓存，也不继续原32个叶节点。起点盒、U、L、目标、原件身份与选节点规则相同。此次同时改变切分启发式和计算复用，因此是两个组件的联合比较，不能把CPU变化全归因于切分。31批、1984新DP上限、CPU/墙钟不变；额外阈值RNE预算单列，不声称所有原子操作预算相同。

## 2. 每状态可能动作集合与上界

令B为三个闭合有序词区间的笛卡尔积。有限RN-even加法对bias实数值单调；signed-zero数值相等但存储词保持有序。合法动作a的score端点记作l_a、h_a。first-index规则要求：胜过b<a时score_a>score_b，胜过b>a时score_a>=score_b。

所以a在盒内可能成为first-max，当且仅当对所有b<a有h_a>l_b、对所有b>a有h_a>=l_b。单个状态这些端点可同时实现：a的独立bias放高端，其他bias放低端，fixed action不依赖可变坐标。代码逐字复用已资格化wordbox.possible_actions。不同状态不能独立选bias，所以把每状态集合M_s(B)交给Bellman仍是放松。

继续行用原存储概率的精确Fraction除以行和归一化，费用为-sum(p_e fee_e)，terminal reward保留原词，所有子节点严格拓扑靠后。任意共同bias b∈B的策略动作属于M_s(B)。有限逆序Bellman最优向量U_s(B)因而支配该策略。64根等权和是同有限captured模型有效上界，同时放松共同bias可实现性和风险门，不是风险约束域最优值。

## 3. 可执行的严格/弱阈值

选择行只决定搜索顺序，不提供剪枝证明。每世界先取至多一个不确定状态：优先两law relaxed witness动作不同，再按可能动作数降序、状态号升序。世界按max(0,U_learn-L_learn,U_ind-L_ind)降序，再按同一行排序项和世界号排序，最多8个不同世界。root excess只是启发式，不是状态占用率或收益贡献，也不要求witness可共同实现。

每行固定一个可变动作a及可能对手b，优先两witness的动作对，其后按是否包含witness、轴号、对手号。分别把对手score固定在当前盒下、上端，至多16查询。沿a轴定义单调谓词P(k)=[RN-even(t_a+word(k))>rival]（b<a），或P(k)=[RN-even(t_a+word(k))>=rival]（b>a）。

若P(lo)为真或P(hi)为假，不产生内部cut。否则整数二分求首次为真的k，记录相邻词k-1、k的精确score；每次最多64步。cut=k-1，两子盒[lo,cut]与[cut+1,hi]互斥、非空、覆盖所有原词。有限准入拒绝NaN、inf及score溢出，不能用未舍入实数交点代替实际F64切换。

对去重的至多16个cut，仅在这至多8行上重算子盒集合，评分为sum_s(2|M_s(B)|-|M_s(B_left)|-|M_s(B_right)|)。它是局部动作排除数，不是收益或新Bellman值。最大评分获选；平局按轴、cut整数升序。没有正评分时回退原numeric_midpoint_branch.py。最终覆盖仍由原verify_partition校验。

每批8行端点至多48次RNE；16阈值各2端点+64二分+2相邻复核至多1088；16cut×8行×2子盒×6端点=1536。结构上额外至多2672/批、82832/31批。硬拒绝上限3072/批、95232/全程；松量不是追加查询许可。原全状态端点RNE上限2802276保持，合计硬上限2897508，结构上限2885108。

## 4. 完整动作掩码缓存

缓存在本次进程从空开始，不读旧运行任何数值向量。每world/law注册不可变namespace：原INPUTS/FORWARD/SUMMARY/POINTS身份、state-order、原合法mask、law名、精确目标语义。准备后的图行不再改变。

每状态完整M_s编码成一字节，按全状态顺序拼接。字典键包含world、law及整个bytes对象；不是只按SHA、动作数量、根动作或relaxed witness匹配。namespace逐字比较；SHA只是证据定位。

同namespace的完整M向量相同，交给原bounded_oracle.upper的行集合完全相同。有限DAG Bellman解唯一，所以完整U及根值相同。首次miss执行原DP，再用原verify_upper_rows非递归检查全部不等式和max等式，写完整gzip证书后才缓存。缓存保存canonical不可变bytes；每次hit解析新对象，并重新做当前图/M的完整代入，之后才允许进入64根求和。

缓存最多1984项、64MiB序列化payload（另有有界Python容器开销，整体受512MiB AS）。容量不足只拒绝插入，不驱逐旧证据、不增加1984 DP上限。每个case保留intent及完整值证书；hit记原证书路径/SHA。oracle内部counts属于首次生成时点，当前操作数另记。缓存只能减少重复DP，不凭相同mask自行降低U。

## 5. 覆盖、退出和部分失败

最大已证上界、再最小node ID的顺序不变。每批完成全部64原图/law case（新DP或cache hit加完整代入），才做64根求和与覆盖校验。create-only写入、fsync并仍在科学截止内，才提升已提交cover。31批至多63节点、32frontier；未算子盒继承已证父上界，L固定。

唯一剪枝条件是完整U_box<=L。单点盒也至多求一次上界，不产生新权重、风险测试或采用。所有frontier保留时，任意预算退出仍有
L <= max_{b∈原根盒} J_captured(b) <= max(L,全部未剪枝frontier上界)。
这不要求已求到最优，也不保证31批缩小gap。

未完成case、64根批次或晚到fsync不能降低父上界。BudgetStop可返回最后完整cover及明确剩余gap。异常、硬kill、磁盘拒写或未知owner保留原identity与部分原件；不能保证FAILURE/COMPLETE必然持久化。没有自动新key、重试、删除claim或重新采集t/H。

## 6. 单个不可实现witness不能排除上界

固定盒/图的放松最优向量U满足非负slack
delta_s(a)=U_s-r_s(a)-sum p_{sa,s'}U_{s'}>=0。
有限DAG的任意确定策略pi有
U_root-V_root^pi=sum_s d_s^pi delta_s(pi(s))。
因此root达到U，只要求该策略正占用状态选择零slack动作；不可达状态无需Bellman-optimal。将“所有状态都最优”作为root最优必要条件也可能误拒。64根权重均正，达到等权上界须分别达到64根上界，同时同一bias要实现所有相应动作。

反例：两个等权一步根具有同一readout和合法动作a<b<c。奖励分别(1,1,0)、(0,1,1)。各根first-max Bellman witness为(a,b)，同一readout不能由共同bias输出两个动作；但共同动作(b,b)仍达到上界1。排除(a,b)不能排除上界1。

严格收紧需要覆盖全部root可达co-optimal选择与共同word条件，或给整个盒的完整子盒上界覆盖。只证U无法达到，也不能任意减一个数；报告U-eta须另证统一正slack/占用下界，或全部政策值共同的有理格点间距。有限word域有真实最大值，这一存在性不是可填写的数值gap证书。

本版没有冲突剪枝、MILP/SAT、co-optimal穷举或新收益计算。只有原完整Bellman上界可以排除盒。

## 7. 比较报告及边界

报告同根域/U0/固定L、每批64根、完整frontier、新DP/命中/代入、基础与阈值RNE、CPU/墙钟/内存、停止原因和部分批次。新U不优于历史中点也是有效结果，不准追加批次或改半径、点、费用、law、风险门。

本结果只适用于固定开发32世界、captured-prefix和三个bias词盒的primary上界。不是新holdout、未知law保证、逐步切law鲁棒值、一般NDU或全网络最优，也不是原NumPy全盒证书。fresh12、已冻结候选、原31全部不动。

## 8. 另行提高可行下界的后续接口（本包不执行）

上界收紧不等于模型收益。若后续另行冻结有限候选预算，可从本包只读的盒/阈值摘要确定固定数量代表词，先机械编码，再用原完整Actor和同五项风险门评估；不能用relaxed witness直接当权重。候选选择必须在新实际结果曝光前固定，失败、分叉及无提升均保留；不能借本次31批预算自动开启，更不将候选加入已冻fresh12。本版candidate_writes和lower_improvements始终为0。
