# 保留可观察状态的优势安全审计：独立 source_v2

## 交付状态与唯一问题

本目录是新的冻结源码，不改已有 cached-PDI v2、固定 LP/PG v2、新 32 世界四臂测量或其失败历史。当前仅完成源码编写、静态阅读和源文件身份封存；没有执行 Python、AST、资格、主机请求、数据解码、模型、求解器、DP 或候选生成。执行入口为 run_audit.py；运输和独立硬超时交给已绑定的现有本地有界执行 owner，不增加远程调度框架。

本审计只回答一个窄问题：

> 在原 32 世界、两个各自固定的归一化 point law 和原 A 策略下，是否存在一个由当前模型实际消费输入定义的共同类别，给该类别换成同一合法确定性动作，其他状态保持 A，从而所有保留 state-law 的价值不下降，且原四组等权根收益严格增加？

“弱保护”与“非平凡改善”分别统计。原 A 自身必须是每个类别的零增益可行选择；它不能作为严格改善证据。若找到首个严格见证，产物只有私有动作标签方案及精确证书，没有 Q147 权重、参数修改或生产采用。全部类别/动作仍扫描完毕，不在首个好结果处截断。

## 输入身份和读取范围

ORIGINAL_INPUT_MANIFEST.json 是原始 232 角色 manifest 的原字节，36,040 B，SHA256 037d94152cc565aab52d2a63f8ab8df46555c4a8089bebd6213f6ac616e60a30。原 PRIVATE_ORIGINALS.zip 为 26,181,794 B，SHA256 ab5c1ac70d83e25cd89929823b5d58bf17187dbae47578270d44c69757495a40。原 RESULTS 为 714,411 B，SHA256 5846ef1da8f196b24734b001f84d0d1e5cf37749467ea83f2f7d2ffe13df6d9a。

INPUT_SELECTION.json 逐项列明 166 个原 payload 身份、总逻辑解压内容 41,092,689 B：

- 6 个全局公开文件：CANDIDATES_FROZEN、COMPLETE、FRESH_SCHEDULES、NUMERIC_PROFILE、RESULTS、RUN_STARTED。
- 32 个公开 worlds/*.json。
- 每个世界 4 个私有成员：INPUTS、FORWARD、learned_VALUES、independent_VALUES，共 128 个。

程序先完整流式核一次私有 ZIP SHA，再按世界读取这 128 个成员，逐成员核完整 bytes/SHA 和选中成员 CRC。无完整 ZIP 解包、无 checkpoint 读取、无 NPZ、无新世界生成。64 个独立私有 RISK 文件不解压；另两个未选公开角色也不读。选中文件本身含其他四臂或风险摘要字段，JSON 解析会读入这些已存字段；计算只消费 A 的指定 scores/actions/V/occupancy、状态及两个原图，不能把它描述成只读取 A 的专属字节。没有重新计算风险指标。

41,092,689 B 是所选 payload 的逻辑内容总数，不是总物理 I/O。完整 ZIP hash 的 26,181,794 B 单列；ZipFile 为目录和选中数据实际发生的底层 seek/read 不做物理字节计量。公开源、控制元数据、实际 Python 可执行文件 hash 的显式验证读取另列，不混进 166 个 payload；解释器导入、目录元数据和错误 traceback 的内部读取不作系统调用级 I/O 计量。

原 manifest 确有 192 个 private 角色，均为 32×6 个指定名字。源码要求实际 ZIP central directory 恰为这 192 个非目录、非加密、非 symlink 常规成员。该门尚未运行；当前不能宣称已经独立实读中央目录或全部 192 个 CRC。若实际目录不符，审计失败并保留证据，不放宽集合、不跳过角色。

## 共同消费输入 C 的来源

OBSERVABLE_VIEW_CONTRACT.json 绑定原 private-ci commit 5669aa349fde9eb0b6692dbfaa55a1b9897f6e69 的 joint_deploy.py、joint_task.py、legacy_task.py 三个固定源及完整 SHA。准备时逐字只读了这些源，没有导入它们或运行原策略。该任务为 renewal A，85 维输入、48 hidden、3 个 continuation Q 行及独立 B 行。C 包含原 represent/public_features/legal 实际需要的：

- 六个 duration、reliability、read_price、drive、read_delay，以及 latency_price、repair_price、failure_probability、prior_distance。
- tick、budget、elapsed、charges、broken、pending 是否存在及 due_tick、last_symbol、last_reliability、terminal。
- 按 observation_tick 排序的已完成 observation 和 reliability；同时核 source/due/last-observation 的原状态约束。

世界 id、split、种子、packet 文件名/hash、未读内容、law id、教师 posterior、价值和优势均不进入 C。pending.source_tick 和历史 source_tick 只核合法来源，不用作当前 forward 输入。所有图边必须 child.tick=parent.tick+1；C 保留 tick，因此一个类别在任何世界都是 antichain。

C 是保守的“输入相等足以推导输出相等”键，不是最小隐藏表示分区。不同 C 可能产生相同 H。浮点输入以小端 8 字节词编码，不按 epsilon 或四舍五入合并；drive 接受精确值为 -1/0/1 的 JSON int 或 F64，按 F64 词保存 signed zero，这是对先前理论键的明确保守细化。read_delay 保留有界整数类型。schema、deadline、initial_budget、target_tick 固定并先验验证。

相同 C 必须有相同 tick、mask、完整六个保留 A score 词、baseline first-tie action 和固定 terminal winner；若不一致，直接失败，不用 world id 拆开掩盖矛盾。该一致性检查只确认保留 A 证据，并不代替未来候选的完整 Actor forward/H 审计。

## 精确数学与已有价值证据的验证

对每个 law 单独令 p_e=F(stored probability)/ΣF(stored probability)，fee_e=F(stored fee)，r=F(stored terminal reward)。F 将已存 binary64 数字转为精确有理数，之后只用 Fraction 运算。原 raw 图有四个字段 edges、terminal_rewards、posterior、probability_sum_error_max。最后一个是原 producer 的浮点诊断：验证其原域、绑定词 hash，但不把它等同于独立精确行质量误差。源码已只读核对原 fresh_law_audit/run_audit.py 的四键返回。

原保存的 A 价值 V0 和根 occupancy d0 的完整向量 hash、极值/符号计数、root 值均与公开世界报告核对。然后检查两类精确残差：

1. 对原 A 的每个合法选中动作，终端 r−V0，或 continuation Σp(V0(child)−fee)−V0，必须为零。
2. 对每个状态，d0(s)−1[s=root]−Σ父状态 d0(parent)P_A(parent,s) 必须为零；终端总质量必须为 1。

第二项只是将保留 d0 代入流方程并核残差，传递的是保留 d0(parent)，不是重新求解 occupancy。第一项代入保留 V0，不执行倒序价值递推。因此 0 个新 value DP / occupancy solver 与 30,132 行各类残差检查分别记录。DAG 拓扑、root 唯一入口、全部状态及合法动作都核验，故零残差给出该固定策略的唯一有限图价值/占用解。费用用原 stored fee，绝不将浮点 charges 差望文生义地望远镜消去。

随后对每个合法动作计算 A0(s,a)。其余非法 action slot 以 null 明确进入完整 hash，不能丢弃零 occupancy 状态。跨两 law 的同一 C 类共同安全集为所有成员都满足 A0(s,a)≥0 的合法动作交集。

### 单类别见证的保持定理

设仅在一个 C 类换动作 a。由于 C 保留 tick 且所有 continuation 边严格增加 tick，离开该类后再无该类。因此类内 D(s)=V'(s)−V0(s)=A0(s,a)；类外 continuation 满足 D(s)=ΣP_A D(child)，类外终端 D=0。倒序归纳得到所有状态 D≥0。根处精确差为 Σ类内 d0(s)A0(s,a)。这是原策略到达该 antichain 的占用，故无需新策略 DP。

每个 split/law 有 16 个世界，先取其根差平均，再取四组等权平均，等价于 64 个 world-law 根各权重 1/64。程序不改变这个原聚合目标。严格见证要求这个精确总差>0，且每个成员、每个 law 的局部优势≥0。只按原世界/状态顺序的首次类别出现，再按动作 0..5，选择第一个通过者；记录全部类别和全部动作的互斥分区、额外诊断计数与完整长度编码 hash。

这一定理覆盖保留全部状态的保护，不是只保护根而允许别处退化的完整刻画。它只搜索确定性单类动作；跨 law 的单动作交集空不排除随机混合、联合多类编辑、状态增广或别的合法信息获取方案。无见证结论仅排除这一小类，不能宣称一般 NDU、全政策或 Q147 不可行。

## first-tie 与固定 terminal actuator

保留 A 动作独立按六动作顺序重新选择：只扫描合法动作，严格大于当前最大时才替换，从而在完全相等时取第一个合法下标。该比较使用原存储 F64 词解码的有限数，不用近似 tolerance。STOP 分数必须为原 +0.0 词；完整分数、动作和 mask 的字节 hash 必须与原公开报告相同。

仅编辑 Q147 时，意图保持非 Q 管线及 B 分数不变。固定 terminal 集 0/4/5 中只能选其原 first-index 最大者；WAIT/READ/REPAIR 为可调分数动作。安全但违反固定 terminal 排名的动作单列，不当成 Q-only 可行建议。这个 filter 对未来 Q-only 机器执行仍以 terminal score 词不变为条件；没有建立新的 H、head 分离证书、权重盒内可行性、IEEE 点积误差包络或真实候选动作复核。选中的标签不升级成“已修复权重”。

## 资源、计数与失败保全

固定 1 CPU、1 GiB address space、CPU hard limit 60s。从入口开始的科学验收时间必须≤90s；后续只完成结果与 COMPLETE 持久化。内部 105s alarm 是收尾限制，已绑定的现有本地有界执行 owner 必须提供独立 120s hard kill/reap 与原 job 收据。COMPLETE 记录科学验收时点和自身写入准入时点，不声称其 fsync 硬截止在90s。只有完整元数据、全部计数、exit0、COMPLETE 身份及外层超时收据共同成立才接受；单个 COMPLETE 存在不够。

固定32 worlds、15,066 states、30,132 state-law 残差行、180,792 action slots；合法优势数≤180,792，原始边访问≤5,785,344（32世界总状态×2law×3continuation×64边）。每个实际 read/row/world/label/write 的 started/completed 状态按源码分开记录。class-action 行数必须等于6×实际 C 类数。若有见证，至多一个完整 15,066 行标签方案；无见证则不写标签。

运行只在绑定新 OUT 的 exclusive mkdir 成功后写业务证据。原输入、其他任务和旧结果不改；无删除、覆盖、追加到旧 attempt、重试或备用候选。证据 payload≤15 MiB，其中公开≤1.5 MiB；给现有外层日志/回执另留≤1 MiB。每世界完成后写 create-only/fsync progress 和世界摘要。最终公开结果只含身份、计数、符号分区、hash 和范围；完整 C、收益、状态、标签、失败文本只进 private/。

发生格式/身份/残差/输出一致性失败、预算耗尽或 I/O 故障时，保持部分文件和原 claim。若可能，写公开无敏感值的 FAILURE 以及私有错误详情。preclaim 失败、磁盘拒写、硬 kill 或原生系统挂起可能阻止新增 FAILURE 文件；最近 durable progress 仅是已知下界，不能当最终计数或完整科学结论。UNKNOWN 只核原执行，绝不因观察丢失更换 key 重放。

## 实际执行前需要填入什么

BINDING_TEMPLATE.json 保留真实路径、实际 Python ELF SHA、单个可用 CPU、外部 source seal 和实际 binding SHA 槽位。REQUEST_TEMPLATE.json 是供已绑定的现有本地有界执行 owner 机械绑定的单进程契约，不伪称已经创建 provider 请求。source 目录只允许 seal 列出的平面文件及 SOURCE_SEAL.json；实际 binding、日志、review、输出目录放在外面。启动参数 -I -B，先核整个 source seal 和每个源文件，再导入这六个模块。依赖仅 Python 标准库，不安装 NumPy/Scipy、不导入原模型或运行生产代码。

没有新的数值资格执行记录。本版本依赖根端完整静审后明确绑定并执行一次；这是内部研究执行控制，不是待用户补授权。运行后的严格见证仍是后验有限数据上的诊断；原新32负结果、旧 PDI/四臂结果、模型风险与上线控制缺口一概保留。

## v2 执行归属的预执行修正

见 ROOT_OWNER_AMENDMENT.json。原 v1 尚未执行。已完整恢复原 ZIP 及公开原件，并确认本地 Linux CPython3.12.16；本次沿此前原生编辑实际使用的本地 subprocess/GNU timeout owner 执行一次。Colab/Kaggle 已优先探测但未得到可用资源。本次不声称 HeptaCompute 实际分配/执行。五个科学模块逐字不变，run_audit.py 只改开头 docstring 的 owner 名称；全部运算、阈值、输入、预算和选择规则不变。原源码包及修改前身份继续保留。
