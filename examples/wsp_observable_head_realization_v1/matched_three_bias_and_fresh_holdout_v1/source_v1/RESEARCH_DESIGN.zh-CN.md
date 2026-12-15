# 三个 Q 偏置的梯度对照与尚未生成的留出

状态：源码级预注册提案；本包没有调用训练、模型、DP、随机生成器、求解器或远程科学执行。所有既有 32 个世界已是 development。B4 的原结果与 BANK7 两臂拒绝均保持原样。

## 1. 已确定的比较对象

父本是 fit53 A。固定直接编辑臂是已经完成原 Actor 验收的 B4：只改 network.b2[1]，其实际二进制 delta 是 -144115188075855871/9223372036854775808，稍小于 1/64 的绝对值。候选 canonical SHA256 是 b1e2e119807edd99dd1d0ab26ad703085cbdc701e2d92e1dd4aa63bef21444e8。

B4 在 development 的 equal64-root primary mean 从 0.15084984416714725 到约 0.172011358159。实际4组 primary mean、先混合16根完整分布后计算的 lower5% CVaR，以及 ES0 均通过原新合同。它仍有个别根退化；它没有通过旧“全部状态不降”合同，也没有因此撤销旧排除证书。原始结果精确身份在 INPUT_AND_SOURCE_BINDINGS.json。

新的梯度臂从同一 A 开始，只允许 network.b2[0:3] 三个 Q 偏置，逐词实际 delta 的 L-infinity 半径为 1/16。Belief 的全部权重、trunk、物理表、confusion、所有其他字段均不变。直接方法在这同一可编辑掩码中只试12个单轴点；梯度方法可同时移动3维。因此“相同可编辑掩码与盒”不等于“相同候选集合”，应明确报告。

旧 PG147 用另一目标、另一参数掩码与筛选流程产生，不能作为这里的匹配训练臂。

## 2. 梯度训练定义

定义 z_s 为原 local H48 与 A 的 Q 三行进行精确有理点积、再加原 bias 得到的参考 score；STOP/两终端 score 取已保存 A 原词。这正是原直接12点 Stage A 的定义。不能改成“保存的 NumPy Q score + delta”冒充同一参考几何。精确 z_s 一次转成 binary64，只用于平滑训练提案；最终硬策略仍使用原精确 z_s 加序列化实际 delta。

合法动作上的 softmax 是
pi_T(a|s,delta)=exp((z_sa + I[a in {1,2,3}]delta_(a-1))/T)/Z_s。
一个 pi 在两固定 law 中共同使用。law ID、teacher posterior、world ID 均不进入策略输入。两个 law 的保存图仅供 objective/gradient evaluator 使用。

每个 law 的反向 DAG 递推为：
Q_sa = r_sa（终端）；Q_sa = sum_t p_sat(V_t-fee_sat)（continuation）；
V_s = sum_a pi_sa Q_sa；
g_sj = sum_a pi_sa sum_t p_sat g_tj + pi_s,j+1 (Q_s,j+1 - V_s)/T。
终端动作的后继导数为0；非法动作概率为0。固定图与费不依赖 delta，所以上式是平滑 expected primary return 对3个 bias 的解析导数。它是梯度训练，虽然不对神经网络 trunk 做反向传播；不能叫“完全无导数”。浮点计算只提供候选，不是精确风险/质量证书。硬 argmax 的真实收益分段常数，不能把这个 softmax 导数称为原硬收益处处可用的导数。

固定训练计划：

- 温度按 T=1/16、T=1/4 顺序，两次各从 delta=0 开始。
- 每次32步 full-development projected Adam ascent；共64个更新。
- learning rate=1/256；beta1=.9，beta2=.999，epsilon=1e-8；无 weight decay、无 line search、无 early stop、无 restarts。
- 每次只在步1、2、4、8、16、32产生候选，共12个预注册 ordinal。
- 每步目标是同64个 root 的等权平均；不根据两law或四组单独选择方向。
- 固定训练函数包含 soft value/gradient，不读取 risk、fresh holdout 或 B4 的行为表。
- 把每个拟议 delta 的 binary64 值作为精确 dyadic，先加到原 bias，再逐坐标向父词方向编码。实际 delta = Fraction(newword)-Fraction(oldword)。零编辑保留父 signed-zero 词。完整重读检查3词、非3词和盒界。
- 同3词重复候选仅保留首次 ordinal 为科学查询，其余记录 alias；不得补新点。

用原精确硬策略 evaluator 评12个候选（最多768个 law-world value pass），按严格正 equal64 mean gain 选至多2个。排序是 gain 降序、实际 L-infinity norm 升序、ordinal 升序。对原单轴候选，这个 norm 等于原 abs(delta) tie-break。不得新增四组/allstate/risk预筛再选择不同候选。

后续 Stage B 对 A 与这至多2个固定 candidate 进行完整原 Actor 前向；候选动作与参考不一致必须记录并按实际动作计算值，不能替换成参考动作。选择仍是原五门：证据完整、总 primary 严格提高、四组 primary 不降、四组 mixture lower5% CVaR 不降、四组 mixture ES0 不升。唯一接口变化是“只改一个 bias 词”扩成“仅允许原3个 Q bias 词”；其他数学门保持。两候选均保留结果；最高实际 J 的通过者为 PG3。没有通过者则输出 TRAIN_REJECT_RETAIN_A，PG3=原A的明确 alias，不追加训练或第三候选。

这只比较一个预注册 Adam 处方与一个已经冻结的12点编辑处方，不证明所有传统训练的最优性，也不承诺梯度可收敛到全局最优。

## 3. 固定数据与公平工作量

开发阶段直接复用原 Stage A 的197角色/46,478,451原字节、完整 local H49、原 INPUTS/FORWARD/VALUES/SUMMARY。未重新生成图，不重新捕获 H。原 source closure 和197角色逐项 SHA 已在直接12点源码包中固定，本包按原 hash 引用。参考重建若执行，2,169,504精确乘积、738,234个H词、30,132个原A Bellman代入均是新工作，要记账；不能把旧运行回执当新验收。

硬候选查询与物理验收的上限可与直接处方保持一致：12个参考查询、至多2个实际候选；768+128=896个 value pass，最多45,198次完整原 Actor 前向（A15,066加候选最多30,132），128次原风险分布递推。训练另有64×64=4,096个 soft value/gradient law-world pass，1,928,448个状态更新；每步一个共同 pi 供两law使用，故最多964,224个soft-policy状态行。没有把这些梯度步骤算作“免费”。实际 edge访问、转换、来源读入、CPU、wall、峰值内存、失败和收尾全部保留。

因此这是数据/掩码/盒/目标/候选验证次数匹配，**不是相同CPU工作量**。应同时给出：
1. 两种处方的增量科学与完整 owner 成本；
2. 共用数据准备在独立承担和实际共享两种口径的成本；
3. 本项目此前研究成本单列，不能据 B4 的一次9.55秒验收宣称整个直接方法只用了9.55秒。

新训练源码中的 float p 与 z 是已核精确常数的 binary64近似，生成候选允许近似；原硬策略与风险门仍使用完整原有理数。原 numpy/BLAS的机器参考不因本包变成跨平台保证。任何新host必须记录实际profile，A完整原词门不过则该次失败，无候选递补。

## 4. 原生成器能否提供新的世界

已完整读固定 run_kaggle_holdout.py（commit deea1b45c3930ed3193e161ccb83dbfdaf64ed74，SHA 841aad7b...66c484）及历史 joint_protocol、run_head_edit、checked_replay。generate_schedules 从固定离散域逐字段抽取6个时段；签名删去id/packets/packet_sha256后做canonical JSON，碰到已知或同批重复即失败，不重抽。

IID每时段 choices=2durations×3drives×2reliabilities×2prices×2delays=48，加3个prior spread，共3×48^6=36,691,771,392种物理public；OOD为3×72^6=417,942,208,512种。两域固定费用与failure参数也不同。空间允许新的 public，但本包没有生成任何一个。

独立law读取已封存 truth_transitions.npz，不因新schedule重拟合；原 learned law、原confusion也不换。checked_replay把所选图构造代码的矩阵乘法改为既有显式checked reference；完整原Actor的矩阵乘法仍按原source。该组测试检验固定两law/有限33状态任务中 public schedule 的泛化，不是新未知law、真实FullHX实际请求或金融市场泛化。

必须只抽取旧生成器的 schedule_signature/generate_schedules 两个原函数，不能运行旧整个owner：其 reconstruct 会再次训练/求旧LP/QP/重做旧1004，完全不属于此比较。future_generator_interface.py绑定整个旧源SHA后AST提取两个定义，无顶层旧owner副作用。该接口此刻未导入、未调用。

“未曝光”的具体合同是：A、B4、PG3三份完整文件、源码、优化步骤、选择方法和风险门先形成不可变freeze；之后一次产生128-bit seed，先封存seed receipt，再调用生成器一次得到16IID+16OOD。没有事前算seed、看public、重新抽seed或因图太大更换world。候选选择与未来seed之间必须有可核字节顺序，不能只有文字声称先后。

历史排重至少覆盖原TRAIN_PUBLICS、两份fit53历史IID/OOD、早期fresh-law的2个world、prior fresh32、已经曝光的当前new32。完整清单见 EXPOSURE_INVENTORY.json。原模型的其他validation/public若未在这些文件中覆盖，必须在生成前补入其既有原字节并封存完整known-signature集合；本包尚不能用“seed不同”证明所有旧数据均无交集。新增inventory属于生成前admission，不按未来结果修改；无法确认完整性时只能写“相对于已列历史排重”，不得声称无条件全历史无曝光。

## 5. 留出验收与冻结顺序

新holdout固定三臂 A/B4/PG3；如果PG3=A alias，可复用A结果并明确未产生第二独立模型。所有32世界、两law、全部三臂都保留，任何旧negative不删除。

每臂只一次完整原Actor每state预测；后用同世界的原图计算normalized primary value、occupancy和原Bernoulli risk。固定占用/风险脚本继续保存 fee roundoff eta 与 terminal reward roundoff correction，不能把 primary value 当风险分布均值直接替换。四组的risk必须先混合各16根的完整分布再算CVaR/ES0。

对B4与PG3分别按开发同五门报告 holdout replication。两者直接比较也给完整 paired32世界×2law的差；两个law是同world的相关测量，不能当64独立样本。只给预注册有限cohort结果与符号/效应，不在结果出来后选择统计检验、显著性阈值或宣传总体胜率。root可在生成前另审统计方案；本版本不宣称population significance。

若某臂未通过，保留失败，不能修bias、改risk门、追加seed或把PG3改成另一个训练checkpoint。这个新holdout一旦查看即成为新的已曝光数据，不再用于随后Belief分支的最终留出。

预算是实质上限而非时长任务：开发训练/scout一子进程1CPU/1GiB、CPU180/accept210/alarm225/owner240秒；候选物理验收沿原1CPU/2GiB、CPU300/accept330/alarm345/owner360秒。未来留出1CPU/1GiB、CPU350/355hard、science350、child360、outer600秒；最多32世界/64lawgraphs/64,000states、192,000原Actor预测、192 value/occupancy/risk pass。源限定每state风险atoms1458、每policy-world250000、总mixture terms16000000；超界保留失败，不截断不采样。

当前仅完成科学处方与核心源码。实际owner、完整 source closure 的materialized路径、梯度tiny资格、训练/holdout请求以及PG3最终identity仍待下一次冻结。没有实际可执行调度请求；任何工具执行都不会由本文件自动触发。
