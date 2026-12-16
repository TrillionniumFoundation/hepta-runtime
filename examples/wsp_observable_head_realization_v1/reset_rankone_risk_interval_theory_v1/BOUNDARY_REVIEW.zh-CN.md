# Captured-prefix 31-batch 的补充静态核对

本核对只读既有源码和不可变元数据，不运行测试、图 DP、模型、H 或原生核，不修改冻结文件。核心重取来源、逐字一致性和直接 Git blob 单列 CORE_REUSE_RECEIPT.json。“通过”是给定前提下的数学 / 源级结论，不是独立重复本次实际运算。

## 归一化与费用保持同一个旧目标

value_core.prepare_law 恰要求原 raw 的四个键：posterior、terminal_rewards、edges、probability_sum_error_max。每个合法继续动作的全部边均保留，概率逐存储 binary64 词转为 Fraction 后除以行的精确总和。零概率边不删，负终端奖励不截断，边费用同样逐词解释。

prepare.py 对继续动作建立 r(s,a)=-Σp_e fee_e，因此 r+ΣpV 与旧 Σp(V_child-fee) 完全相同，没有把累计 charge 再扣一遍。STOP 还检查 terminal reward=0；两个提交动作无后继。所有边同时要求 child>s 且 tick_child=tick_s+1，故确为有限 DAG。

这是 normalized 原 law 目标。raw 未重归一化目标、未知 law、legacy posterior-minus-charges 风险变量均未被替换成 primary。源图通过原 manifest、状态顺序、公有字段和 mask 绑定；历史 head-free 上界作为已审 authority 继承，其原 DP 不重跑。

## 任意盒内共同偏置不会从 possible set 消失

t 是原第二 MatMult 实际 pre-bias 词，绝非 q-b。固定 t 的正确 RNE 加法在数值序上单调。端点 RNE 给出动作分数闭区间。若 a 在盒内某共同三词 first-max，则其分数对更早合法 b 严格大于、对更晚合法 b 不小于。因此必要条件为 hi_a>lo_b（b<a）和 hi_a≥lo_b（b>a）；possible_actions 正是此方向。

它可能多包含没有共同三词同时实现的逐态动作，这只放宽上界。状态间共同参数 / 观测一致性没有被声称已实现。STOP / submit 也参加比较。

key 域分别由 exact parent value±1/16 得到，是每坐标闭盒，不是 L2 半径，也不是无界整轴。两个 signed zero 都保留，动作比较视其数值相同；NaN / infinities 拒绝。分数加法若溢出则失败并保留旧覆盖，不冒称新有效界。

## 覆盖、上界与 singleton

固定 law 的递推 W_s=max_a[r_sa+ΣP_sas'W_s'] 放松共同参数。反向归纳给任意盒内共同策略 V^π_s≤W_s。全部 Bellman 不等式证明上界；每态最大项等号证明该放松最优。另一函数只代入现成向量，无第二 DP。64 根等权均值仍是上界；oracle 动作不是可部署权重。

numeric-midpoint 按数值最宽轴的 exact dyadic 中点取有序词 floor cut，保证 lo≤cut<hi。两个子盒 [lo,cut]、[cut+1,hi] 完整互斥；±0 特例仍拆成两词。verify_partition 检查唯一、无环、无丢失、无断连并重建覆盖。未计算孩子继承父界，仅完整 upper≤固定 lower 才剪枝。因此 frontier 最大 upper 减固定 lower 是有效保守 gap。

singleton 每态动作唯一，其 oracle primary 值等于该 captured-prefix 三词策略的 primary 值。但本次不把它输出成候选、不测风险、不提高下界。固定 lower 与最大 upper 仍有差时，必须报告 open gap；不能偷偷接纳未有风险证据的点。

覆盖只在全64 DP、代入 / 分区检查完成、fsync 后仍符合截止时提交。部分批次、晚到持久化和异常都不能收紧旧界。最后已提交快照有效，不等于失败时保证能写 COMPLETE / FAILURE。

即使 upper==lower，结论也仅属于绑定的 captured-prefix 有限盒 primary；不扩成原 Actor 整盒不变、整个网络最优或全域 BLAS 等价。当前源未发现上述范围混用。

## 实际结果的解释

根节点随后报告唯一作业 H1a27cbc4bb3-10ced-1ef87 完整结束：1984 DP、934092 状态、31 committed、63 节点、32 frontier；本审阅者没有重算这些原件。报告的 L≈0.191423864855176317 不变，U 从约0.307590032460391469 收紧至约0.260612990432373280，剩余 gap≈0.069189125577196962。这里只引用根报告，完整实际原件独审另行保留。

这表示未排除的 primary 潜力上限下降，没有新增模型收益、实际新候选或风险改善。数学上是在同一目标和同一候选下界上缩小可证明范围。当前未闭合，不能称已到全局最优。

下一次科学预算不应仅把31改成更大数。先从已存各叶上界、可能动作数量、重复 / 相同根界和 relaxation witness 做非 DP 证据分析，判别瓶颈是未细分区域还是跨状态参数一致性松弛。若证据支持，再单独封存基于动作阈值或主导 gap 的确定性分支顺序；保留现有运行不改，不据此向 fresh12 加候选。

## 来源

当前 manifest313c5d9cbc7434c88fdc7d5460ec2fc559675305；原核心 part ef884aa82e0d58cc4aa0e6ff12113b055e61e607；中点 carrier9712c2c067a5b512a4e262f2fc3c44cb0ef4a04a；归一化源码 c99cd6a5d5c6e4efb3984fbb828cc1cbdef9cb7f。点对齐完整原件 private commit2090d8f5baccf1725ee633d2d992f0ee2aa205ef、blobbe9752b426afc15518a57cb773c615113ef9e985。
