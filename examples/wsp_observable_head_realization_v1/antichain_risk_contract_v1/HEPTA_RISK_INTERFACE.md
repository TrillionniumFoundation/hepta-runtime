# 与现有 Hepta 风险原件的接口边界

根端完整读取现有 risk.py，Git blob a2b0573acf55cbac3ed56c1624d1a63017381300，6,476 B。它内部计算每个状态的完整有限分布，最后只返回根分布、全状态指标与分布 SHA；原全状态原子表没有随返回值全部保留。因此只拿现有每态 CVaR、均值和 hash，通常不能还原逐态完整收益分布，也不能直接验全阈值 LPM。

另一个关键边界是目标语义：现有风险分布使用精确存储 posterior 的 Bernoulli 终端奖励减最终 charges，而主目标使用存储 terminal_rewards 与逐边 stored_fee。原源码明确检查：

risk mean(s) = primary V(s) + eta(s) + terminal_reward_roundoff(s) − current_charge(s)。

eta 和终端舍入修正受策略影响，不能把两种均值默认为同一数值对象。THEOREM 的统一收益模型数学结论保持成立；应用到现有 Hepta 双指标合同，应交集检查：

- 原 primary Adv_A(s,a)≥0 的 mean-safe 条件；
- 针对冻结 posterior/charge 风险分布的全部 LPM 条件。

两项都满足才继承原全状态主价值保护及尾部风险保护。对共同 C 的动作集合取所有成员和固定 law 的交集，再用原 primary 占用加权优势构造期望上界；不要把风险均值增益代入主价值。

独立源审已确认 T=tick5 的一跳结构：continuation 1/2/3 均使 tick 加1，REPAIR 不重置 tick，非terminal的 tick6 合法动作恰为 {0,4,5}。原原状态与原 A 标签仍需在实际数组层核验；本次源审没有扫描实际边、重建风险分布或重跑 DP。

在这些输入门通过后，可按原 finite.outgoing 归一化边概率，混合 child 原 A 的终端分布：STOP 在 −charges 处；SUBMIT0/1 用精确存储 posterior 的 Bernoulli ±1 再减最终 charges。continuation 在这个 secondary 绝对费用目标里只混合这些原子，不能再次减 stored_fee。每个 continuation 最多3个分支，每个 child 终端最多2个原子，所以最多6个合并前原子，与原动作比较最多12个支持断点。

Primary 仍单独使用存储 terminal_rewards 与 stored_fee。局部 LPM 与原 primary Adv_A≥0 求交，再施加 THEOREM 中 C/T 边界约束；方差、负收益概率等旧指标需另验。该局部证书可以保护所有起点的下尾风险，但不会自动产生新根 CVaR 的精确数值。新的分布计算应另行冻结范围和预算，当前未执行。

当前已发布的精确反例仍只用于证明合同，不是Hepta风险结果。共用原输入的开发集研究不恢复未触碰holdout资格。

