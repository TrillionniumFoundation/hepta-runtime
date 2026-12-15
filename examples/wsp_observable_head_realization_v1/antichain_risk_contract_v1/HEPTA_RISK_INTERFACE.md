# 与现有 Hepta 风险原件的接口边界

根端完整读取现有 risk.py，Git blob a2b0573acf55cbac3ed56c1624d1a63017381300，6,476 B。它内部计算每个状态的完整有限分布，最后只返回根分布、全状态指标与分布 SHA；原全状态原子表没有随返回值全部保留。因此只拿现有每态 CVaR、均值和 hash，通常不能还原逐态完整收益分布，也不能直接验全阈值 LPM。

另一个关键边界是目标语义：现有风险分布使用精确存储 posterior 的 Bernoulli 终端奖励减最终 charges，而主目标使用存储 terminal_rewards 与逐边 stored_fee。原源码明确检查：

risk mean(s) = primary V(s) + eta(s) + terminal_reward_roundoff(s) − current_charge(s)。

eta 和终端舍入修正受策略影响，不能把两种均值默认为同一数值对象。THEOREM 的统一收益模型数学结论保持成立；应用到现有 Hepta 双指标合同，应交集检查：

- 原 primary Adv_A(s,a)≥0 的 mean-safe 条件；
- 针对冻结 posterior/charge 风险分布的全部 LPM 条件。

两项都满足才继承原全状态主价值保护及尾部风险保护。对共同 C 的动作集合取所有成员和固定 law 的交集，再用原 primary 占用加权优势构造期望上界；不要把风险均值增益代入主价值。

T=tick5 的特殊机会需再核：如果原图严格证明每个 continuation 子节点已在终端层且 A 后续不再 continuation，就可从原子节点 posterior、charges、A 动作和原边概率做一次局部有限分布重建。这个方向可能避免重新跑全图风险DP，但仍是新的已冻结分布计算，需要独立计数和预算；本次仅源审，没有执行。若有任何非终端子节点，不能以该假设跳过后续分布。

当前已发布的精确反例仍只用于证明合同，不是Hepta风险结果。共用原输入的开发集研究不恢复未触碰holdout资格。

