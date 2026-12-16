# 31-batch 静态核对与 Reset 风险有限区间定理

本包不改已运行 B&B 源，不含新科学执行。CORE_REUSE_RECEIPT 给出4个旧/新核心逐字身份及独立 Git 读回；BOUNDARY_REVIEW 复核 normalized target、完整词盒覆盖、singleton 与退出语义，并准确解释根报告的31批 gap 收紧没有新增模型收益。

RESET_RISK_THEOREM 给出完整有限时域概率多项式、CVaR分段、所有门的精确交集及无限时域反例。RESET_RISK_INTERFACE 是所需输入与证书形状，不是伪造已绑定的执行请求。

主要新边界：同一 reset 参数沿路径可出现多次时，CDF cell 内的 CVaR 通常为高次多项式；无内部 CDF crossing 仍可存在内部最差点。风险可行集合可不连通、端点可为代数数。期望的 rank-one resolvent 简式不能替代风险分布证明。

后续 B&B 应先读现存 frontier/case 证据，不机械加长。若两个盒在某 world 的 possible-action 向量逐字完全相同，同一源 graph 的已有上界值证书可复用；这降低 DP 成本但本身不保证缩小 gap。若 oracle witness 缺乏共同偏置可实现性，也只能排除该 witness，未排除所有 co-maximizers 前不能直接降低上界。若目标是新模型收益，应另冻有限候选与完整 Actor/risk 验收，不能用更多 bound-only 工作替代，也不能改当前 fresh12。
