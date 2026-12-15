# B4 whole-trajectory law-mixture post-hoc v1

固定旧Stage B的A与ordinal4，独立分析每split等权16根在未知混合比例lambda∈[0,1]下的primary、ES0和lower5%-CVaR。不是新候选或holdout。

先运行新的8项合成资格，再单独绑定并执行一次ANALYZE。具体未执行命令在UNEXECUTED_ENTRY.json，完整只读原件位置在CONTEXT_TEMPLATE.json；ACTUAL_CONTEXT必须填入同源资格COMPLETE。源目录exact-set封存，不把结果写入源目录。

law_mixture.py只做概率前缀和有限断点。audit_mixture.py绑定原四件完整记录，核A/B4的128根及原8组endpoint指标，不读原模型／H／图，不调用DP／native／solver。原ordinal1只有JSON容器验证，没有Fraction评分。

THEOREM_AND_PLAN.zh-CN.md给出为什么端点不足、完整断点证明、严格与弱改善，以及未知真实law／rectangular切换的限制。所有新科学与资格当前NOT_RUN。
