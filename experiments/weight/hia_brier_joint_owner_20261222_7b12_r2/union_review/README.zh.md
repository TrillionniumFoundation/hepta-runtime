# union-r2 数值合同审阅补充

本补充不改原r2的22项发布文件。helper仅修复六动作F64解码器的概率原像；0模型前向、0梯度、0确认读取。新规划应采用独立revision，不能用旧运行回执认证修改后的源。

## 已确认反例与修复

p0=.01，固定分数[0,.98,-1,-1]，六动作均合法，q∈[0,1]。实际F64计算1−2p0==.98，first-legal选动作1，恒等修改安全。解析实数action_interval下界(1−Fraction(.98))/2却比Fraction(.01)大5/576460752303423488，因而与Brier singleton{p0}相交为空。先解析过滤、再向内修端点无法恢复这个被删掉的合法点。

因此，原128组合只对已经构造的保守分支完整，不能据此证明整个实际F64安全集合无解或全局最优。此反例不声称原466个状态必然触发相同遗漏。

action_preimage(fixed,legal,target)利用实际浮点分数比较的单调方向，在[0,1]的F64位序域寻找每条约束的端点。返回可表示概率的闭端区间或None。新规划可先求此动作原像，再与精确Brier区间相交，保留sigmoid逆像和真实producer验证。

反例返回[.009999999999999981,.99]，恢复p0=.01恒等解。75个动作域、995个成员/端点邻点检查通过。作业1a2a0b9c1cf-d253-e7c6的权威状态为succeeded、exit0、输出完整且持久。完整回执为UNION_REVIEW_ARITHMETIC_RESULT.json。

## 其他审阅结论

原目标保持mean绝对teacher-logit误差+1e-6 mean绝对参数变化，没有hinge；mutable为144–191及195，147保护词逐位比较，实际box±1/16用Fraction核验。源码只读取development约束/数值系统、parent body和自身文件，没有读取确认集，并明确此前确认结果已知。

原约束行没有固定Q或parent_action。原r2补算ROG固定Q，与归档parent概率组成混合参考；该结果不能称完整归档策略通过。应分别报告混合参考、同producer参考和完整Actor。可以只读封存development forwards取得原Q，无需重跑模型。

作者已修正初版算术资格“每个F64概率都能被sigmoid精确产生”的错误假设，保留失败日志并显式处理不可达singleton。位序逆像的邻点检查不构成通用libm单调性证明。

有限精度linprog success、exact-affine-union通过、保存feature通过均不是完整Actor证书。本helper也不消除GEMV舍入，不证明共享49参数全局最优或NDU改善。真实参数保护、box、完整Actor数值路径与全局质量门仍须单独验证；没有自动采用候选。

被审阅原件SHA-256：run_union_r2.py 885a5a5d32e817b5aa7311ef2e83471635ef146237856b384f760d45cca86f40；r2_contract.py 2c98583fd2a3b2423664b948c6efa495df127181be5732e659b138484d856d8a；belief_intervals.py d508643e20be33c4650f199d58aa5cfe4ca147481ea1fbd7bb816ea8fdfce4f6。
