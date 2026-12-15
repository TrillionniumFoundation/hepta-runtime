# 固定整轴参考提案的完整 Actor 验证

## 实际结论

原先选定的两个 READ bias 词均通过原五门，按原规则接受 proposal 1。实际结果来自完整原 Actor，不是仅用缓存 H49 的仿射得分替代。所有数据仍是已经曝光的 32 个开发世界、两条固定 law；这里没有 fresh holdout 或生产采用。

| 固定 proposal | READ bias binary64 | 实际 primary ΔJ | 实际减参考 ΔJ | 参考/实际动作差异 | 结论 |
|---|---|---:|---:|---:|---|
| 0 | bf83adbf316f892d | 0.039324570734718 | -0.001249449953311 | 1 | 五门通过 |
| 1 | bf8480383956717e | 0.040574020688029 | 0.000000000000000 | 1 | 五门通过；按冻结排序选中 |

A 的 equal64 primary J 约为 0.15084984416714725；proposal 1 的实际 J 约为 0.191423864855176。小数仅供阅读，完整 Fraction 决定所有比较。proposal 1 根目标与参考相等，不等于其所有状态的实际动作与参考一致。

## 原四组验收量

| Proposal | split/law | 主收益均值 Δ | 下 5% CVaR Δ | ES0 Δ |
|---|---|---:|---:|---:|
| 0 | iid/independent | 0.048511063062704 | 0.031620493146055 | -0.024484851715787 |
| 0 | iid/learned | 0.048443897096707 | 0.032101782866555 | -0.024560524075149 |
| 0 | ood/independent | 0.029759854962607 | 0.139586493104617 | -0.012616732816166 |
| 0 | ood/learned | 0.030583467816852 | 0.141023167979710 | -0.013507148239287 |
| 1 | iid/independent | 0.050956888161758 | 0.030062663062494 | -0.025987971504118 |
| 1 | iid/learned | 0.050995871810898 | 0.030518125570709 | -0.026129323180041 |
| 1 | ood/independent | 0.029759854962607 | 0.139586493104617 | -0.012616732816166 |
| 1 | ood/learned | 0.030583467816852 | 0.141023167979710 | -0.013507148239287 |

CVaR 越大越好，ES0 越小越好。每组先等权混合 16 根完整原风险分布，再求尾部指标。主目标仍为原 reward−edge fees；风险对象仍为 posterior Bernoulli payoff−terminal charges，两者没有合并成同一随机变量。原五门为完整证据、严格总体主收益增益、四组主均值非降、四组 CVaR 非降、四组 ES0 非增；未事后添加或移除逐根非降门。

## 实际执行与身份

一次 H 作业 1a27ae6211a-10ced-1e343，owner exit 0、reaped；实际科学 wall 11.292846851982176s，CPU 9.844260107s。45198 次完整 predict、128 次候选 value DP、128 次 risk DP、60264 次状态 value 更新；232 份来源角色合计 186582561 B。没有新增 H 捕获、训练、世界或 native 调用。

Source commit 5184a2b74c246303ac8f100f60e44f7503f4bf93；13 项资格后原请求/GO commit 531413980d646fa1c292486de508fa97836def68。RESULTS 116423 B / SHA256 2205f4973f15035c21d457689d67fefa1a67ee73dda529fb35d45957ea7bc017；COMPLETE 1409 B / e8d2b9c0af3bc35ac9c6a74cc4ba33156b657e9cb931de65928ce6e5e3e85e95；MANIFEST 22294 B / 693ccf4731a9fa679264bfaadbef703f421da8dba9b14de380c99d041b0d0f99。

两个完整 candidate gzip 和原 root-risk gzip 已逐字读回、全 SHA 校验，保存在 heptatrader private commit 34898df7517c61f7fe1fcdad724478099e334145 的 research/wsp_live_audit_20261213_5177/axis_union_actual_validation_v1。proposal 1 gzip 162368 B / cce00df90ac3363ba777d1c0cea4491c91a9d64ce0d64ae6bdf580f95e8e17c0；canonical 384439 B / 84686df0b9716ab436078484f54b2e5da7c273e9201e66574e1cf962f9763ee3。所有其余 checkpoint 内容均通过原支撑不变检查。没有覆盖 pocket4 的在用文件。

## 能证明与尚不能证明

前序 2938 区域扫描证明固定 exact-H 参考三条单 bias 轴并集的 primary 最大值；本次证明选定两点在原完整 Actor 的实际表现及原风险门通过。二者不能合并成整个 NumPy 浮点轴域的最优证明，也不能声称三 bias 联合域或风险约束域全局最优。

两处分叉来自实际/参考 first-index 行为，需要单独原件诊断；原结果没有隐藏这一差异，也没有为了对齐而移动 bias。严格独立根风险聚合复核与 native 事务/新 native 证书属于另有源码和回执的任务。B4 的已有 192-native 证书不适用于新 proposal 1。

本批选中点在开发集主均值上高于本轮 PG3 候选，但搜索域与查询数不同。这不证明直接编辑普遍比训练优越；原 PG3 优化 soft primary，未在优化器内加入尾险约束，其实际候选因 IID CVaR 下降被拒绝。必须保留原训练处方的失败和原计算成本。
