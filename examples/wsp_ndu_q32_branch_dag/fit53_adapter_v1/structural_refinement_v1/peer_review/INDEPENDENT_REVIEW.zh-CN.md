# 原图结构相等细化：独立静态审查

## 结论与审查范围

结论为 **PASS：在已绑定来源的同一有限、归一化、固定 law 原图上，结构标记足以证明两条既定策略的理想实数期望价值完全相等。** 没有发现把 rounded packet 或整数输出相等误当作原始价值相等的实现缺陷。它可以合法消解零差比较的量化 UNRESOLVED，且没有修改原算术区间或把已有损失改成通过。

本次只读取发布提交 d44203fde01204bad3f7db15653630e21a967f1a 下的源码、计划和实际公开收据，并核对字节身份。未执行 audit.py、布尔归纳、Bellman 递推、native、模型、solver，未解码实际私有图/包/相等标记，也未改任何旧源码或 ref。审阅者曾编写原适配器，此次审查对象是根新编写的 structural refinement；这不是另一次独立数值复现。

审查主源为 [audit.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/fit53_adapter_v1/structural_refinement_v1/audit.py)，blob aab53c1d61cd38b594d469b4c25c0a36b1413e90，14900 B，SHA256 d1ebe64b833ebe53522c6f617e39245c783ebd2a9edfa5f1c2571533b05e79ec。

## 精确定理

设同一个有限 DAG 的状态按 i=0,...,n-1 排列，所有后继 j>i。固定一个 law。策略 pi 在状态 i 选择一条合法行，原始存储数经精确 Fraction 提升并归一化后，行包含奖励 r_i、边概率 p_e、边费用 f_e 和后继 child(e)。终端行边集为空。这里的“原始”指 Q32 量化之前的已存储归一化图，不指未知真实环境或无限精度 CTMC 参数。

理想实数策略价值满足

V_i^pi = r_i^pi + sum_e p_e^pi (V_child(e)^pi - f_e^pi)。

定义原始行的精确折叠常数和聚合系数：

b_i^pi = r_i^pi - sum_e p_e^pi f_e^pi，

P_ij^pi = sum_{e: child(e)=j} p_e^pi。

定义签名 Sigma_i^pi 为 b_i^pi 和按 child 排序、去掉零系数的所有 (j,P_ij^pi)。重复 child 在这一步用精确有理数求和。

对两条既定策略 pi、sigma，逆拓扑定义 E_i：

E_i 成立，当且仅当两条当前行的签名完全相同，并且每个非零聚合系数对应的 child j 都满足 E_j。

**定理：E_i 蕴含 V_i^pi=V_i^sigma。**

证明：终端行没有后继，签名相同即奖励相同。对非终端行，假定所有被使用的后继结论成立。相同签名给出相同 b 与 P，因此

V_i^pi - V_i^sigma
= b_i^pi - b_i^sigma + sum_j P_ij (V_j^pi - V_j^sigma)
= 0。

由于所有 child>i，逆向归纳覆盖全部状态，无收敛、误差容忍度或 solver 假设。非负与归一化是本任务的模型契约；这个有限线性代数结论本身不依赖单位行质量，但本 verifier 明确拒绝非空非单位质量行，不能据此自动扩展其当前认证范围。

固定同一 DAG 和 law，在每个状态上 E 也确实是策略间的等价关系：自反性、对称性可逐层归纳；传递性来自三条策略共享同一签名/支持，及后继关系的归纳传递性。它是价值相等的充分条件，不是所有数值价值相等的完备判定。

## 代码是否真正检查原始系数

prepare_quant 的签名来源是：

- source_reward_exact 经 frac 读取；
- original_normalized_probability_exact 经 frac 读取；
- original_fee_exact 经 frac 读取；
- collapse = r - sum(p*fee)；
- coeff[child] += p；
- signature = (collapse, sorted nonzero coeff)。

stored_reward_raw、stored_weight_raw 只用于独立量化校验和 packet 接线检查，不进入 signature。整数 values 也不进入 E 的逆向归纳。

随后程序从固定 policy packet 中确认每个状态仅有一条启用行，以该行的原始 signature 比较；它检查完整 framing、原 row ordinal、后继顺序、原动作 ID、输出所选行及公开哈希。相等判定的核心为签名完全相等并且所有正支持后继标记为真。旧缓存价值相等仅作为额外一致性检查，不是 E 的定义，因此不存在“先假设缓存相等，再把它包装成结构证明”的循环。

原生产者 [encode.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/fit53_adapter_v1/encode.py)（blob e64baeb580c1322b47ac411ce1bc78d62edb8a3e，SHA5a34f71bc3364c59c913f562f888fda14d3ff2c441001c9965134362e88fd5b9）确实在量化前把 r、p、fee 写入 witness，并在折叠费用时使用原始 p，而不是舍入后的 w/2^32。

其上游 [retained.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/fit53_adapter_v1/retained.py)（blob81e58d41cb3555462761045b6b7098c736cc4bd3，SHAf6ed1394506202051a94a5ad03c4662c2fcaef67318c6e8c31c9c68ed641c607）验证了 whole archive、原状态/动作顺序、原始浮点词到精确归一化概率的对应，以及归一化图的完整 known hash。

本次 refinement 不再解码原 GRAPH；它依赖已经冻结并验证的上述生产链。当前 audit 对 witness 的 graph_sha256 做的是与旧报告的身份交叉绑定，未重新从 witness 全行构造原图摘要。因此这是有明确来源前提的证明，不应宣传成“不信任原生产者、从原始图独立重建的全新验证器”。这一限制已在实际 RESULT/报告写明，当前来源边界成立，不构成本次阻断。

## 必须保留的边界与纸面反例

| 边界 | 正确结论 |
| --- | --- |
| 重复 child | 应合并原始精确概率，再比较同一 child 的总系数。即使边拆分方式不同，原始期望算子也可相等。 |
| 原始零概率边 | 不影响理想价值，去掉其聚合零项正确；不需证明零权重 child 的策略相等。 |
| 不同动作 ID | 动作名不同不妨碍期望行算子相等。认证的是价值，不是动作、内部电路或完整轨迹行为相同。 |
| 不同终端动作 | 只要条件期望奖励相等，空后继行可以相等；这不证明终端回报分布相同。 |
| terminal 与 continuation | 当前非空 continuation 行质量1、系数非负，所以签名有正支持，不会与空终端行混同。 |
| 非归一化概率 | 当前代码拒绝直接输入非单位行质量。已归一化值相等不自动推出 literal raw-word 值相等。 |
| reward/fee 折叠 | b=r-sum(p*fee) 与 P 保留的是期望 Bellman 算子，不保留费用的逐路径分布或奖励/费用各自的分解。 |
| 浮点或 Q32 结果 | 原始理想值相等，不必推出不同边拆分下的逐乘积舍入结果或 binary64 运算顺序相同。 |
| 不同后继但同值 | 本方法可能保留 UNRESOLVED；不同 child ID 的签名不相等，即使其数值价值碰巧相同。 |
| 跨 law / 新日程 / 新权重 | 本次在四个固定 world-law group 内分别证明，不能推广到其它图、隐含 law 切换或新的共享权重可实现性。 |

以下例子只是代数说明，未执行实验：

1. **量化相同而原值不同。** 令 S=2^32，两个终端奖励为0和1/S。按本适配器 scale1/4 编码后，都舍入成整数0，但理想值不同。signature 仍分别为0和1/S，所以当前代码不会错误认等。比较整数输出或舍入后的单行算子就不够。

2. **原值相同而 native 结果可不同。** 父行一条概率1的边，与两条指向同一 child、概率各1/2的边，其原始聚合系数均为1。若 child 整数值为1，单边乘积为1；两个相同半单位乘积各舍入成同一整数 k，总和为2k，不等于1。这说明保留边顺序的 native 回放可以不同，但精确原始行仍相等。当前算法在结构层聚合原始 p，没有把聚合后的行重新送 native 或修改旧回放。

3. **均值相等不代表风险相等。** STOP 奖励0，与 posterior=1/2 时提交的 ±1 公平回报，其条件均值同为0，终端 signature 相同；方差分别为0与1。本证明不能替代新风险分布核的方差/CVaR验证。

4. **归一化相等不代表 raw 相等。** 两个零费行分别有单边原始质量1和1+2^-52，归一化后都是概率1；若 child 值为1，raw-word 值仍相差2^-52。当前相等结论只针对签名中的归一化系数。

5. **充分但不完备。** 一个动作去 child j，另一个去 child k，二者概率1；即使两个终端的值恰好相同，child ID 不同仍使签名不同。失败标记不证明价值不同。

## 与原量化 gate 的组合

原 arithmetic gate 保持不变：candidate 区间下界不低于精确 baseline 值时认证 non-drop；上界严格低于 baseline 时认证 drop；其余 UNRESOLVED。

结构 E_i 为真给出独立的精确零差证明，因此可以把该状态提升为 non-drop。程序要求旧精确缓存相等且原 gate 不得为 drop；E_i 为假时完全保留旧分类。已有损失不会因本细化被擦除，也没有换容忍度。等价标记本身不提供严格正收益。

需要强调：CERTIFIED_NON_DROP 单独不等于严格正收益。本次实际表另外报告了反方向 A_vs_Q26 的31个 CERTIFIED_DROP，结合相同428个结构相等状态，才足以支持每个 IID law 中剩余31状态的严格正 Q26-A 差。

## 实际收据能支持什么

从发布的 RESULT 直接读取，Q26_vs_A 在 IID learned / IID independent 各有31原算术 non-drop、428结构精确相等；OOD两law各545结构相等。反方向 A_vs_Q26 在各IID law有31严格 drop。由此，原2008 state-law条目上为62严格正、1946精确零、0负。这个结论只闭合原保留集合的零差认证缺口，没有生成新收益，也不是新32日程的泛化结果。

实际收据报告：55文件读取、16固定policy input packets、16 native outputs、20压缩witness、8032区间包含检查、32布尔逆向归纳和16064 paired-state决策。次数与4组×4臂×2baseline的范围一致；没有新的数值 Bellman 价值递推。另4个 RELAXED_MAX native 结果不在本次结构认等范围内，不能借此关闭共同权重优化或全局上界 gap。

已核对发布文件的静态链接：

- PLAN：9757 B，SHA6d4d0a400b73235ae400f25900c8c5e1a1667f7f0a8fa913959e73d5a7c5f13c。
- RESULT：15806 B，SHA514501202519c4c3ffe611296a61c1391b59199040db295964900f317c5d9f90。
- MANIFEST：1029 B，SHA1a6821385880ac5fee5cd5bcada8ad87e290be18538d3f6e062e323ad519c71f。
- COMPLETE 的 result/manifest 身份、RESULT 的 source/plan 身份均与读回字节吻合。

本审阅未重新读取55个原始私有输入、未核算相等标记数组、未重跑32次归纳。实际 PASS 的执行证据仍是原已发布作业；本文件提供独立的源码逻辑、定理及范围审查。当前无需修改已执行源或重跑实验。
