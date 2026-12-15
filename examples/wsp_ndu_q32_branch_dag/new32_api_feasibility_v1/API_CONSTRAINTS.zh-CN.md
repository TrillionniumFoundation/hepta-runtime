# 新32日程 A / LP / PG 的原生固定策略求值：现有接口适配约束

本件是源码及已保存公开摘要审查，不是新实验协议，不授权调度。读取了既有 Q32 DAG API/contract、旧20调用适配器及32份公开 world 摘要；没有读取私有图、checkpoint、NPZ，没有导入被审模块，没有执行 DP、模型、solver、native 或构建。

## 1. 现有规模能容纳，不能直接重放旧适配器

原32份公开摘要逐字身份均已对照原归档 MANIFEST（36,040 B，SHA 037d94152cc565aab52d2a63f8ab8df46555c4a8089bebd6213f6ac616e60a30）。统计共15,066状态；最大世界 iid_09 为918状态、732条继续动作、1,058条边。STOP及两submit始终合法，所以全合法动作总数为3n+continuation_rows，最大3,486。这些上界均在原核 n≤1,024、A≤4,096、E≤8,192 之内。learned/independent 的摘要结构计数一致。这是原公开计数的检查，尚未重新检查每条私有边或mask。

A/LP/PG ×32世界×2固定law =192次单图调用，返回90,396个状态值；LP/PG对A逐状态配对共有60,264项。每世界都可以保留全部合法动作行，仅将固定策略所选行设legal=1，其余设0；不需要删不可达状态、分块、重建编译器或提高ABI上限。新执行前仍须在所有packet构建结束后，逐图验证完整计数、每动作≤64边、每状态≤16动作和所有successor严格增序。公开总数不能替代完整预验证。

旧 fit53_adapter_v1 的 retained.py/load、encode.py/MODES、measure.py/aggregate 明确固定旧2世界、4臂+RELAXED_MAX和20报告，且绑定旧WSP30/Q26/四臂归档，故不能只改循环次数后宣称它原合同覆盖新32。需新薄适配入口复用已冻 api.py/contract.py 与量化原语，显式绑定新原件集合和A/LP/PG；无须新增运输框架。192固定policy不包含relaxed max，也不证明共同权重最优。

## 2. 原生ABI的确切责任

api.py/NativeQ32DAG.evaluate(Graph) 将已验证Graph编码为 little-endian NDB1：48字节header；state为<Q Q Q q>共32字节，action同样32字节，edge为<Q Q>共16字节。输入最大294,960 B，输出24+16n≤16,408 B。输出含n/A/E及每状态signed value_raw、flattened action-row。真实共享库SHA须仍绑定318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5及入口wspndu_q32dag_f10，并引用已完成78-call资格，不能重做资格冒充本次数据验证。

该API明确要求Python int而非bool/隐式numpy整数；所有state/action/edge为冻结tuple；非terminal须有至少一个合法动作且reserved terminal word为0。terminal必须无动作。固定策略可以沿旧适配器方式把所有源状态编码为非terminal，其中STOP/submit是零边的合法动作；终止回报仍来自存储环境reward，不来自Q/logit。mask不会绕过其他行的验证。API返回的choice是全局flattened row，不是0..5源action id；必须保存外部映射且与实际冻结动作逐字对照。整数first-legal-row tie保证只涉及整数核；不能据此推断实数argmax或新的F64策略。

api.py会分离输入/输出缓冲区、核输入不变、检查status等于输出长度及元数据/值域/动作合法；ABI拒绝alias和不合法extent。它不会推断图来源、law、目标、奖励或policy身份，也不生成误差证书。这些属于新适配层的合同。

## 3. 已有量化原语与必须重新绑定的语义

原encode.py先以原精确归一化概率折叠费用：b_i=r_i−Σ p_ij fee_ij；随后统一缩放c=1/4，reward_word=round_even(S c b_i)，S=2^32。继续行的概率用largest-remainder量化，原边序打破余数tie，保持Σweight=S。保留重复child和零权边，不能先合并后沿用旧逐边rounding计数。费用必须以原p折叠；以量化q再折叠费用会改变误差对象。

原kernel只收非负系数且每行动质量≤1，不能把原始浮点概率和大于1的raw图直接塞入；normalized图和literal raw-word图是不同对象。原finite_value.values的继续值是Σp(V_child−fee)，terminal为实际terminal_rewards，STOP0；First-Passage/Reset已经体现在原有后继和state，不可新造zero-reset reward或跳过等待费用。费用恒等式F(fee)=F(child charges)−F(parent charges)+eta的eta仍须保留。

旧95/S原单位半径来自更强的fit53条件：tick 0..6、每步tick+1、继续行≤3边、fee≤1/4、terminal |r|≤1、全策略原值界以及固定c=1/4。新32公开摘要只证明topological计数和eta/mass摘要，不含逐边fee最大值与边数上界。因此不能仅因同模型family就重用95/S。新计划须由已保留图和V验证这些条件，或使用根另行证明的retained-V残差包络；本件没有计算任何新残差或误差半径。

## 4. retained-V证书所需字段与不额外DP的接口

每个(world,law,arm)必须同时绑定：原public/state顺序/mask/图hash；相同A父本；冻结LP/PG物理canonical与实际完整forward动作hash；同一law的全部原normalized V字符串及其exact_vector_sha256。新LP/PG private/{world}/{law}_CANDIDATE_VALUES_RISK.json中的normalized_values，原A private/{world}/{law}_VALUES.json中的values.normalized.A，原INPUTS中raw图，必须从各自原MANIFEST按成员SHA接线。新归档只有LP/PG原件，A与原图仍需要旧32原档；不能拿已公开root值替代全状态V，也不能用另一个law的V。

供根推导接口对齐：u_i=c V_i；量化行q_ij=weight/S、b'_i=reward_word/S。可从已存V做单行残差δ_i=b'_i+Σq_ij u_j−u_i，另记原始图Bellman残差以及row word/概率误差。这个单行算术是新的证书检查成本，必须另记，不能称0 arithmetic；它不需要重算V。原生每条乘积额外误差≤1/(2S)，重复边各自计数。若原tick严格+1，按tick收集的残差上界可形成有限层误差和；若改用逆拓扑E递推，应明确属于误差传播而非声称完全没有递推。原核全局E/2 bound仅连接“同一量化packet的理想值”与整数输出，不能独自覆盖输入量化或真实law偏差。

192次执行后，各状态区间必须在相同原单位与原A值比较；候选占据不能替代全部source states。与A相等但区间跨0时仍为UNRESOLVED；可另列已存exact delta=0，但不能称native零差证书。若后来用结构相等消解，须用量化前的原理性概率与折叠reward，而不能比较rounded packet。三臂固定policy结果只认证这64条存储law轨迹的有限值，不推真实未知law、总体泛化、CVaR或自动adoption。

## 5. 尚待关闭项

1. 原归档完整恢复与逐成员SHA：旧A/INPUTS归档由qvi恢复，新LP/PG两个tar.xz由本代理恢复；不可用缺成员代算。
2. 新薄adapter的law/state/action/V身份与范围验证，绑定实际v3源中已经修正的raw schema，不复用本地过时v2的三键断言。
3. 新量化误差/残差合同与完整192-call一次预算经根审冻结；本件不给GO、不运行。
4. 实际库、资格receipt及编译身份逐字绑定，不重建。当前公开source证明不替代真实库读回。

来源固定于runtime commit d44203fde01204bad3f7db15653630e21a967f1a，详细源码Git blob/SHA及32份公开摘要身份见同包JSON。本报告可作为准备依据；没有新增任何科学结果。
