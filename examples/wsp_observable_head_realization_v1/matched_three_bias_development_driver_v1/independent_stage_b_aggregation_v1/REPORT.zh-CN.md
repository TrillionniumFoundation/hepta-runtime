# PG3 Stage B 独立精确聚合审计

## 结论

**原两候选4、5均有较高平均收益，却均违反 IID 的下5% CVaR保护；依据原五门，两者都必须 REJECT_RETAIN_A。** 本次从完整根值和现成根风险分布重算，结论与原结果一致，并非只读取原report布尔值。

独立审计单次 PASS：9,309项检查，256份精确primary根输入（PG3的A/4/5各64，加B4候选64）、192份原根风险分布、756个原atom、12个policy/group混合。wall0.065810954s、CPU0.065127884s。0新模型、0DP、0候选、0solver、0native、0producer import、0holdout。

原PG3 B完整RESULTS：135178B，SHA256 92a483ee386560f69b01ebedc30696b4c0dc2c205c19640c3e751c06da0f3acd。原根风险gzip：14916B，b20919bfba5cb89255cd274127bf5230088dc13d8bc328c249d73507706a8cd3。源码先封存后一次运行；审计源码 Runtime blob 906118ee4cda22bcfbd06b802580c225af17e4e5，18034B/a23acc2f0eabb494328f9d3f13bb5aacdeb095d74ee3bfed69ba97c482754f14。输入pins blob854414bde6a5032056868088b838b3ec082ce622，3969B/23ef8f749d90c4bc27052ea9f49e7156e33a58f4ba5b59830c6966f667bfaff6。

## 精确重算结果

以下小数仅供阅读；RESULTS中的完整Fraction字符串是判定依据。4、5分别独立重算，并具有相同的64根值及下列聚合量。

| 量 | 原A | PG3候选4与5 |
|---|---:|---:|
| equal64 primary均值 | 0.15084984416714725 | 0.18426708032967953 |
| primary提升 | — | +0.033417236162532275 |
| 较A下降的个别root数 | — | 13/64 |
| 参考/实际动作失配（原执行报告） | — | 0 |

个别root下降不是本协议额外门，因此13个root损失不是拒绝理由。实际拒绝来自已冻结的组混合CVaR门。

| split/law | primary均值Δ | 下5% CVaR Δ | ES0 Δ |
|---|---:|---:|---:|
| IID independent | +0.01610112076447089 | **−0.028696979118574432** | −0.012832092296757842 |
| IID learned | +0.013712086314121276 | **−0.028912483726704182** | −0.011324229833983340 |
| OOD independent | +0.050124374507558835 | +0.025031416277353603 | −0.035184651398686530 |
| OOD learned | +0.053731363063978120 | +0.027219779680366034 | −0.037641762482115860 |

ES0越小越好，所以四组ES0改善；不能据此推断下5% CVaR也改善。每组风险先把16根完整分布等权混合，再求CVaR，不能把16个root CVaR取平均替代。审计同时重核原报告的“每root指标均值”描述列，确保二者未混淆。

独立算法按CDF首个达到alpha=1/20的atom确定tau，计算
CVaR=tau−E[(tau−X)+]/alpha，
再用边界atom部分质量的尾部积分式独立核等式。正质量、atom唯一、每root质量1、混合后质量1、完整756输入atom和12组atom计数均验证。

## 五门、来源与信任边界

四项数值质量门直接从保留数值重算：严格primary增益PASS，四组primary非降PASS，四组CVaR非降FAIL，四组ES0非增PASS。第1项完整证据门核验了原source seal/protocol、STARTED与OWNER同request/PID、owner成功且reaped、COMPLETE/MANIFEST/RESULTS哈希、全部原计数、前后profile与既有runtime相等、两候选artifact身份以及已报告三词support/精确范数。

完整forward各词门和原DP的正确性仍继承原source-bound执行；本审计没有重新算45198个predict，也没有解码完整candidate参数或重做64图递推。这个边界在machine-readable receipt单列，不把来源核验包装成第二次端到端模型复现。

原source：Runtime commit38bb4c4ecc87f81b50e7cc095a2ef24719c90215，
examples/wsp_observable_head_realization_v1/matched_three_bias_development_driver_v1/source_v1/{stage_b.py,matched_contract.py,actor.py,PROTOCOL_FROZEN.json}。
完整原seal319caf4597726a8e5ef0027d1d7bdb05c4a5c2b1946b1e55d02a2fe076b222f1；protocol65d30e8987fe6dd2719ab53d45b8068d042c032fb82932277ee6abcd41f40da8。

## “回滚”应如何表述

两候选保留在新artifact文件，原Stage B返回accepted_pool_ordinal=null、PG3_is_A_alias=true。重新用五门选择后同样得到null。这支持“拒绝两候选，按冻结协议保留A”。

它**不等于**此Stage B执行了对活跃生产checkpoint的逆编辑、恢复gzip或切换采用指针；原source根本未替换生产A。未来另外执行的HIA事务/逆编辑试验应有自己的源、真实调用和回执，不能算成本次审计的成果。

## 与B4、整轴直接编辑的公平比较

B4的同64根primary均值独立重算为0.1720113581591883，提升+0.02116151399204105，低于本次PG3候选的+0.033417236162532275。B4既有完整Actor与风险五门通过、另有192-native证书；这些尾险结论沿既有证据继承，本次没有重复B4风险分布审计。因此不能概括为“直接编辑的平均目标一定优于梯度”。正确说法是：**本次冻结的PG3训练处方找到更高均值但违反约定尾险；固定直接B4通过了相同尾险验收。**

| 工作 | 固定12点直接方案 | PG3处方 |
|---|---:|---:|
| 父本、32世界、两law、R∞ | 同A/同数据/同law/1/16 | 同左 |
| 搜索参数集合 | 三条单bias轴的12个事前点 | 三bias联合盒，两个温度各32步Adam |
| exact H乘积 | 2169504 | 2169504 |
| hard-reference候选DP | 768 | 768 |
| smooth目标查询/Adam更新 | 0/0 | 64/64 |
| soft value-gradient law passes | 0 | 4096 |
| soft value-gradient状态更新 | 0 | 1928448 |
| 完整实际predict | 45198 | 45198 |
| 实际候选value/risk passes | 128/128 | 128/128 |
| Stage A observed wall | 7.069805796s | 27.856604395s |
| Stage B observed wall | 9.546500546s | 11.255885560s |

两个方案在12个候选位置、参考选择后最多2个actual验证和五门上对齐；**不是相同搜索集合或相同算力预算**。所有额外梯度查询计入，时间只是这些原CPU执行的观察，不含共同历史H捕获、运输、审计、资格，也不是稳健硬件性能基准。

PG3优化两温度soft-policy的expected primary，最终部署候选是hard first-index argmax；存在soft-to-hard目标代理差异。训练目标没有CVaR/ES0罚项或约束，风险仅在Stage B筛选，所以本次IID尾部不通过不应解释为“所有梯度方法无法修复”。没有改写既有处方，也没有事后调整温度、步数、风险门或加候选。

完整三条轴扫描另有2938个reference区域、35188次增量值行更新、44474实际edge products和768旧点核对，reference maximum J=0.191423864855176、提升约+0.040574020688029。该结果只证明固定exact-H参考三轴并集的primary最大值；在本报告边界，入选两词的全Actor与风险验证属于另一项独立协议，实际结果未纳入本审计。不能拿参考上界当已接受checkpoint，不能把增量3.1558s与PG3全部训练+验证直接当公平总成本比，也不能声称三bias联合或风险约束整域最优。

所有结果仍限于已曝光的32个开发世界和两个固定law，主目标reward−fees与terminal-charge尾险保持分开；没有未知真实law或fresh holdout泛化结论。
