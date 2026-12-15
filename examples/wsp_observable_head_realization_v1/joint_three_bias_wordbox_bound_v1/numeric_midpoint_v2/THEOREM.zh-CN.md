# 数值宽度与 dyadic 中点分支 v2

这是第一次真实 B&B 之前的独立顺序提案；design_v1 及其已通过24资格保持原样，fresh12 与全部候选不变。本提案不执行 B&B，不读取任何 score、H 或真实图，也不从未做的实验选择参数。

## 为什么键宽度会浪费首批节点

有序 binary64 key 能证明有限互斥覆盖，但 key 距离不是实数距离。跨零的小区间含有巨量指数/次正规词；它可能在 key 尺度上宽于数值更宽的另一 bias 区间。因此以最大 key 差优先，并在 key 中点切分，会把有限31次 split 大量用于指数词分布，而不是 score 的数值变化。本提案只改善顺序，不保证每次都得到更小的 Bellman upper。

## 完整分割规则

1. 对每个非单词轴，精确计算 width_j=value(hi_j)−value(lo_j)。
2. 取最大实数宽度；相同取较小轴索引。三条轴都是同一 Q-score bias 单位，不做没有来源的额外缩放。
3. 若宽度>0，计算精确有理 m=(value(lo)+value(hi))/2。以整数二分找到最大的有限 key k，使 value(k)≤m；cut=k。
4. 若所有非单词轴宽度均为0，唯一可能是 −0/+0 两词。取最早轴并令 cut=lo。
5. 左子盒为[lo,cut]，右子盒为[cut+1,hi]，其他轴原样保留。

宽度正时有 value(lo)<m<value(hi)，故 lo≤cut<hi。若 m=0，cut包含+0，所以两个零词都落左子盒而没有丢失；之后零词对仍可独立切开。相邻可表示数的 dyadic 中点未必可表示，但按有序词floor切分仍合法。最大正/负有限值的中点用Fraction计算，不经过F64，不会在求和时溢出。

## 覆盖、终止与上界语义

两个孩子非空、互斥、并集恰为父盒。任一孩子的整数宽度和严格小于父盒；因此无限预算下仍在有限网格终止。数值宽度不替代存储词身份，±0均保留，NaN/Inf仍由原wordbox拒绝。

原bound_certificate.verify_partition接受任何满足完整整数分割的合法axis/cut，所以无需改动既有上界/覆盖验证代码。新selector不会改possible-action规则、原图、root权重、incumbent风险门或Bellman递推。未完成子盒继续继承父上界，预算停止时仍报告完整frontier gap。若实现误差区间在singleton仍不确定，也不能宣称原Actor最优。

主队列依旧优先最大已证明upper，再按固定node id；只是每个被选节点内部的分轴与cut规则改变。每split最多64次key比较，源级decoder上界154次，31split最多4774次，可显式预留8192。未来31 upper batch/1984 oracle DP等原科学预算保持，不将新解码操作混称0工作。

本版没有采用依赖真实动作阈值的cut。那需要额外的完整score/实现外包身份与确定排序方案，应另行封存，不能在实际B&B中临时观察收益后换规则。

## 资格和接线

numeric_midpoint_branch.py仅新增一个函数，不覆盖wordbox.py。qualify_midpoint.py提供12个固定synthetic检查：正常正/负、跨零、signed-zero pair、正/负邻接、次正规、normal边界、最大有限值、key-width反例、轴tie和原coverage verifier集成/单词拒绝。预计11成功split+1拒绝，共12case，0DP；所有decoder入口上限4096。源码尚未AST或执行，旧24资格不冒充这12个新检查。

未来执行请求须显式绑定STRATEGY_ID与此source seal；不能悄悄在v1请求下换selector。root可用已有10/11CPU、256MiB、20wall的纯资格owner单次执行，保留stdout和owner原文。没有新科学GO。
