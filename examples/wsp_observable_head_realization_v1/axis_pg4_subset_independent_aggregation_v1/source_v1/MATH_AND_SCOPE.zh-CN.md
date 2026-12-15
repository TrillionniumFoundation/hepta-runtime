# 两轴端点与 PG4 八角的独立精确聚合审计

本次只代入已完成执行的根值与终端分布，核对聚合、风险门和有限参数干预差分。没有新模型、图、Bellman 递推、训练、候选、种子或原生调用。既有32世界已经曝光，不是新的留出集。

## 原件与信任边界

两个真实轴端点固定为 AXIS0/1；PG 六子集固定为掩码1..6，位1/2/4分别为 WAIT/READ/REPAIR。角0是原A，角7是既有 PG3 ordinal4。PG6自己的风险文件只有 A及1..6；角7必须读原 PG3 风险文件的 ordinal4，不能把一个新子集或原 ordinal5当作角7。

全文件 SHA/bytes、原 MANIFEST/COMPLETE、源封存、原 PID/request/owner/reaped、研究目标、checkpoint身份和profile元数据均交叉绑定。本审计不会再加载原模型或原生产者模块。完整Actor、参数写回、mask、图到风险分布的生成正确性，继承已完成执行及根审的权威；本次不是独立逐状态重新前向，也不是完整私有归档成员重审。

四个数值门独立计算：总根均值严格改善、四组主目标均值不降、四组5%下尾CVaR不降、四组零阈值期望短缺不增。第五门 evidence_complete来自上述明确的执行证据边界。不能把单纯读到原bool写成重新验证模型。没有新增全状态或个别根不降门；根损失数量只是报告量。旧PG拒绝及 accepted alias A不变；本程序不会实际编辑、采用或回滚checkpoint。

## 两套尾部公式

每组先将16个原根分布各乘1/16，再混合；alpha=1/20固定。对离散收益X，取第一个CDF达到alpha的atom tau：

CVaR_alpha(X)=tau-E[(tau-X)_+]/alpha。

独立第二式按收益升序截取恰好alpha质量，积分后除以alpha。要求两式完全相等，包括阈值atom的部分质量。

ES0=E[(-X)_+]=(E|X|-EX)/2。

另用 E[X^2]-(EX)^2 与 E[(X-EX)^2] 两式核方差。所有收益、质量和聚合均用Fraction，近似小数只作展示。此处风险收益是原 posterior Bernoulli +/-1 减累计charges；主目标是原 normalized stored terminal reward 减stored fees。二者没有合并或互相代替。

## 八角差分

令 f(S)是任一原件所定义的八角标量，S属于{0,..,7}。从完整八值数组用三轮subset difference transform得到mu(S)。独立核对：

f(S)=sum_{T subset S}mu(T)；

Delta_j(S)=f(S union {j})-f(S)=sum_{T subset S}mu(T union {j})。

每表有12个条件效应和7个非空Mobius系数，sum_{T非空}mu(T)=f(7)-f(0)。本次核289表：总primary1、64根primary、64根乘3个risk指标、四组乘8个指标。共3468条件效应、2023个系数。组风险先混合再作非线性CVaR，不能把根CVaR先平均作为门。

这些是固定存储词干预的有限代数差分；不是未知总体的因果估计，也不是神经电路语义证明。retained fees/rewards表只核V=reward-fee、范围和所有已报差分，不重新计算路径费用。

## 可报告与不可报告

可以报告：两轴端点原真实执行结果的所有根/组/风险门是否精确一致，原实际选择是否符合原五门；六子集的全部门、原完整PG4 endpoint、以及八角全部差分是否一致。

不能报告：整个NumPy偏置轴的风险约束最优、三偏置联合最优、新泛化、未知真实law鲁棒性、生产采用、已执行真实回滚。原exact-H参考与实际Actor动作分叉继续保留，审计只核已存64根reference差的聚合，不重新推导reference策略。
