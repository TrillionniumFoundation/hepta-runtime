# 三偏置有限代表词：完整 Actor 回测，source v1

状态：**源码冻结，未运行新资格、未生成真实候选、未调用模型／DP／H／provider。** 本包不修改旧31批、critical+memo31、原AXIS1、PG3、fresh12或生产采用指针。

## 要回答的问题

能否在原A的三个Q偏置每词实际位移不超过1/16的盒内，找到一个完整原Actor实测通过原五门，而且64根主目标严格超过已通过的AXIS1的候选？AXIS1的READ词仍是bf8480383956717e。原31批只有上界改善，没有新模型收益；本包把预算花在至多12个固定参数代表词的实际策略回测上。负结果原样保留，不能用失败后补点取得成功。

主目标仍是同32个已经曝光的world、各两条固定评价law，共64个根的等权期望stored reward-minus-fees。候选只接收原Actor合法的public/state输入；评价law不是部署策略的输入。风险对象保持原posterior Bernoulli +/-1或STOP0减absolute stored terminal charge。两个对象的均值由既存fee/charge/terminal-rounding修正恒等式连接，不能冒称同一随机变量。

## 候选固定为12槽

前8槽保持AXIS1的READ词。WAIT、REPAIR分别从原A词加-1/64、0、+1/64，排除同时为0的组合；按WAIT符号外层、REPAIR符号内层升序。非零位移用原已资格wordbox的精确dyadic/RNE编码，0位移保留原词，包括负零。实际编码后的每词必须仍在原A的1/16闭盒内。

后4槽仅消费**原numeric-midpoint31**最终COVERAGE_031，不消费之后的诊断或critical+memo结果。按保存的exact upper降序、整数node ID升序取两个frontier盒。每盒依次取AXIS1向闭盒按有序F64 key逐坐标投影，以及三坐标exact数值端点中点的RNE词。中点再夹到闭盒的有序词区间；精确零使用明示的符号规则。upper在此只决定有限提案优先级，不新证明任何上界、不从一个relaxed witness生成参数。

先记录全部槽再作任何新forward。相同三词只保留首槽；A或AXIS1原词三元组只记历史别名；不补位。原历史H作业不重放；本批A的15066次forward是原数值环境准入，与旧A值／风险DP的复用分别记账。

## 五门究竟保护什么

原五门为：

1. 来源、profile、参数支持、完整forward及评价证据齐全。
2. 64根等权主均值严格高于A。
3. IID/learned、IID/independent、OOD/learned、OOD/independent四个**16根主均值**均不低于A。
4. 对每组先把16个root风险分布等权混合，然后求alpha=1/20的lower-CVaR；这四个值均不低于A。
5. 同样四个混合分布的ES0均不高于A。

这是**四组汇总合同，不是64个逐world的Pareto合同**。不是逐态保护，不要求每个root或每个root的CVaR不变；variance、Pr(payoff<0)也不是原门。完整每world/root/逐态差分和这两项风险仍保留，便于判断代价。本包不删除这些既存门，也不在看到结果后放松。它们是当前实验对全局收益目标附加的明确风险约束，不是一般NDU定义中必需的条件。

在原五门之外，另报严格的Jactual > J_AXIS1；两者同时成立才记eligible_new_lower。风险比较对象仍是A，对AXIS1的风险差分只作描述，不能暗中增加或放松门。全部预定新候选完成后，在eligible集合中按exact J最大、到A的actual L1位移最小、槽序最小选一个；无合格点则保留AXIS1。批次未完整完成，不能把best-so-far变成正式接纳。

## 原Actor与captured-prefix的边界

原四源、两个MatMult AST、NumPy core和BLAS全字节、Python ELF、CPU0与六线程变量均沿原固定绑定；NUMERIC_PROFILE在前后完整核对。A每一状态的六score、first-legal first-tie action、belief/logit、mass/bank摘要必须逐词匹配原件。每候选只改b2[0:3]，JSON/gzip首写后读回真实序列化词，恢复这三个字段后整个canonical必须等于A。增广4x49参数视图的三个位置是48、97、146，实际对象是network.b2[0:3]。

原point spool是实际第二MatMult的t3加固定STOP/terminal词；从不通过q-b猜t。至多542376次新精确RNE只用于给每候选生成reference action向量，不计算reference value DP。**实际Actor action用于全部价值／风险评分**。任何reference/actual分叉都保存，不作为质量失败门。

如果某个合格候选的全部15066 action与captured-prefix一致，同一归一化图、奖励和策略给出完全相同的值／风险，才可以将其actual root值转移为captured-prefix B&B的一个可行下界。否则它仍可能是实际Actor的改进，但不能自动更新此前captured-prefix上界系统的incumbent。本包分别报告best actual和可转移best captured；不声称整个Actor盒内t不变。

## 字节与资源

273个固定role，共188082878B；其中226个既有ROG基线输入不重新生成。47个既有元数据／point spool文件共1680853B需从既有AI路径逐字复制到新task的prepared/roles，路径与每件SHA在REQUIRED_BYTE_TRANSFERS中。未观察这次复制成功。check_inputs.py在独立新目录完成一次全273role whole-byte readiness，只hash、不parse模型／图／数组。实际阶段再逐role验证稳定regular文件与完整SHA。source不依赖/tmp或旧functions store。

完整单次上限为195858次predict（A15066加12候选180792）、768候选value DP、361584 value rows、768候选risk DP；没有新A value/risk DP，没有新H捕获、世界、训练、solver或native。风险原递推源码逐字保留；单call计数代理将原函数的本地工作记入明确的新全局768-pass/96000000-term预算，并不修改payoff或递推。每组最多16x1458个原子项，全部13策略四组混合最多1213056项。

实际资源沿原ROG profile：1CPU、AS2GiB、CPU300s、科学验收330s、alarm345s、owner wait355s加5s reap、外H370s。输出单件32MiB、合计512MiB，事前free至少640MiB。若继承soft/hard不足，拒绝而不提高限制。science验收时刻必须在330s内；COMPLETE的fsync属于后续收尾窗口，不能声称它硬在330s内完成。所有body/result/schema与请求hash先冻结。

新20项纯资格只检查新增选择／别名／支持／门／计数接口，不读取真实Hepta原件，不重跑旧资格。资格的同source seal、实际owner和COMPLETE先核对，再物化VALIDATE请求。新资格尚未运行。

## 失败、解释与后续

所有路径create-only。whole候选集和每world开工前均留intent；成功写完整MANIFEST/COMPLETE，工程失败保留原候选、所有中间件、stdout/stderr和owner。进程被kill或磁盘拒写仍可能无法产生FAILURE/COMPLETE，必须保留UNKNOWN和最大工作上界，不伪造完成。无自动新key重试。输出上限不足时保留失败，不改变数据或删去不利结果。

即使找到改进，这也只是已经曝光32world上、明确两个law及原汇总风险合同内的有限开发候选。它不是三偏置全盒全局最优，不是风险约束全局最优，不是unknown-law鲁棒证明，也不是fresh holdout结果。当前fresh12不读、不加入这些候选、不改其冻结协议。
