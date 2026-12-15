# 两条轴扫描入选词的真实 Actor 与风险验证

本目录是新的独立验证入口，准备时尚未执行。只验证已完成 exact-H 三条轴并集扫描选出的两条 READ 偏置词，索引0/1分别为 bf83adbf316f892d / bf8480383956717e。不会补邻点、训练、重扫轴、重选参考方案，也不读取 PG3 实际结果改变设计。

## 继承与重新测量

继承原扫描 COMPLETE、MANIFEST、RESULTS、OWNER_RESULT、两个 selected 私有原件六个完整字节身份。Python 整数解析超过2^53的 rank。两个点须逐字匹配锁定词、父偏置、R=1/16、原参考根值和完整动作工件。继承已审核的精确 H 参考搜索来源，不把继承当作重新证明 NumPy 全域相等。

另外226个数据角色、原A、32世界 masks/raw graph/retained values/risk和数字环境来自已完成的原 Stage B。文件只读，按世界解码；无新H、图、世界、教师标签、基线DP。原 NumpyPolicy 的两个 MatMult 节点不替换，AST抽取原 public_features 与完整Actor，不导入训练器。

原A加两候选共45198个完整predict。核A全部score/action/belief/logit/mass/bank词；核候选Q-only支持不改变mass/bank/STOP/submit/B词。两候选只改network.b2[1]一个F64词；gzip新建并读回，canonical还原旧词后必须等于父模型。原A gzip不覆盖。没有独立H审计或全部BLAS实现证明。

参考与实际动作不一致是完整报告量。仍用实际动作计算128个 normalized primary value passes与128个原terminal-charge风险分布passes。不得因边界词失配而丢点、换词或补邻居。

## 原五门保持

1. 来源、环境、父本、支持、完整forward/graph/value/risk证据齐备。
2. 64根等权primary均值严格增加。
3. 四组split/law primary均值均不降。
4. 每组先等权混合16根完整风险分布，再求下1/20 CVaR；四组均不降。
5. 四组expected shortfall below zero均不增。

Primary为两固定law的stored terminal reward减edge fee。Risk为原terminal Bernoulli +/-1（或STOP0）减累计terminal charges；对象分开，原mean-correction恒等式逐态验证。原A风险仅查现成来源/指标/恒等式，不重跑baseline risk DP。

个别root/all-state损失、variance、负收益概率只报告，不新加门。两点均完成后，在五门通过者中按actual deltaJ降序、绝对实际bias delta升序、原proposal index升序选一个；全拒绝保留A。证据缺失不是完整测量后的拒绝。LOCAL_RESEARCH_ACCEPT不是生产采用，也不是风险约束整轴最优或三bias联合最优。

## 资格与完整成本

新增13个小型metadata/参数词/两点接口fixture；0NumPy/Hepta数组/DP/model/native/solver。原资格、PG3训练、轴扫描均不重跑。新资格须独立审核执行，完整同源收据进入真实请求。

真实输入232角色/186582561B：原B226角色/186402025B，加原轴metadata6角色/180536B。另记runtime metadata2文件、official support4文件、Actor source4文件，及source/request/Python身份读、2候选读回、前后2profile观察。metadata I/O不算模型调用，也不隐藏。

真实阶段1CPU/2GiB/CPU300s；验收时点<=330s，COMPLETE fsync属于345s alarm收尾窗；owner355s wait+5s kill/reap，外层370s。阶段输出cap256MiB、单文件48MiB，owner子进程前要求384MiB可用。新目录create-only，失败/unknown留档，不新key重试。

## 接线及复用边界

ORIGINAL_ROLE_PATHS给232个现成绝对路径；RUNTIME_BINDING给原Python/NumPy/BLAS、官方隔离threadpoolctl来源和原Actor路径。create_only_stage只写源码，不读数据、不启动资格/科学。materialize_request只生成逐字请求。root分别审查资格和实际请求后再执行；资格身份槽必须来自真实收据。

所有冻结旧源码不变。本目录finite_pool.py保留未调用的旧12点构造函数，仅复用精确聚合、风险与原五门；新入口不调用pool/select_reference。PG3 training、stage_a_link、三词编辑器均未接入。

32世界早已曝光。本实验是固定两候选的开发集测量，既不新holdout，也不修改B4或PG3直接/训练臂。
