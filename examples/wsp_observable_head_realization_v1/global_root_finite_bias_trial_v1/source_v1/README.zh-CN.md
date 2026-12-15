# 固定12个 Q-bias 点的全局根目标试验：完整薄runner source_v1

本源不重跑三轴强保护sweep。取消 T 外A及all-state Safe/值非降；保持同一A、R=1/16、三bias轴、±1/64和±1/16共12点。目标仍为原32个已曝光world×2固定law的等权64根mean，逐行精确归一原p，原terminal reward减逐边原fee。

## 已接齐的链路

Stage A 读取197个原角色（46,478,451 B），每个只读一次。先完成全部15,066个固定H原点标签门和30,132个原A Bellman直接代入，再从自己已封存的32个prepared spool评价固定点。最多768候选价值DP、361,584状态更新。H必须是原local-capture逐成员SHA；不重捕获、不换ROG近似H、不换stored-score anchor。

参考J正增益的最多两个点被选中，按J、实际词差、原序号固定排序，不提前加组均值筛选。全部参考点的完整动作和值保存在private；额外单独保留选中点的原动作供Stage B逐态比对。

Stage B读取226原角色（186,402,025 B）。它要求已观察exit0/reaped的A owner及完整A RESULT/COMPLETE、同source seal、同input pins；没有正参考点就不启动B。只首写至多2个候选，各改变一个b2词，完整gzip落盘后实际读回/解码并核其余canonical内容。原A整gzip另存，原输入从未覆盖。

Actor只抽取原legacy_task.public_features、joint_task.public_features、joint_deploy.prior_mass/NumpyPolicy，保留predict中两个MatMult。四个原源码整文件的bytes/SHA必须匹配ACTOR_SOURCE_PINS，run_compile原factory仅作来源绑定，不导入其优化器、Oracle或训练器。候选完整predict与一次A完整word gate共最多45,198次；返回mass/bank比A差异是报告量，不冒称独立H审计。

真实候选每个最多64价值DP和64原risk分布DP；整体A+B最多896价值DP/421,848候选value更新，128risk passes；solver/gradient/native/H-capture/new-graph均0。候选使用实际first-index动作，参考—实际动作差异完整报告，根值不能由参考收益代替。

## A风险/schema已闭合

原world.py明确保存 RISK.root_distributions.A 和 RISK.all_state_metrics.A。runner核整个原RISK文件SHA、A全metrics向量hash、root distribution hash及原root metrics，并对30,132状态作已存risk mean修正恒等式代入；0 baseline risk/value DP。

原风险为posterior Bernoulli±1或STOP0减terminal charges。原risk.py和finite_value.py作为legacy_risk/legacy_finite逐字保留，RewardMatrix只适配原二维索引，不修改算术。实际风险mean与primary normalized V的eta/terminal-roundoff/当前charges关系由原代码逐态检查。

原producer summary是各world CVaR的平均；本runner继续报告该原描述量。**本次新采用门**明确改为先混合每组16根分布、再取lower5% CVaR，并同时要求四组ES0不增加。不得把两种聚合写成同一旧指标。

LOCAL_RESEARCH_ACCEPT还要求实际J严格增、四组primary均值不降。个别root/状态变差不偷偷变成门；variance、Pr<0照常报告。只在两个已排定且全部完成的真实候选中选一个；无通过者保留A，不追加点。0生产指针/endpoint/注册修改，所有32已曝光，不宣称泛化或一般NDU最优。

## 执行与资格

1. source目录必须与SOURCE_SEAL的平面文件集完全一致；review/receipt放目录外。
2. materialize_request仅组合元数据，绝不派发。先构造QUALIFY请求；固定10个纯合成检查、最多2个三态toy价值DP、0真实Hepta输入/模型/solver。旧16资格不重跑。
3. 同source的实际纯资格COMPLETE是A/B准入必需。A使用固定197-path映射。
4. A完成后，如选中非空，从实际COMPLETE/OWNER_RESULT的完整bytes/SHA物化B；不得手填测量值。B必须绑定原Actor四源和真实NumPy数值profile。describe_runtime只做有界元数据采集（单CPU/512MiB/CPU10/15s），不是OCI镜像声明，不跑模型。
5. owner每次只启动一个child。A CPU180/科学210/alarm225/owner240；B CPU300/科学330/alarm345/owner360；纯资格CPU10/科学12/alarm15/owner20。先持久化可能launch上界，再Popen。PID namespace/start ticks、资源与exit/reap保留。未知只观察原身份，不换key重跑。
6. 科学acceptance时点在COMPLETE前记录；fsync允许收尾窗口，不假称硬210/330s内持久化。失败/超时保留partial及原gzip；磁盘拒写时不保证一定有FAILURE。原A未被替换，无需伪称一次生产rollback。
7. 每phase输出总cap256MiB、单文件48MiB、运行前output文件系统至少384MiB可用。original data读次数与自有spool、源码、profile读取分开记录。没有新provider/transport框架，接既有HeptaCompute或根统一owner。

## 当前状态

完整实现已写，包含17个Python源及原件/闭包身份。当前未派发任何12点参考或真实科学。纯资格与AST是否实际通过只由独立实际receipt认定；本README不预填PASS。local环境反复离线，不因此调用host或重跑旧结果。所有actor原件只给immutable位置/pin，不把private源码混入公开runtime副本。
