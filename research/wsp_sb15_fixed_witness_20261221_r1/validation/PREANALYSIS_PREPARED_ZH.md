# Q147＋15 构造后的16新世界验证：首次求解前预声明

日期2026-12-21。**本文件和两份定义源码仅准备；无 RNG、世界生成、Actor、DP、评分或新候选调用。**本协议不授权验证执行。若构造事件不产生完整通过旧177世界全部门的唯一候选，验证保持未派发，不更换候选、seed或基准。先冻结并保存候选，再独立冻结实际评价入口/运行时/资源回执和根release。

## 原版本与完整曝光

使用已核 Fresh6 完成包内原 `run_kaggle_holdout.py`（SHA `841aad7bf946dd5485760b1883df2ffb6d3a081e56dff9958584f4e23166c484`）的 `generate_schedules` 内 public赋值和原验证语句，透过逐字恢复的 `pinned_proposal_adapter.py.original_single_proposal` 提取原AST；不运行原 main、训练或批生成循环。固定顺序六个选择：duration6、drive6、reliability6、read_price6、read_delay6、prior_distance1。

排除集合是完成后 `NEXT_KNOWN4240.private.jsonl`，4,240条完整物理签名、全部唯一；原4112是逐字前缀，Fresh6追加128。原SHA镜像已核，原33/后续16/128共177个保护世界均在其中。相同物理签名忽略 id、packets、packet_sha256，但保留实际时间表/费用/先验参数。只知道本研究保存的曝光账本，不声称世界上所有外部研究都未见过这些世界。

## 生成器、seed与有限拒绝

8IID＋8OOD，先IID后OOD。种子字面值固定 `202612210015`，OOD加 `1000003`；取日期与15新系数的预声明编码，没有试过种子或读过其新样本。每域独立创建一个NumPy PCG64，随后按原六选择语句顺序消费该流。最多每域4096个proposal，最多2次default_rng与49,152次choice；先生成并保存全部16个world，再运行任何四臂评价。

每个proposal在完整4240旧集合或本次已接受集合中则保留原proposal回执并拒绝；取各域前8个不重复者。有限cap内不足8即失败，**无新seed、补熵或扩大proposal数**。该拒绝规则使样本为条件、不重复的有限设计，不假称与原Fresh6“保留peer重复”完全相同；也不把固定伪随机seed称为物理熵或事后不可预测的盲测。

原领域值逐字沿用 `joint_protocol.json`：

| 输入 | IID | OOD |
|---|---|---|
| duration | {0.25,0.5} | {0.25,0.75,1.5} |
| drive | {−1,0,1} | {−1,0,1} |
| reliability | {0.65,0.85} | {0.55,0.95} |
| read_price | {0.03,0.12} | {0.01,0.18} |
| read_delay | {1,2} | {1,2} |
| prior_distance | {0.125,0.375,0.75} | 相同 |
| latency / repair / failure | 0.025 / 0.03 / 0.08 | 0.04 / 0.05 / 0.16 |

每一候选值用原 `rng.choice`，不引入质量/模型反馈。deadline=target_tick=6、initial_budget=3、原schema、原placeholder packet字段与验证不变；模型不读取placeholder packet作为额外信号。

## 固定四臂与执行语义

四臂顺序 R3、576、939b、唯一扩展候选。前三个完整gzip SHA在协议固定；第四臂仅可晚绑定本次唯一成功候选的完整artifact SHA，不得选择solver中间点或其他点。四臂均使用相同原表示/物理参数与Belief。

前三臂执行原完整 `JointDeployment.predict`；第四臂先执行其wrapper内base_policy的原完整predict，再用实际返回q5/bank1/bank7、state.tick构造同五列，按旧设计门相同Python五乘积顺序修正三个Q。完整合法mask与原first-index NumPy argmax不变。统计原predict与额外运算，不能把新增计算记为免费；本次不以“旧saved H”冒充新世界真实完整Actor。

两条law保持原 learned table law 与独立声明law，均来自原已冻结状态/支付/转移语义；不重新拟合物理参数或decoder。对每个世界全枚举合法状态，保留零概率分支/终止，保存原输入、实际各臂前向/动作和两个law全部精确值。

## 评价及失败规则

每域8个世界为固定分母，全部32个world-law根并列保留。主比较是扩展候选减939b；同时固定报告减576、减R3。每条law/域分别报告全部根差、正/零/负计数、均值、最差/最好差；完整逐状态差/负数/动作变化是解释性副项，不能把状态作为独立样本，也不把两law当独立世界。

保存布尔 `all_32_roots_non_decreasing_vs_939b` 与是否至少一根严格增益；二者只是该固定16集的陈述，**不产生生产/全局质量准入**。不新定义根均值为全局NDU；该小型固定seed验证不作显著性、无偏总体或跨域普适能力声称。真实负结果不会触发停止剩余世界、删臂或改seed。

工程/源身份/非有限输出/资源失败则停止，保存完整已返回输入/前向/值以及实际计数；未返回项为UNKNOWN或NOT_DISPATCHED，不补0、不减分母。数值质量回退不算工程异常，正常完成其余世界后完整报告。所有生成/曝光proposal记入新曝光账本，无论接受或拒绝；之后不能再作未曝光集。此新集不得反向调本次候选。

## 有界成本计划

原固定状态上限每世界5,461，总87,376；四臂完整predict最多349,504，末端/额外五列按实际计数。两law图32，四臂两law DP128、最多699,008状态更新，候选对三个基准逐状态比较最多524,256；所有原始值/返回均保留。全action边上限698,752，沿用原每状态两law上限。

独立未来事件预算预声明：worker CPU180/181秒、wall300秒、RSS2GiB、AS4GiB；外owner CPU20/21、wall360秒、回收worker330秒、RSS/AS512MiB。接受的非重叠CPU样本总≤200秒（硬限和202），单文件64MiB、总输出256MiB、每日志4MiB。若实际完整Actor/DP超限，原一次失败保留，不以当前小样本平均耗时保证能完成。正式worker与owner实现必须逐门体现该合同，独立根审阅和Library保全后才能执行；当前仅预声明与定义函数，**没有可直接被本次LP入口自动启动的验证路径**。

新16采样/完整Actor/DP资源预算与旧177构造预算分开记账。若后续运行环境变化，须先披露并冻结新环境身份；不得假用原数值profile。候选一旦生成仍需新schema真实部署/原生/事务资格，有限验证不替代这些工程门。
