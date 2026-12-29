# r2 实际功能资格

本页由已完成的原始 r2 回执生成。新源码和回执先落在 ROG 持久目录；原 Colab 数据、抽样、候选、统计方案均未重跑。r1 只作为历史观察保留，不作为新源码的资格依据。

## 原生投影

20 次原生调用全部通过。2,500 条合成鲁棒 Brier 输入中，789 条接受、1,711 条实交为空；6 条浮点边界中4条接受、2条没有可表示F64；16个坏输入调用保持输出不变。三个策略负控输出 .55、.5、.49999999999999994，对应 first-legal 动作为 Call、STOP、Put。

实际保存开发状态的32行全部通过原精确 Brier / action 检查，并与冻结 host guard 的概率逐位相同。没有重新生成确认世界或进行模型前向。

ELF 34,216 B，SHA-256 14497f3b257ec3658f0688985c04d7be129e4602632baa17c69746796018d5a8。
HIA 源码 SHA-256 5d1a23c9f16c4a0f5933737b597604d0f2417fd46ba80c20494abd6c071109e3。

整轮 wall 0.281636524 s，自身 CPU 0.147484606 s，子进程 CPU 0.026240000 s，峰值 RSS 30,116 KiB。该时间是本环境的功能资格测量，不是训练速度提升。

## 正式 worker 与参数 owner

正式 worker API 19 次，qualification workload 3 例，参数 owner native 调用 3 次。完整196-word原始Actor对象中修改49个Belief word，另147个保持；同一code lease的inverse恢复全部196个word。generation为0→1→2→3。

no-op根据完整字节同一性接受；真实LP49候选被可信质量回调拒绝。冷重开SQLite后，在native、证据读取和质量回调均被故意禁用时，已完成决定仍可重放，三者新增调用均为0。

整轮 wall 7.705754562 s，自身 CPU 0.486200966 s，子进程 CPU 6.345383000 s，峰值 RSS 51,016 KiB。新增模型前向、梯度步骤、生产应用均为0。回执中的466个producer forwards是原科学实验保存的计数，不是本轮再次调用模型。

## 实测组件与政策门分别记录

质量模块绑定原始3735成员归档manifest，核对冻结候选及action seal，对128个确认世界、两个law的parent/LP49共256对PMF重新核质量和、精确mean、loss-CVaR。下面是有限确认混合分布的精确比较及显示近似值；CVaR为损失风险，变化≤0才非劣。

| law | 域 | mean gain | loss-CVaR change | mean / CVaR 非劣 |
|---|---|---:|---:|---|
| independent | all | 0.000774798986301 | -0.0047639044307 | True / True |
| independent | iid | 0.000941139606734 | -0.00745223425591 | True / True |
| independent | ood | 0.000608458365867 | -0.00215808152149 | True / True |
| learned | all | 0.000768041298307 | -0.00466419681055 | True / True |
| learned | iid | 0.00104779304427 | -0.00746012626028 | True / True |
| learned | ood | 0.000488289552339 | -0.00189800710206 | True / True |

每个law仍各有1个世界mean退化、1个世界CVaR退化、22个世界Brier退化。开发producer有47个interval、3个目标action、44个Brier违例；目标action不符不能全部等同于实际停止破坏，科学分析线另有逐分叉诊断。

冻结研究禁止自动推广、完整生产NDU未认证、物理算力未定价是独立政策原因。RESULT_OWNER.json同时保留组件结果、逐世界退化、producer失败与这些政策门，不把政策拒绝改写为所有指标恶化。

## 边界

SnapshotOwner仍是Python持久控制组件，参数word修改和区间计算才是原生HIA。这里没有证明自主电路解释、共享49参数的全状态可实现性或全局NDU最优，也没有更换默认服务或接管Pocket4完整checkpoint。云资源release账本状态由根任务单独核验，与本轮功能资格通过分别记录。
