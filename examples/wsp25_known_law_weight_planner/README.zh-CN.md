# 以完整已知 law 价值联合规划动作与 Q 权重

本模块固定 fit53 的表示与 Belief，联合选择 147 个 Q 参数增量及各状态动作，优化完整策略价值，并要求两种已知 law 下所有旧 1,004 状态的价值不低于原模型。它改变了优化目标，不能把结果解释为优于先前同目标 direct/GD 的训练比较。

| 冻结项 | 约定 |
|---|---|
| 数据 | 已暴露 IID/0、OOD/0；learned / independent 两 law 均进入优化，显式使用真值 |
| 支持 | 实际 4×49 head 前三行，共 147 words；其余模型不变 |
| 范围 | 实际各坐标增量 ≤1/16，工作界 `1/16−2^-32` |
| Margin | 搜索 `2^-16`，实际完整前向验收 `2^-17` |
| 目标 | 两 world × 两 law 的四个 root value 等权平均最大 |
| 保留性 | 每个状态、每个已知 law 的 exact 完整价值非退化 |
| 搜索 | 一次 SciPy/HiGHS MILP，120秒、100,000节点、请求相对gap为0；保留失败或无候选 |
| 不外推 | 无新holdout、未知law覆盖、完整HIA planner、生产采用或NDU全局最优声明 |

[冻结协议](PROTOCOL_FROZEN.json) SHA：`3b38a8872eba37a1a8e6732f53691be4aa2c13f264abe18a1b166c8d400a7425`。基础模型 canonical SHA 为 `a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2`。32个研究/历史源对象及四个科学源码均绑定；不使用浮动main。

同一组权重和每状态动作在两law之间共享。DAG全策略界构造有依据的big-M；若某动作在任一law下最乐观也达不到baseline，按exact Fraction严格剪枝。候选还要通过序列化、原始完整NumpyPolicy、逐状态精确价值、实际margin与参数界验收。[推导](MATH_NOTES.md)、[规划器](planner.py)、[执行入口](run_planner.py)、[独立审阅恢复版](INDEPENDENT_REVIEW_RECOVERED.md)。

## 执行与恢复身份

HeptaRuntime已使用独立请求 `wsp25-knownlaw-20261214-5177-v1` 提交Kaggle CPU。源包只包含公开代码和协议，checkpoint在云端按固定公共Git对象取回，没有私有权重上传。Payload SHA为 `e602f466938e2fb94734bba399ba0bc09bab951e0dd64b759dec5533f02bffe6`，内嵌源包SHA为 `dfcd5da19626372a8be8662e1aa301e803d2d48bb53a2357f705aa1d82dd365a`。

提交后本地scratch/tmp被清空；ROG payload及Kaggle请求不受影响。从保留的包精确恢复了协议和全部四个科学源码，SHA完全相同，没有重新搜索或改变预算。说明和review恢复文件有独立的新身份，不冒充丢失的原bytes。原两次小型编码检查的通过记录与协议中的旧receipt hash保留为历史观察，丢失的完整数值回执没有伪造重建。

Provider COMPLETE只表示远端结束；科学结果以收集的artifact为准。两个point law的逐状态非回归也不保证其transition插值，见[明确反例](POINT_LAW_INTERPOLATION_LIMIT.md)。

## 实际结果：预算内没有找到候选

原请求已经完成并收集，唯一一次 MILP 在 120.075 秒墙钟、120.036 秒 CPU 后达到时间上限，`incumbent_present=false`。`candidate=null`，objective、bound、gap 和 node count 均未返回。完整科学流程为 124.226 秒墙钟，包含依赖部署的 payload 共 138.887 秒；没有生成候选权重，没有执行候选质量前向，也没有产生新的价值提升。[完整结果](evidence/run/RESULTS.json)、[搜索回执](evidence/run/SEARCH.json)

实际问题包含 5,943 个变量，其中 3,788 个 binary，21,368 条约束和 323,755 个非零系数。Exact Fraction 乐观价值界排除了 2,147 个不可能满足逐状态保留性的动作。[问题身份](evidence/run/PROBLEM.json)

这个结果仅说明固定预算内未找到可行解；它不证明该参数族不可行，也不证明 old-guard 策略在新的统一 margin 条件下可行。原 98-word guard 的较小正 margin 不能直接充当本次 `2^-16` 搜索类的 incumbent。后续应独立检查固定 guard 策略的最大可实现 margin，保留本次无候选结果，不能改变本协议后再称为一次搜索成功。

原远端 evidence ZIP 共 9,346 bytes，SHA `48b36135984b6f6d48e5eb310375bdf302c64c150b0fa92279e000c6bf4d299a`；本目录保留其全部 10 个文件的原 bytes。[公开执行摘要](PUBLIC_EXECUTION_SUMMARY.json)绑定原协议、payload、源包与结果。没有将旧 guard 的已有收益计入本次搜索收益。

其后的独立 [WSP26固定策略诊断](../wsp26_fixed_policy_margin/RESULTS_REPORT.zh-CN.md)已得到约0.00446473874的可实现间隔，并通过原完整forward与两law全状态保留。它提供原范围内的构造性策略证据，进一步排除将本次超时解释成整个参数族不可行；本目录原始一次MILP无候选结果保持不变。
