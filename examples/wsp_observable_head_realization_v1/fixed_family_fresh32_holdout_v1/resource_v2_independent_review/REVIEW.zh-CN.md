# Fresh32 资源 v2 独立静态审查

## 结论

**PASS_STATIC_RESOURCE_ONLY_AMENDMENT_NEW_QUALIFICATION_REQUIRED。** 这次修订闭合了原 EVALUATE 时间预算超过既有 managed Colab 600 秒上限的问题。它没有改变 12 个具名实验臂、11 个不同模型、32 个世界、排重规则、随机数调用、模型表达式、价值与风险目标或采用门。这里的通过仅是封存源码审查；没有运行资格、安装依赖、分配云资源、生成 seed、调用模型或运行 DP。

审查入口为 Runtime immutable manifest `f469723c59daefdbd6dd7087ab1eec4da1d43690`（12,514 B，SHA256 `de7011018ce5128a360fac3e2e0e22a7e01877a7c9e74398272f485d69543ebf`）。独立逐字核验了四个源分片、全部 36 个文件身份和新 SOURCE_SEAL 的 30 个成员。新的 seal 是 `924a11da410b183bed5f2469725df76e6740a4156ee9466165dda81e1c7c0085`，协议是 `1c6b12a9954d3e06741bde4f2825c1108a6a160ca0fde840dd1ece87b07a8da9`。

## 最小差分及资源传播

31 个活动源文件中恰有 6 个变化：limits.py、MANAGED_PLAN_TEMPLATE.json、MANAGED_ROUTE.md、PROTOCOL_FROZEN.json、README.zh-CN.md 和 SOURCE_SEAL.json。20 个 Python 文件中只有 limits.py 改动，另外 19 个 Python 文件逐字不变。对 5 个非 seal 变化文件，独立将声明的字面替换应用到 v1，得到的完整字节与 v2 完全相同。协议去掉 resources 字段后，其余 JSON 对象完全相同。

| 项目 | v2 冻结值 | 实际语义 |
|---|---:|---|
| EVALUATE CPU | 499 秒软限 / 500 秒硬限 | 原 run_once.py 的 CPU+1 逻辑不变 |
| 科学验收截止 | 480 秒 | 阶段运行前后及内层 check 验证 |
| worker alarm | 510 秒 | 超时异常与部分证据尽力保留 |
| owner wait / reap | 540 / 5 秒 | 单 child、进程组 kill 与 reap；不把未知当成功 |
| managed timeout | 600 秒 | 合法请求预算，不代表已分配或承诺一定完成 |
| AS / CPU 数量 | 2 GiB / 1 | 新执行入口仍须检查实际继承能力 |
| 单输出文件上限 | 32 MiB | common.Evidence.raw 在打开输出前检查长度 |
| 阶段输出总上限 / reserve | 1.5 GiB / 2 GiB | 数值源不静默截断；运输归档额外空间仍须核实 |

QUALIFY、FREEZE、ENTROPY 三阶段资源表不变。原代码不能只靠 request 把 EVALUATE 限时改短，因为 request.limits 必须与封存 RESOURCES 相等，owner 也直接读取该表；现在的显式 v2 正是必要的修订层。

480 秒是科学结果的验收截止；510 秒 alarm、540+5 秒 owner 窗口和 600 秒 managed 外层分别承担不同职责。COMPLETE 与 owner 最后一次 fsync 可能被环境故障或外层终止打断，不能声称整个持久化过程无条件在 545 秒内完成。继承 hard limit 太小、CPU 不可用、空间不足或输出超过界限均须拒绝并保留已经产生的原件，不能提升限制、少算样本或重新抽 seed。

## 资格与阶段身份

phase_links.py 明确要求前阶段 RESULTS.source_seal 等于本阶段 seal。旧 v1 的一次 18 项 PASS 是真实历史证据，但不能改写其 seal、owner、绝对路径或回执来授权 v2。qualify.py 虽然逐字不变，新的 v2 仍需一次单独授权、独立命名、绑定新 seal 的 18 项资格。之后顺序仍是 QUALIFY 实际回读 → FREEZE → 根节点读审 → 唯一 ENTROPY → 发布/读回 → EVALUATE；没有自动跨阶段的权限。

跨租约恢复原阶段材料时，原 owner.child_evidence_directory 与绑定目录必须一致。只能恢复原绝对路径下的原字节并额外写 custody 证明，不能改写过去的 owner。新的 v2 资格可以建立它自己的真实目录，之后按同一条既有接口传递。

## 对先前 profile_order 措辞的勘误

先前独审 blob `22ced0559ed46802bb786953cad423211bf1f936` 的 profile_order 一句过于严格，可能被理解为 FREEZE 新租约必须再次实际导入 NumPy 并运行 numeric_profile。**该要求不成立，也不是本次通过的前提。**

已经真实成功、根节点完整读回的 NumPy 2.3.5 v3 profile，足以作为 preseed 时选定的不可变数值目标。FREEZE 是 stdlib 阶段，只需绑定这份历史实际观察的完整原文及根审，不需要再次安装或探测 NumPy；也不能把该历史观察说成 FREEZE 当前租约的数值环境已经通过验证。EVALUATE 在生成世界之前和全部评估之后必须实际观察并逐字比较同一个完整 numerical_contract。

实际资源能力仍须在 entropy 之前得到有界观察。先前租约的 CPU、hard limit 与空间观察不能保证未来租约；真正 EVALUATE 入口必须再次 fail closed。这里不要求它与旧 ROG 数值 profile 相同，而是要求它与已冻结的新 Colab profile 相同。旧独审文件保持原字节，本包另附正式勘误。

## 完成范围与剩余工程门

本次没有发现资源差分引入新的科学算法或统计门变化。旧 6 臂约 31 秒的执行可作粗略成本参考，不能证明新租约、新世界、704,000 次 predict 上限一定在 480 秒内完成。任何科学超时或 seed 后失败仍保留唯一 seed、部分计数、失败身份，不通过新 key 重试同一科学阶段。

下一步是审核同 seal v2 QUALIFY 的 managed 运输与实际继承资源观察，完成一次新资格并读回完整 owner/结果，然后单独处理 FREEZE 的历史 profile 和原件 custody。EVALUATE 的完整输出归档、分卷上限以及足够剩余空间须在 seed 之前解决，不能把这份资源源码审查当作完整运输已经成功。

本次执行计数：H/provider/安装/AST/Python import/资格/FREEZE/entropy/world/model/DP/solver/native/ref 更新全部为 0。
