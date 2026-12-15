# 原生 WSP domain gate：真实历史事务的六步执行与独立完整复核

## 结果

同一已构建并通过 52 项 ABI/拒绝测试的 HIA 原生 gate，实际消费了 AXIS1 的历史科学和物理事务原件。INSPECT、PLAN、EDIT、VERIFY、ACCEPT、ROLLBACK 六次新调用全部返回完整 unsigned64 值 1024；每步的 1,024 字节状态和 2,048 字节事件都已完整记录。科学阶段 wall 为 0.5570966169470921 秒、CPU 为 0.425749462 秒，owner 为 0.6272742860019207 秒，单次执行后正常收割。

这次执行推进的是原生事务门与真实证据之间的连接。消费的历史包括 192 次 NDU 原生测量、11 次旧 controller 调用、2 次旧物理 patch 和 26 条事务 ledger；本次没有重跑这些科学内核，没有执行新模型/DP/训练，没有再次修改模型权重或写入生产槽。

## root 独立字节复核

完整归档为 518,218 字节，SHA256 `6fb2e263ac1677ac8a669b846e2cc44799add4e3cd3519acb4c8717779375361`。root 已取回全部 34 原件（逻辑 513,528 字节），检验 ZIP 每项 CRC、原始 SHA256、26 个科学 manifest 项及 owner/H 完成链；私有 Git commit `2b6f60d880076666269efe4e6cbd6b06adec9f52` 的归档也已完整回读。

独立 JavaScript 复核使用 BigInt 重做 12 个有理数区间的精确 floor/ceil、signed64 范围与 Q32 序列化；逐字重建六步期望状态和每步事件头、receipt 链、24 个绑定以及只读输入。七个新增 authority 对象从原始 JSON 切片直接重哈希，避免 JavaScript Number 对超大原始整数的舍入损坏。

旧 controller 的 INSPECT 阶段正确保留六个候选/计划/patch 字段为零，PLAN 后填入；新 domain 事件则从起始绑定完整候选身份。独立校验按原始阶段语义验证，不把两个布局当作完全相同的字节状态。

## 精确风险门

四个群组的 ΔJ、lower-CVaR、ES0 区间来自已认证的原始完整科学输出，向外转换后仍判定 PASS。下表为方便阅读的十进制显示；机器判断使用精确整数端点。CVaR 上端采用原始完整 16 根混合分布的精确差值，下端来自原生 LPM 证明。

| 群组 | ΔJ 下界 | ΔCVaR 下界 | ΔES0 上界 |
|---|---:|---:|---:|
| iid/learned | 0.0509939110 | 0.0292607991 | -0.0261282539 |
| iid/independent | 0.0509549270 | 0.0286905663 | -0.0259869020 |
| ood/learned | 0.0305815069 | 0.0573112874 | -0.0135060782 |
| ood/independent | 0.0297578936 | 0.0533309404 | -0.0126156630 |

因此本次没有利用有利的浮点舍入跨过接受阈值。具体 12 个区间、signed Q32 端点、六个状态哈希见 ROOT_FULL_REVIEW.json。原有科学证明仍以原始 executor、固定源码、数值配置和全状态结果为信任边界，本次未重新计算全状态 DP。

## 回滚状态语义

最终阶段为 RESTORED，序号 6，active generation 与 high generation 均为 3，epoch 为 2，revocation 为 1，active artifact 恢复为原始 parent SHA256 `f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd`。这里的代数属于新的隔离历史审计命名空间，不能解释为生产槽的代数。

候选 generation 字段 2 保留为审计信息，parent generation 字段为 1；不能描述为新 gate 已清空所有候选字段。旧物理事务的最终 pending 已清空，是另一条独立的历史事实。新 gate 验证了恢复到 parent 内容时分配新代数，避免复用旧 handle。

## 完成边界

已完成真实历史证据驱动的原生六步闭环、精确风险编码与完整字节留存。尚需生产 ModelStore 的持久事务和进程崩溃恢复接线、实际宿主 adapter 的构建测试、以及新世界上的独立质量比较。现有 gate 不自行决定最优参数，也不能将历史接受结果当成留出泛化结果。

完整原件目录：`research/wsp_live_audit_20261213_5177/domain_real_history_originals_v1`（private heptatrader）；公开原始结果元数据在 runtime commit `1e25f58aa170527f5c509a650a3b163db125a059`，资格结果在 `4944ba89a9e56a0968f6d39fddce2a2966e3bcee`。
