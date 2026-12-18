# 原生 HIA 可达性：实际 v3 身份冻结

本目录记录最终原生资格运行前的实际文件状态。候选源此前已以 `3f3dfb25cf3727cf4e9c1fdd8ba701239b568489` 发布供审查；现在四个远端实际文件已读回并核对，三份 v3 文件与候选逐字一致，旧 qualifier 的 8512 字节、`3bf08a10…` SHA 保持不变。此时 HIA 编译及 native 调用仍为 0。

最终协议是 14,599 字节，SHA256 `a6dc38686818942063052474cd5f0cba3032e2226390f803342671c18a98eb4e`。HIA 源仍为 `5a44e8fae688a46678cf44610a75661652d11f8178c9900673965dab7d31bc25`，qualifier 为 `9656fc3608135c1a5a00e1a87f764055c50d9d5a5f89d1622d5250c28d1b2146`。变更仅在已固定编译器的现有调用上启用其已有 parent_death_guard 选项，使独立 linker 在 Python 父进程消失时结束；没有改变 HIA 算法、输入图、fixture、概率支持或预期结果。

## 原未知 job 与实际绑定

原 job `1a287367f98-774e-4257` 的历史执行结果仍是 unknown。对精确 request digest 的原身份 retirement 已返回不可变 fence 的权威确认：阻止原身份未来启动；**不**声称历史已知、当前所有进程已静默或业务效果已撤回，也没有重放原身份。

只有在 fence 确认后，独立只读文件检查实际观察到旧 wrapper 及全部 15 个 v2 pins 仍一致，v3/旧 wrapper 备份/frozen protocol/qualification 输出均不存在，才执行获批的新绑定身份。新绑定 job `1a2877d3503-774e-4411` 实际 succeeded/exit0，完整 stdout 297 字节、stderr0；随后实际文件再次核验。原失败的 SSH/传输读取记录继续保留。

`BINDING_LAUNCH.json` 是原工具 text 原文，保全超过 JavaScript 安全整数的 u64 十进制。其他派生文件明确按字段归纳，不冒充整段原 wire bytes。执行身份以精确 job_id、request_digest 字符串绑定。

## 唯一资格范围

计划只编译一次并执行 388 次：66 个固定 fixture（9 正例、57 拒绝）加 322 个真实保存图。所有输入 SHA、oracle bitmap、ABI、16 个研究源和 52 个固定编译器文件都在调用前核对；每个 native 调用前后写出并 fsync 记录。错误、超时或不完整权威终态会保留为失败，不自动重跑。

322 个图来自 **同一个**已冻结候选 `root_selected/candidate_03`，完整 F32 模型 SHA256 `932b1783c795956621097a09a788be905522062d5b2371586381810e034eeac2`。每个世界的 actions 来自保存的原 Actor 合法 first-max 输出，在 independent/learned 两个 law 图共享。不是 R、BP 或其他候选的覆盖。

| 计数 | 语义 |
|---|---|
| 161 | 已曝光世界 |
| 71,433 | 每个世界只计一次的共享状态 |
| 322 | 每世界两个 law 的导出图 |
| 142,866 | 导出图节点记录，按两个 law 重复 |
| 155,240 | 所有导出图中完整合法 continuation 动作边记录 |
| 107,180 | 跨全部 law 图的合法 continuation 行 |
| 327 | 原数据 read ledger 文件，不是导出 graph 文件数 |

HIA 先验证全部边，包括未选动作和不可达部分，再只沿候选自身所选动作的正概率边传播。原概率来自冻结 JSON 的 binary64 数值无损重建，不声称原来已存二进制词；逐边与精确 Fraction 归一后的正支持等价已经绑定。该内核只输出 Boolean 可达 bitset，不计算价值、梯度或浮点 QP，也不证明全局 NDU 最优。

## ABI、资源与证据边界

拒绝时不写输出的保证限于有效、可访问、不重叠的借用范围，且没有外部并发修改；不覆盖非法野指针、进程被强杀或敌对可写研究目录。输出尾 padding、root>0、最大节点/边、±0/subnormal/NaN/Inf、重复边、非法未选行和五种 ABI override 都在固定 fixture 内。

60 秒 CPU 是每进程 RLIMIT_CPU，不是进程组总 CPU。linker 另有 30 秒调用期限，启动组由外层 90 秒 wall timeout 加 2 秒 termination grace 约束；h 另限 100 秒。单 CPU affinity 与 512 MiB 地址空间限额来自已审 launcher。没有修改在线服务、全局网络或系统配置。

本次资格新 Actor、策略价值 DP、世界、质量 episode、统计槽均为 0；即使全部 native 样例通过，模型准入仍为 false。后续实际结果另行记录，不事后覆盖本次冻结状态。
