# 原生 HIA 正概率可达闭包：388 项实际资格通过

固定源代码和协议在 Runtime `51f1490e53997b78a56b886fdb8e19bbae9738d3` 完成 Git 冻结后，唯一资格任务实际执行成功。权威控制器记录 succeeded、exit 0、完整且持久的输出、确认发布的终态，并且没有 timeout。388 次原生调用均返回；逐项结果与预声明期望一致。此结果闭合的是 **已冻结候选自身的正概率可达闭包计算**，模型准入仍为 false。

## 执行身份与实际结果

| 字段 | 原始观察 |
|---|---|
| 协议 SHA256 | `a6dc38686818942063052474cd5f0cba3032e2226390f803342671c18a98eb4e` |
| 唯一 job | `1a2878c6bf1-774e-4488` |
| request digest | `b159c0c2aa0cd8fb753e1bdba01226a333a42b0f8a30885cd65cd90a09f3200c` |
| 编译后 ELF SHA256 | `6a57e6d469f9608c9be966c7ab629341d19ab6ad4c8f745bcb9f362789a3bab8` |
| ELF 大小 | 34,472 字节 |
| 固定编译实现 SHA256 | `fa3a1064a78f0a3c292e42cee36453e6627366c23e39793dc3db17e9308334f9` |
| 原生调用 / 已返回 | 388 / 388 |
| 真实图 / 正例 fixture / 拒绝 fixture | 322 / 9 / 57 |
| 成功输出与预期 bitmap 相等 | 331 / 331 |
| 拒绝时完整输出不变 | 57 / 57 |
| 完整 input snapshot / 两侧 canary 不变 | 388 / 388 |
| 原控制器 stdout / stderr | 1,256 字节 / 0 字节 |

运行时间的原始 UTC 区间是 2026-12-18 05:07:46.057994 至 05:08:12.577640，换算用户 America/New_York 时区为 **2026-12-18 00:07:46 至 00:08:12**。文件夹保留原研究日期后缀 20261217，不改写实际运行日期。

`compile_seconds = 5.886510156095028` 是从 qualifier 开始、经过完整源/输入预检、assembly、emit、link 后的累计 wall 时间，不是单独编译 CPU。整个 qualifier 的 `wall_seconds = 26.519647763110697` 包含逐调用前后记录的 fsync。

388 个 per-case 测量窗口相加为 0.1695402842015028 秒，最大单窗口为 0.008361516986042261 秒。这些窗口包含 native 调用及随后的输入/输出回读、canary 检查和输出哈希，不包括全部 durable 日志开销，不能据此宣称纯 kernel 延迟、总 CPU 或训练加速比。本阶段没有运行训练对照。

## 322 个图准确覆盖什么

策略端点只有完整 F32 候选 `root_selected/candidate_03`，SHA256 `932b1783c795956621097a09a788be905522062d5b2371586381810e034eeac2`。动作来自各世界保存的原 Actor 合法 first-max 输出，独立 law 与 learned law 共享这份动作。

161 个已曝光世界共 71,433 个共享状态；每世界两个 law 形成 322 个图，因此序列化的 node records 为 142,866。155,240 是所有图的完整合法 continuation action-edge 记录数，107,180 是合法 continuation 行数。它们不是 selected-edge 数，也不是多候选计数。原始数据读取账本共 327 份文件；新导出的 graph/bitmap 有自己的固定 manifest。

这一次没有覆盖 R、其他 BP 轮次或所有 A3 候选。没有新 Actor、planner、策略价值 DP、质量 episode、世界或统计槽。positive-reachability 只说明候选实际动作下哪些状态可达，不等于该候选通过未知分布或部署准入。

原概率词由冻结 JSON binary64 数值无损重建。Exporter 已逐边将 raw probability 与 `Fraction(float(p))` 及其行归一后的正支持绑定，归一不会改变正支持；这不意味着 HIA 做了概率归一或验证了环境 law 的真实正确性。

## 本次真正执行了 HIA 原生代码

HIA 源 SHA256 为 `5a44e8fae688a46678cf44610a75661652d11f8178c9900673965dab7d31bc25`。实际 BUILD_RECEIPT 声明 profile `hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1`：直接生成机器码，使用固定 GNU ld 链接，没有 C、Rust、LLVM codegen，没有 fallback，也没有 Rust reference 算法代理。

ELF 的唯一动态导出为 `hia_positive_reachability_v1`，未解析外部导入为 libc 的 `abort`、`memset`。动态调用通过预声明的同步 borrowed pointer/length ABI。编译回执保留原状态 `native_emitted_not_executed` 和当时的 `native_execution_qualified: false`；后续 388 条实际执行回执单独证明本次资格，不能回写编译阶段的旧状态。

编译 command log 的两次 linker 操作均实际返回 0，并带有固定编译器已有的 parent-death guard。这里确认了该选项实际参与正常构建，不把它扩展为所有强杀情形的独立故障注入验证。

## 边界行为与源码约束

内核使用整数与 IEEE 位分类。它先限制 N/E，校验完整 header、所有 node、CSR 和所有 edge，然后才写输出；包括未选动作与不可达部分的边也须合法。所选动作必须位于 legal mask。所有边必须严格向后、跨一个 tick、没有重复 source/action/child。只有有限且非负的概率词被接受；±0 不传播，正 subnormal 可传播。

在有效输入上，root 先被标记，再按拓扑索引、仅沿该候选选定 continuation action 的正边传播。所选终端动作不会遍历后继。输出 padding 必须为零。N=4096/root=4095 和 E=16384 的上界正例、零与非有限概率、未选行错误、逆向边、重复边及五类 ABI override 都包含在原固定 66 fixture 中。

57 个预声明拒绝均返回原期望状态，完整 output 和 input snapshots 都不变。该承诺限于有效、可访问、不重叠的 borrowed range，且外部没有并发修改；不声称野指针、强杀或拥有研究目录写权限的敌对主机也满足原子性。编译器、linker、loader、libc 与硬件仍在受信任边界内；没有整门语言内存安全或后端 refinement 证明。

资源约束仍为 per-process CPU60 秒、单 CPU affinity、每进程 512 MiB 地址空间、linker30 秒调用期限、外层90 秒 wall 加2秒终止宽限以及 h100秒期限。不是进程组总 CPU60 秒。实际运行没有触发超时。

## 证据、恢复历史和剩余范围

完整 CALL_RESULTS 原文件为 147,722 字节，SHA256 `a966ef13370659a4633b49066f3bedaa814cd9cea0c95ee91d64aecf7ea4147d`。通过同一文件 version 的三个连续 chunk 取回，每块独立 SHA256 和最终长度均复核。388 个 unique name、连续 ordinal、所有 status、66 fixture 顺序与 ABI override，以及 input/canary/output 条件已用保存数据重新检查，新增 native/模型调用为 0。

原始 RESULT 与完整控制器 stdout 的解码 JSON 一致；原控制器 launch text、权威 terminal text、BUILD_RECEIPT、COMMAND_LOG、START、LAUNCH_ATTEMPT、全部 CALL_RESULTS 和派生审核都在本目录。原 launch text 保留 u64 整数的十进制字面量，派生 metadata 不冒充原 wire 字节。先前的读取超时、SSH closed 和一次 multi-file read 失败也保存，后续始终对同一原 job 只读收集，没有重启原生任务。

最早 guard 任务的历史执行结果仍 unknown；原身份 future-launch fence 不等于历史已知、当前全局 quiescence 或撤回业务效果。这一历史已在 freeze 目录完整保留。

**尚未宣称完成的事项：** 本提交包含完整原结果、build、调用结果及控制器回执；ATTEMPTS.jsonl 和 ELF 原件仍在固定远端隔离目录，后续归档窗口才收取。新的完整 Library 包尚未创建。本 kernel 尚未注册为生产 MCP 的调用接口；它也没有迁移浮点 ridge/QP、精确价值计算或全局 NDU 最优规划。已有 MCP/HIA 参数 owner 的编辑、恢复与本次 support kernel 是分别通过的软件组件，不能把组件资格合并成模型质量或生产部署成功。
