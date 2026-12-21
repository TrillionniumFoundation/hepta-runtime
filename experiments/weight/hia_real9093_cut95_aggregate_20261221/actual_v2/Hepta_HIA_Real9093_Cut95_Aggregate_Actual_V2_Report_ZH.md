# HIA 真实 9,093 cut 与 95 族聚合：V2 实际通过及完整成本

## 结论与范围

根节点以冻结 V2 身份唯一执行，正常 exit 0：**9,093 次新 midpoint cut、95 次新 rank aggregate 全部通过**。每条 cut 的完整输出包含与旧实际 H26 请求逐字相同的 480 字节输入，随后才允许复用那次旧投影输出。95 个聚合入口各处理完整 319 状态；30,305 组局部 inner/outer 区间、95 组全局区间、完整工作区与首个严格收紧 witness 均与原保存结果一致。

这是固定原 563a 参数族和保存 H48/掩码下的实际机器组合验证。本次没有选择参数或 checkpoint，也没有调用 Actor、价值 DP、solver、训练、重新编译、重新运行 H26、inverse-add 或行构造器。`complete_planner_qualified`、`quality_admission`、`production_admission`、`live_MCP_supported` 和通用机器 refinement 均保持 false。

95 个实际聚合族的 inner 与 outer 全局区间都非空；另 52 个原几何空族保留既有空域身份。这里的非空是各单坐标族的约束结果，不表示已构造可部署模型、允许同时编辑多个坐标或实现全局 NDU 最优。

## 同一输入的原字连接

| 部分 | 本次实际动作 | 连接与验收 |
|---|---:|---|
| 原父 / H48 / 完整 STATE | 读取既有原件 | 563a 父、319 状态、95 轴、掩码与原 producer 资格链固定 |
| midpoint cut | 9,093 次新目标 | 8,901 product、192 bias；完整 544 字节输出与旧输入序列化相等，N/D 工作区相等 |
| H26 F32 投影 | 0 次新调用 | 只有完整 480 字节请求同一后才消费对应旧实际输出，共 9,093 次复用 |
| rank aggregate | 95 次新目标 | 每族全 319 状态，完整 10,272 字节输入 / 10,400 字节输出 / 128 字节工作区 |
| 原局部、全局结果 | 保存字节比较 | 30,305 局部 pair、95 全局 pair、原 witness 和 empty-state 信息全部一致 |

原参数父为 `563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86`。两个不同层次的身份现被明确区分：

- 原 147 族报告：`5ee65e47f1c4182ad38052b3bec9ced1601a1e4d0a9cf8aab0ac37b48c0356ce`。
- `GEOMETRY_DOMAINS.json` 完整原字：`e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be`。

`ALL147_INVERSE_RESULT.geometry_sha256` 使用前者；geometry decoder 和 STATE header 使用后者。V1 把两者错误地要求相等；V2 修正的是这一调用者身份类型错误，原保存数据、ELF、数值合同和资源门均未更改。

## 本次实际机器与保全证据

实际复用 ELF 为 71,696 字节，SHA-256 `d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712`。加载一次；本轮生成、assemble、verify、emit、link 均为 0。标准外部 imports 仍明确是 `abort`、`memset`。源码路径推导出 18,376 次 memset，不把这个推导数冒充独立 instrumentation。

实际计数包括 9,188 个完整 u64 返回；27,564 个映射全部关闭，9,188 次只读输入门完成；36,754 次 fegetenv 与 18,376 次 fesetenv 意图和返回一致。每次目标前后完整 MXCSR 保存以及原调用者环境恢复均通过，不只比较 rounding mode 位。

六个实际 frame 分片共 **18,137,712 字节**，保留完整有效输入、输出与工作区；其中有效 buffer 内容为 16,961,264 字节。CALLS 为 2,352,192 字节，包含全部返回、计时、物理位置和四份 fenv 原字；EVENTS 为 588,224 字节，完整 18,381 条意图/结果顺序。全部原始文件都在完整归档中。

完整映射 canary 由实际 worker 在压缩为固定格式前观察；正常记录可无损重建固定 canary 区。after-only 检查不是第二次 live 内存观察。每条 cut 的 M/T/C 工作槽全字保留，但本次没有为它们重新计算独立算术参考；实际额外检查的是完整输出及 N/D 与旧 H26 请求相等。95 个 aggregate 的整个工作区都与原摘要序列化相等。

after-only 逐文件核过全部 25 项原 manifest 载荷、21,276,652 字节，另将最终 manifest、launch、completion、claim、根节点工具原件及来源一并归档。131 个冻结输入共 55,269,019 字节再次逐字核验，实际 before/after 输入报告完全一致。采用已完整审阅的保存字节 checker 重读实际全部 frame；这是 source-bound 字节复核，不声称新增一套独立数学 oracle。该复核没有导入或调用目标、RealPlan、旧 decoder、参考算法或 native loader。

## 原失败保留与资源计量

| 实际请求 | 父 CPU / 秒 | wait4 子 CPU / 秒 | 父子合计 / 秒 | 终态前 launcher wall / 秒 | 新目标返回 |
|---|---:|---:|---:|---:|---:|
| V1：错误比较两类 SHA | 0.661135229 | 1.187591 | 1.848726229 | 1.786637641 | 0 |
| V2：显式分开两类 SHA | 1.136599749 | 3.236329 | 4.372928749 | 4.288938036 | 9,188 |
| 两次请求累计 CPU | — | — | **6.221654978** | 不累加为并发墙钟承诺 | 9,188 |

V1 正常 exit 1，一次 byte-plan 已进入但未返回；ELF load、buffer、目标和 reference 均未开始。V1 的失败结果、claim、源、工具原件和原准备包保留，未重写为成功。两轮都没有 cleanup、unknown 或自动重试。

表中 CPU 用保存的 parent 与 wait4 user/system 十进制分量相加，原 JSON 浮点文本也原样保存。V2 子进程 wall 为 3.323406460 秒，worker 自报 CPU 为 3.113650461 秒。目标观察窗口 CPU 0.171656552 秒、wall 0.191701208 秒属于带 fenv/ctypes 等观测的嵌套窗口，不能作为纯 kernel 成本或再与父子 CPU 相加，也不能据此宣称加速比。

完整 after-only 复核及本次归档另记录 CPU 1.698218366 秒、wall 1.717393234 秒；它不在上表两次执行请求的分母内。这些记录也不是全项目、全 Agent、Git、Library 或早期 H26/H40 资格的累计成本。

原限额始终保持：CPU soft/hard 30/31 秒，父加 wait4 总 CPU 门 30 秒，child/parent/outer wall 40/45/55 秒，1 GiB 地址空间，child 单文件 4 MiB，worker 总 24 MiB、整体输出 32 MiB。原始保全上限不依赖压缩比；实际完整打包后才记录 ZIP 大小。

## 可复核的终态和持久归档

| 原件 | 字节数 | SHA-256 |
|---|---:|---|
| RESULT.json | 7,750 | 5dfac97758818a2150b948194feb619afaba1c82d8357f84e5113fb178727e6c |
| LAUNCH_RESULT.json | 2,401 | 66db6bb9b29e99dffbe643de0457bb18930c3b0cc359f8df32fb8071dcddbf96 |
| COMPLETION.json | 406 | e3c48c909be5dd7094a6204d36efb0f46eb98207f78a8510774e5db9f8886bcd |
| ACTUAL_FILE_MANIFEST.json | 4,069 | cc3148035676506aa472d6afaf01d593d89840233c1c2c899703c62a1c7ee752 |
| ACTUAL_FULL_BYTE_REVIEW.json | 2,522 | 12c48e92db551edbfa7996388379791c6991becdcdaff6be64f3254d6db8a9ce |

根节点原执行为 `f3e428 / session65402 → af74a3 / exit0`，原始工具和准入均收在完整包中。

完整 63 成员归档 **Hepta_HIA_Real9093_Cut95_Aggregate_Actual_V2_Full_Originals_20261221.private.zip**：6,773,258 字节，SHA-256 `efd582f8b27dbd64a49fa71da48afa3022f8dae32c711a7d26680f282c0d62d0`，未压缩载荷 27,281,495 字节，CRC/SHA/全字回读通过。该包包含实际原件、源码、完整 V2 准备嵌包及完整 V1 失败嵌包。

Library：`libfile_fde3_f-c772f02c8b58819191d6d663093efbc1_8da960a3c0b48191a74898256d846263`，版本 0；返回身份、版本与本地 xattrs 均核验。V1 失败原 Library 为 `libfile_fde3_f-2beb5e9724708191aba3edac422a9b19_8da960a3c0b48191a74898256d846263`。

这关闭了固定真实输入下 midpoint cut、旧投影原字复用与全局区间聚合的有限组合资格。剩余的完整原生规划编排、候选构造、实际质量验收与 owner 事务接合仍须各自明确来源和合同，不能从这些成功记录自动置为完成。
