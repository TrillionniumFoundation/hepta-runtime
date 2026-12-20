# 原生 F64 Q147 头与参数补丁：27 项功能资格

**2026-12-20 实际完成 27/27 固定原生调用，全部通过。** 同一次执行还通过 4 项精确预算用例与 8 项事务核心检查。本次使用独立的 F64 参数 ABI，直接读取和写入 64 位参数字；没有把现有 F32 profile 改名后当作 F64 支持。

这是有限功能资格。实际 13,452 个保存状态的动作迁移、真实 Rust/MCP owner 发布、NDU 模型质量和生产准入仍未由本次执行取得资格。后续真实候选优先使用已冻结的量化稳健新点与旧 qualified F32 参数→F64 算术头，避免同时对两个候选重复完整状态验证。

## 实际验证了什么

| 范围 | 实际结果 |
|---|---|
| 头部调用 | 13：4 项成功用例，共 6 行；9 项拒绝 |
| 参数补丁调用 | 14：forward/inverse 各 1；12 项拒绝 |
| 独立参考 | 4 个头部参考、2 个字节补丁参考 |
| IEEE 整数参考原语 | 864 次乘法、882 次加法；不调用宿主浮点头 |
| 完整输出 | 6 项成功输出逐字节符合独立参考 |
| 拒绝输出 | 21 项拒绝均保持完整输出不变 |
| 只读输入与 canary | 27 项全部保持 |
| 浮点环境 | 81 次 fegetenv、27 次恢复；逐调用 MXCSR 一致 |
| 事务核心 | 8 项检查，复用两次真实补丁输出，不新增 native 调用 |
| 源码入口计数 | 所有 21 类观察计数符合冻结上限 |
| 编译 | 1 次 assembly、总 2 次 emit、1 次原 wrapper、1 次实际链接 |

完整原始 fenv 字节被保存；资格门检查的是 MXCSR 一致性，不宣称整个 fenv 每个字节不变。原生 1,746 个浮点原语是依据固定源和成功行数得到的操作计数，不是硬件指令 trace。

头部测试覆盖非 F32 可表示参数、独立 bias 加法、顺序消去、渐进下溢及 halfway-to-even、参数绝对值上界。输入旧 F32 magic、截断、错误 owner 或 generation、NaN、越域隐藏状态、末列非精确 +1、空合法动作和超参数界均被拒绝。

补丁测试保留全部 49 个 Belief 字，支持非 F32 字、subnormal 和 signed zero 的逐位 forward/inverse。验证所有 before 字及完整记录后才开始写输出。错误 before、重复位置、owner、generation、偏移、NaN、数值上界、Belief 越界编辑、截断、旧 schema/宽度和 generation 溢出均拒绝。

## 事务与回滚的准确范围

事务核心验证完整 196 个 F64 字，绑定原 gzip、目标 gzip、owner、generation、问题、请求、native snapshot/header 和实际输出。逆变换返回保留的原 gzip 字节，避免重压缩改变原件。

本次使用两份冻结的合成 gzip 运输工件；不是把真实 R3 或正例模型改写后回滚。真实原子发布能力由外部 owner 提供，本次没有安装或调用 Rust/MCP owner 发布端。模拟的单次 ConnectionError 只验证未知返回不自动重试，不构成真实崩溃恢复资格。

精确步长预算使用 F64 的 2^-1074 整数格和平方范数。4 个直接预算用例与 2 次事务 prepare 合计 6 次实际 helper 入口。该预算不取代原始模型约束或 NDU 质量门。

## 实际资源成本

| 观察量 | 数值 |
|---|---:|
| worker 自身 CPU | 2.030582 s |
| worker 已回收子进程 CPU | 0.155352 s |
| wait4 完整子进程 CPU | 2.211345 s |
| worker wall | 2.043465229 s |
| 从 fork 到子进程终态 wall | 2.242800583 s |
| launcher 全程 wall | 2.944566555 s |
| launcher 自身 CPU | 0.941724 s |
| worker 最大 RSS | 49,044 KiB |
| 采样进程树 RSS 峰值 | 50,221,056 B |

worker 自身与已回收子进程 CPU 合计 2.185934 s；它和 wait4 是重叠观察，不能相加充当总算力。没有 cgroup 聚合峰值测量。

执行保持 CPU 8、nice 15、每进程 AS 512 MiB、30 s 完整 CPU 终门、45 s 子树 wall 和 55 s 外层终止。跨 session 子进程使用 PPID 闭包与 pid/start-time 身份跟踪。唯一持久 CLAIM 已写入 workspace，临时目录丢失也不会授权重跑。

## 固定身份与原件

- 执行 key：wsp601614-f64-native-bridge-functional-20261220-v1。
- 协议 SHA256：87eea5862326dfe7b9bc543490e3d8f311f396d136df55e3ce355877c3189b18。
- 实际 ELF：42,664 B，SHA256 a9198b3b9a10478897af5bdf5d51de48dab1a6f176da563efef495fd65d0e49d。
- Worker RESULT：16,203 B，SHA256 11614f3e871a694dbf9eac5f420b4b0e07d0134841846029d1f60e86873f2380。
- 27 项 CALL_RESULTS：27,436 B，SHA256 333815e49c748882be8a8e7d0b47e340bd01188178abd1d0900260545995a850。
- Launcher RESULT：4,171 B，SHA256 286ba25e431549e7ab637e807134faa5397df7bb1b8c9c11e56ccba2d04bd60e。
- 完整证据包：455,426 B，SHA256 52dcde6cc0e5c4b47b00fb8c98cfecebc5cca4bcd6c4a4c250a2fb537d6bd086；235 个清单文件、236 个 ZIP 成员全部逐字回读。
- 完整证据 Library：libfile_fde3_f-4eeb9b6e535081918202cad2cc628245_8da960a3c0b48191a74898256d846263，版本 0。

源代码、52 文件原编译器闭包、全部合成输入/参考、ELF、实际输出、命令日志、进程采样、持久 CLAIM、原审阅与回执均在完整证据包。保留原 27 项终态，不重跑旧 24/59 项或 684 源构建。

本次真实 checkpoint 读取、Actor、argmax、DP、优化器、训练和真实 owner 发布均为 0。功能资格为后续原生编辑提供基础，不能直接作为模型收益结论。

