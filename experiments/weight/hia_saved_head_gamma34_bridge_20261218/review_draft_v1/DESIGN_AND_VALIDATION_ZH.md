# MCP saved-head 原生 Gamma34 接入：待审源码与验证范围

状态：RECONSTRUCTED_REVIEW_DRAFT_V1。尚未格式化、编译、运行测试或启动 MCP。离线前本地 674 源文件全部与已合格构建 manifest 逐 SHA 相符；本次新审阅源从远端已资格原件及会话完整编辑内容重建，独立版本，不假称已逐字核回不可读的本地新树。原 server 完整固定 version 分三块读回；准备阶段仍须标准 SHA256 核对全部674基础源。

## 已核的真实调用链

原 `weight_cohort_saved_head_trial → run_native → data::prepare → exact::Screen::new / decide` 在运行时用 Rust BigInt 完成 71,433 个稳定性判定。原消费者没有消费外部 stable mask；不能把本次变化描述成替换外部 mask 校验。原 scatter 还使用 zero Screen 再取 first-legal action。本修改将前者替为合格 Gamma34 ELF；后者改为仅在 unresolved 原生输出上的有限 u64 顺序 guard。

## 新的有限消费者合同

- 固定 BP4 完整 checkpoint、完整候选 checkpoint、4 tensor layout、header/body/B 字节以及各自 immutable cohort generation。
- 旧 161 world source manifest、逐 world H/q/mask/action/terminal SHA、实际旧 dot γ100 资格、H 范围和 dyadic underflow 前提均保留。
- 先读完并验证全部输入，冻结 18 个 Gamma34 wire 的 extent、offset、SHA；然后执行 17 × 4,096 + 1,801 = 71,433 native screen rows。
- 每个返回值必须成功、输入和 canary 不变、MXCSR 正常恢复；每行 action 必须等于已冻结原 BP4 action，stable 必须为 0/1，4080-byte scratch 必须全部为零。
- 18 个有序批全部通过才组成完整 stable mask。runtime 不读取旧 external stable mask，不运行 BigInt/Fraction stability，旧 exact module 仅保留在 cfg(test) 的历史 reference tests。
- 实际 unresolved ≤ 2,048 才构造候选 Q147 + 原 H + 原 q0/q4/q5 + mask 的 head wire，执行原合格 head 和 argmax ELF各一次；全策略 SHA 必须等于调用前固定的 contract。
- budget 允许 0、18、20；0 在两个 checkpoint native parser 之前拒绝，18 可处理全 stable 候选，若需 head 则完整筛查后拒绝并恢复。D 的资格矩阵使用 20。T 的 5,970 unresolved 不扩展本消费者上限。
- 每个调用先落原子 started 再执行；screen ordinal0..17，head18，argmax19。请求 v2 但 journal 和 inverse 的 v1 命名空间不变，旧同 key 的原请求不可能静默成为新执行。原 retained owner、完整父版逆向恢复和 unknown 不重放语义保持。
- Profile v2 额外绑定 screen ELF 和完整 stage2 RESULT 的固定 SHA、4096 rows、256KiB buffer cap；不改生产 HIA v9、线上模型或 compiler。

## 证据和计数口径

D 的预期仅是已知全策略相等，不是新的泛化收益或 planning adoption。D planning=false 永久保留，quality_admission=false。
18 screen calls 与 71,433 rows 是本次消费者的真实新调用；1 head +1 argmax 仅覆盖323 unresolved。不得称重复全 71,433 dot oracle/Actor/DP。
MCP session 另有 no-op anchor、D patch 和 inverse 三次 F32 patch native receipt。正向消费者有两个 snapshot parser；零预算拒绝没有这两个 parser。原 owner 分支解析器合计另五个，因此本矩阵预期逻辑 parser 数7，属于源控制流推导，不是 OS 追踪。
分开记录 screen/head/argmax/patch 的实际 returned receipts；中断时已证实计数只是下界。

## 仅一次验证计划，尚未授权

源码格式化：仅冻结副本一次 rustfmt，先 create-only 原子 gate；禁止绕过未知 gate。
构建：desktop 既有离线 Cargo registry/target；main build1 + filtered-test build1，5个新 consumer packing/decode/guard tests，--offline --locked --all-features，test线程1/retries0。不宣称全 release/default-features gate通过。
既有 cache 需要4GiB可用磁盘，预期最多新增2GiB；不在本地创建 target。两个 build 的 CPU1500 是逐进程，cgroup CPUQuota200% +1600s/5s grace 才给出聚合物理边界；报告实际 cpu.stat/memory.peak。
实际 MCP：构建二进制 pin 后另冻唯一协议，1 session、10 tools/call（含两次已完成同key复用），18 screen +1 head +1 argmax，3 patch exports，7推导parser；无编译、Actor、DP、dot oracle、优化。
MCP CPU90 是逐进程；cgroup CPUQuota100%、MemoryMax2GiB、wall240+5grace，outer260。每进程AS2GiB、CPU affinity0、TasksMax64。保留全部终态和失败，不重启未知会话。
记录 inputs/prepared/policy JSON实际 bytes≤512KiB。实际 crash injection 未执行，仅保留静态 recovery 审阅范围。

## 已合格不可变依赖

Gamma34 ELF SHA160a8d6f14451966c6c6b0287b031ef577382dfded445762cce758fbbdd184a9；
stage2 RESULT SHA8418f692c6f693441a4049faae09e1af0ae3694623e80d5040bf53c2279d2207；
stage2 protocol SHA f46b9963cc02ca396119c98a98b5372ac19a3546aca48177ceaa38c80a8bff38。
qualified source manifest SHA807d0de5ee66c9160724d0a459d0d211dbf52487f21bd86afdeee9d0509c8bb2；
原674源17,930,242B均匹配。

## 版本和重建限制

本 v2 runtime profile 明确要求额外 screen 路径和资格。旧 v1 二进制/profile/journal 保留；新配置遇到旧请求应拒绝身份漂移。没有声称把任意历史 v1 中断任务自动迁移到新实现。新 v2 内相同请求的完成复用与 started 未终态的同 inverse 恢复沿原 owner 实现。
本次早期预算报错增加 native 单词，便于继承拒绝检查；行为未改变。Rust 源完整，模型-facing server 描述同步；stdio driver 的 v2 源仍待准备，并非已执行验收。
