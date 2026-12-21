# 固定 Q147 行构造器：唯一 36 项正常功能资格

当前状态为准备完成后的 SOURCE_ONLY 请求；本文不表示已经编译或调用新目标。原 48、9093、18117 的已完成资格不重跑。根节点审阅最终原字请求后才执行一次。

## 来源和新增范围

目标 `hia_fixed_q147_rows_v1` 的源级 ABI、数值域及 12 Python 源已独立审阅。V2 只修正第 14 号 bias-last 字面例：乘积顺序为 +1、−1，其余为零，偏置为 2^-53；正确末尾加偏置得到 2^-53，而提前加偏置得到 0。36 例和预算不变，目标生成器未改，V1 原件保留。

已获单独准入的 source_text 恰调用一次，保存 23,089 B / SHA b36cbad315dfdebd5d97b3b1afb3386d73834275ef202dd386e5f97ed9c11088，552 行、4 个函数，CPU 11,172,523 ns。该准备成本独立记录，不在本次执行时重新生成。

复用原 52 文件 F64 compiler 闭包，完整实现摘要 1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275。本次唯一 assembly=1、verify=3、emit=2（含 compile 内部再发射）、compile wrapper=1；正常 linker --version 一次、实际共享库 link 一次。两次 emitter 对同程序派生的机器字节必须相等，这是原 compiler 的准入路径。本次仅导出一个借用三 buffer 的目标入口，内部三个 helper 也是 buffer 函数，不作为额外 scalar 实验。实际完整 export 表须恰等于目标，未解析 imports 仅允许 abort。没有 general math 回调。

## 实际次数与算术

恰一个 factory 返回 36 固定用例；18 正常语义、18 全输入预检拒绝。正常语义共 17 个单状态加 319 最大状态，336 状态、1008 个行。每行 48 次独立 RN64 乘法及 49 次原顺序 RN64 加法，因此参考与目标各对应 48,384 乘和 49,392 加。目标内部的次数由固定控制流和输入规模推得，不冒称逐 opcode 动态探针。

独立 reference 调用 36 次，拒绝例不作 FP 算术。保留原整数/Fraction exact_rounding.py，不调用机器浮点求期望；Arithmetic.take 的总上界 393,120，包括每次乘加四个计量入口和最多每行一次 neighbour 的两项。实际各入口和归一化分子/分母最大位长分别输出。compiler 的函数入口计量仅在 compiler 段启用；不对整个 Fraction 参考安装全局 profile。

恰 36 次目标 ctypes 调用、ELF load 一次；restype 为完整 u64，低 32 位匹配期望且高 32 位必须为零。target 之外没有 helper 调用、旧 inverse/projection、模型、Actor、DP、训练、优化、MCP 或真实 checkpoint 调用。source-only 的 connect_saved_inverse.py 只随输入绑定，本次不调用。

## 三份完整映射与浮点环境

每例独立分配 input、expected-header、output 三 mmap，前两者 mprotect 为只读；总 108 分配/关闭及 72 次只读设置。保存完整页而非仅 body，所有前后 canary、页尾、原 input、output 初始 0xa5 均在文件中。每例保存 initial/reference/native 三个 frame，共 108 文件、4,233,984 B。最大 frame 974,912 B，小于单件 4 MiB。拒绝例全部 actual frame 必须等于 initial frame；正常例 actual frame 必须等于完整 reference frame。

平台固定 Linux x86_64、little endian、LP64、4096 B 页及当前 glibc fenv 的 32 B 结构、MXCSR 偏移 28。所有平台二进制完整 SHA、实际 uid/gid/mode/nlink 单独绑定，不要求平台文件属于任务 euid。无目标 import 的全字预检先完成。

初态要求 FE_RNE、gradual underflow、全部 FP exception masked。每例依 ordinal%4 选一个有效 MXCSR rounding mode，保持 masked/gradual，然后调用实际目标。研究后端每个 FP 指令内部安装自己的 RNE 并恢复完整 caller MXCSR。每例 get original、set valid mode、get before、get after、restore original、get restored；4 get/2 set。另初末两次 get，总 fegetenv=146、fesetenv=72。只声称完整 MXCSR 保持和恢复，不声称全部 32 B fenv 逐字相同；全原字照存。四合法模式属于正常数值环境资格，不是故障或崩溃测试。

## 时间、CPU、内存与输出

父子均 CPU soft45/hard46 秒、AS 1 GiB（逐进程，不冒称 cgroup 合计）；子 FSIZE4MiB，父 FSIZE32MiB。父用原已审 proc PPID 闭包及(pid,start_ticks)跟踪跨 session linker，名义50ms采样并每秒保留样本。至多 worker 加一个同时活动 linker、累计 worker 和两个 linker identities。采样父+descendant CPU 达45秒或 worker wall60秒时只清理该任务已知进程；这只是普通限额监督，不安排任何人为异常测试。最终通过还必须实际 parent+wait4 child CPU≤45秒、child wall≤60秒、无 cleanup。worker55秒 alarm，最外层70秒 timeout；独立最终 collection 只报告实际总 wall，不冒称硬60秒覆盖取消后的收集。

worker 保存总量上限24MiB，至少512KiB保留给终态；每文件 cap 在协议逐项固定。已知完整 frame 4,233,984B，另 CORE/机器 text/object/ELF 每件≤2MiB；实际所有固定文件 cap 的总和必须≤24MiB。parent 控制写入≤4MiB，两原日志各≤1MiB，完整树≤32MiB。父不在本请求中压缩归档，不假定压缩率；Library 归档是终态之后独立只读操作。执行前新 /tmp 专属目录至少64MiB，持久 claim 父目录至少1MiB。

编译、factory、reference、target 的 CPU/wall 分段记账；参考 primitive 成本包含在 reference 段，不求和重复收费。worker own、已回收 linker 子进程、父 wait4、parent own 与 aggregate 分开。若局部 CPU 读数为0，仅说明计时粒度不足，不说明零成本或加速。整进程前后只要求 MXCSR 控制位相同；compiler/宿主资源元数据的普通浮点时钟计算可能改变 sticky exception flags，不能错误归因为目标。每一次目标调用的完整 MXCSR 比较与恢复不放宽。

## 唯一性与保全

全新 key、claim 和 output 路径。claim create-only 并在唯一 fork 前持久化，原 key/claim 永不删除、改写或重发。native durable intent 先于调用；实际返回、全页与调用记录先保全再判断语义。任何未知前缀仅只读对账；不补跑缺失用例。

普通成功有153条 events（8条准备、每例4条、最终1条）、36条 calls。after-only checker 不 import fixture/reference/compiler/target，只重读全页、字面预期、记录和 SHA，要求全部固定 worker 文件、原序和终态齐全；失败则保存实际前缀，缺件不当成功。首次落盘 ENOSPC 发生在新 checker 源写入，0目标执行，已保存旧0字节事实后恢复源码；仅迁移了三份已Library且无frozen引用的旧closeout ZIP，科学源页未改。

这次有限合成门不证明所有输入的机器精化，不使全部147族 planner 原生化，也不启用 installed live HIA provider。质量、生产、完整planner和live MCP支持标志均为 false。
