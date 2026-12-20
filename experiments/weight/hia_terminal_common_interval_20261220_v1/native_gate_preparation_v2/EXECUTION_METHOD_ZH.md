# Common-terminal interval 原生功能门：执行前合同

## 本包状态与范围

本包准备新 HIA 入口 hia_terminal_common_interval_v1 的固定 24 项功能验证。它将两个 terminal 分数同时变为 q'_a=q_a-t_a*c，编译全部目标动作比较的精确实数区间、开闭端点、独立失败与来源，并单独报告有限 F32 可表示性。它不创建参数，不把 c 写进旧 196 维布局，不接生产，不改已资格 Q147 核。

源准备提交为 65137cbd9709cf0bdfb6d4ab65edd4539a48ee10。Root 已全文读过生成模块、ABI、独立参考与 case 定义。此前唯一符号生成已完成；本门只消费原 106,063 B HIA 文本，SHA256 fbef73cd431a93547b81621374f562a7daa6a9c3188b5bf559bb986f4aafc0ed。冻结本包时，新 parse、emission、link、ELF load、fixture 构造、reference 求值、target 调用全部为 0；Python AST 读取不 import 科学模块。执行仍待 root 审阅完整 protocol/request。

Root 已确认原 2288 状态中，STOP 为目标且两个 terminal 同时合法的行数为 0。本门没有重新读取该数据，也不能被写成已修复实际 STOP 缺陷或已有 NDU 收益。

## 精确恢复与闭包

重连丢失了 /tmp 准备目录。23 个已发布文件恢复到持久工作区，execution/source 仅复制原 15 源文件，没有再运行 generator。

52 个编译器文件合计 695,781 B，按原 compiler_files 的路径、大小和 SHA 从原资格归档逐字提取。归档 4,340,152 B，SHA256 2163dc3347e2511edd8bc69a92bf6adc5988b414fc171dd96400bb79a7e42f97；Library ID libfile_fde3_f-7fbeb289efd48191970dcd386197c78c_8da960a3c0b48191a74898256d846263。

第一次恢复把“276 个 manifest 项”误当成 ZIP 总成员数，在任何 compiler 文件复制前停止。实际为 276 文件加 manifest 共 277 成员。该失败保留在恢复 receipt；后续只修正计数解释，从已下载且完整 SHA 一致的同一归档取源。没有发生编译、fixture 或 native 调用。

编译器预期实现 SHA256 为 1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275。未改 compiler、未加载旧 Q147 ELF、未重跑旧 59 项或 684 源构建。

## 固定 case、绑定与 oracle

19 个合法 case 覆盖闭/开端点、singleton、空集、零附近严格不等式、独立失败、terminal 方向、非法目标、非负域、无 F32 的非空实数区间、正负零、最大有限 F64 宽整数、有限范围外端点、最小 subnormal margin 与只有目标合法。

5 个拒绝 case 为：非活跃 NaN、负 margin、重复 tie rank、独立 expected header 一位不同、n=2289 且没有 row body。拒绝必须保持完整 output 和 canary。最后一项没有实际执行 2289 行。

共 26 个物理行，每 case 最多 2 行；保持 32 行、160 比较上限。这个小门没有遍历完整 2288 行容量或穷尽全部输入。

fixture_specs 调用 1 次，顶层 pack_wire 24 次，另有 24 次 pack_rows 先算 projection；pack_wire 内部还序列化一次，驱动核对两份 body 一致。计数明确区分这两种来源，不把两次序列化说成一次。

19 个合法 case 各求值一次无界整数参考，先核人工手写事实，再冻结参考与完整预期输出；非法输入不交 oracle。所有 wire、expected header、reference 与 output SHA 在 assembly 前落盘，不根据 native 返回调整任何 fixture、预期值或阈值。

每次调用前重新核完整 wire、row body、score/action projection 与 expected 文件。唯一 expected 不等于 wire header 的情况是固定一位 binding 负控制；它仍核对完整 wire 与独立 expected 字节。这是拒绝测试，不能扩展成正常入口允许缺失绑定。

## 编译与原生调用的真实计数

全成功路径为：assemble_program 1 次，驱动顶层 emit_program_machine 1 次，compile_program_machine wrapper 1 次。保留的 wrapper 为重新核验镜像来源，内部还调用 emit_program_machine 1 次。因此 emission 总计为 2，驱动 emission_calls 字段只统计顶层 1 次。

wrapper 的 20 秒期限包含内部 re-emission、GNU ld --version、一次 shared link 和发布核验。command log 必须恰为 version 1 条和 -shared 1 条，且均有成功终态。原 parent-death guard 在同一个 child PID 设 SIGKILL 后 exec 工具，不是另一项后台实验。

target ELF 加载 1 次，只允许一个 export。三个 buffer 按六个 SysV AMD64 scalar 参数传入。u64 返回高 32 位是 byte-wrapper 错误，低 32 位是 Core u32；不能截断后忽略 wrapper 错误。

target entry 最多 24 次：19 个语义 case，5 个拒绝。调用前 intent、返回后状态与 fenv、断言结果均保全。崩溃、超时或未知结果只按原 key 只读对账，不换 key 重跑。

## 精确输出、F32 与 fenv

F64 转为 2^-1074 格上的整数。三个有限 F64 的和差绝对值小于 2^2100；34×64=2176 位 magnitude 加 sign 精确承载，没有普通浮点近似 fallback。

参考构造完整 21,312 B output，包括端点、开闭标志、完整 provenance、128 位 state ID、全部 failure map、零 scratch/保留字段和完整 header echo。只把 actual 的 search-step word 归零后逐字比较，并另核每个存在端点最多 32 步；没有忽略其他字节。

F32 参考用 bit_length 取整与符号对称，不复用 native 二分。有限 rank 排除 NaN/Inf，数值零合并，严格端点排除相等值。F32 区间非空与独立失败分开报告；前者不等于完整合同通过，更不等于实际 F32 参数重放、Actor 或 NDU 通过。

已只读核当前 pinned glibc fenv 头及 libm fegetenv 指令：fnstenv/fldenv 为前 28 B，stmxcsr 写 offset 28，总共 32 B；没有运行这些函数或编译 probe。未来驱动用既有 process-global handle，每 case 3 次 fegetenv（before/after/restored）及 1 次 fesetenv。全成功是 72 次读、24 次恢复，另列于 24 target 调用之外。launcher 的 libc prctl 1 次及两个原链接 guard 的 prctl 属进程保护，也独立披露。

每次 target 要求完整 MXCSR 32 位 before/after/restored 一致，保存三份完整 fenv；不声称穷尽所有浮点环境或舍入模式。

## 路由与资源

用户要求云资源优先。Root 提供的已核路由证据：2026-12-20 15:00:48 UTC Kaggle qiqian/sunfo/tomas 均 HTTP_ERROR/ready=false；原 joint Colab stage ConnectionError、collect unknown，正常 reconcile FIXED_RUNTIME_NOT_FOUND。本门不重复探测，也不从 host_list 缺别名推断无云路由。当前准备明确采用本地小型功能 fallback，仍未执行。

child 固定 CPU 8，RLIMIT_CPU=30 秒、RLIMIT_AS=1 GiB、FSIZE=8 MiB、core=0，链接子进程继承。CPU/AS 都是每进程限制，不是进程组累计硬配额或 cgroup 内存限额。

launcher 每名义 50 ms 读取 /proc stat，以 PPID 传递闭包跟踪 worker 和跨 session 的链接 child，并保留已观察的 (pid,start_ticks) 身份以继续识别已知孤儿进程。采样 CPU 达 30 秒则停止；同时存活最多 worker 加一个链接 child，整个执行最多观察到 worker 加两次顺序链接的三个身份。未被采到的短命 child 只能通过已收割累计 tick 或最终 rusage 计入。/proc 非原子快照，退出/收割交叉可能保守重复计数，调度也会延迟触发；不冒称精确硬累计配额。最终通过还要求 worker self+reaped-child 与 wait4 的完成 CPU 观察都不超过 30 秒。

这是执行前 v2 修订。原 v1 已获 root 审阅，但在任何科学执行前，独立静审发现 retained clang_capture 使用 start_new_session=True，因此只按 worker pgrp/session 采样会遗漏活跃 linker。v1 原件和该失败发现均保留，0 fixture/reference/native；同一唯一 key 和 native_run_v1 沿用，编译器与 24 case 不变。v2 对已知跨 session 身份分别核 start_ticks 后发终止信号。正常链接终态依据两条完整 command receipt；异常时，空 worker group 或空采样 tree 都不能证明未被观察的 linker 已结束，仍保留 unknown 并只读对账。

child group 自唯一 fork 起 wall≤45 秒，另最多 5 秒收终态，外层 timeout 55 秒 SIGKILL。launcher 自身 CPU 10 秒、AS 256 MiB，消耗单列。保存每进程 rusage 最大 RSS 与采样 RSS sum 峰值，明确没有真实 cgroup 峰值。

执行前要求至少 32 MiB 空间，只写小 ELF、固定 fixture 和日志，不复制旧大 binary 或 Rust build。前后重核全部执行源、compiler 与 host pins。失败保留原结果与未知计数，不自动重试。

## 结论上限

通过只闭合固定 24 项原生功能门，不闭合模型质量、NDU、端到端收益、实际 checkpoint 修复、最优权重修改或训练对照。未来消费真实保存分数必须另行绑定数据和预算。
