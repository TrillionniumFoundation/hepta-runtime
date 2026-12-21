# inverse-add64 48 项独立原生资格：冻结方法

## 本次目标与已完成工作分开

本次验证新入口 wsp_inverse_add64 的固定 48 个用例：32 接受、16 前置拒绝；其中前 16 个成功阈值有预先给定的字面原字。它不是旧 52、56、9,093 或 all147 的复测，不调用模型、head、Actor、DP、BFS、训练或候选选择。当前已完成一次明确准入的 source_text 文本生成，后续 parse/emit/link/reference/native 尚为 0，须由根节点审阅本请求后唯一派发。

v1 生成器的 next_select 块有参数 negative:u64 与比较结果同名。v2 只改该结果名为 raw_is_negative，完整原 v1、606 B 原差异和独立审阅均保留。源码已发布 d6400b24ee140d5bb46323666ce808209a6e59ef。本包保留独立静审报告和原 Library 身份；文字生成后的 HIA 与实际有限资格另有身份，不能互相代替。

一次文本生成原件见 TEXT_GENERATION_INTENT/RESULT/TOOL_ORIGINAL。生成器原字 SHA b8e4fc6d5acfd509a79fd9b1a9dfd4a15cac7950bbb656b4533a8b3f7d367ba2；生成文本 43,949 B，SHA 4eb0629903bf662c1d856b0fe7bed84b8df1fd78f802e3c16a2242ebe811da46，10 个函数、72 个块、436 个操作。结构元数据仅按文本行检查，并非 HIA parse/机器证明。生成 CPU 0.024902093 s，wall 0.034282185 s；这是准备成本，未混入后续 48 调用。此前 ENOSPC 只有零字节脚本，未建立生成 intent；原零文件/失败说明保留。

## 精确 ABI、完整导出与输入范围

目标为六个 u64 ABI 字：input pointer/length、output pointer/length、workspace pointer/length，返回完整 u64。高 32 位是 wrapper status，低 32 位是 Core u32；合格情况要求高位 0 且完整 u64 等于预先给定 core status。input/output/workspace 成功长度为 64/64/832 B，三个独立匿名映射；本版最多使用 26 个 u64 magnitude limb，另存符号。

目标只接收有限 binary64 原字，|t|,|c| 严格小于 2^508。长度、header/reserved、t 域、c 域依次在首次写入前拒绝；这 16 个拒绝不做参考二分且不改 output/workspace。正常 output 是全部 8 个 u64，DONE 最后写。内部状态 5/6 的防御分支可能留下部分 workspace，不制造输入/改 helper 来强行覆盖。N=0 在合法 t,c 下不可达，有限矩阵不虚构其有效覆盖。

完整 public exports 恰为 ip_bitlen64 和 wsp_inverse_add64；前者是被 emitter 公开的标量 helper，不由本资格调用。全部 10 个函数中其余 8 个为内部 buffer helper。foreign export 恰为 (wsp_inverse_add64, 832)，研究 profile 为 hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1，unresolved imports 恰为 abort、memset。该事实须实际在 image 和 ELF inventory 两次核对，不能只靠源码预计。

## 编译器、主机和来源闭包

沿用已资格 H26 的 99 件 Hepta 编译源，逐完整字节恢复，commit a2bc7dd6d479ca667098b83bc4c9fcce87e92580。旧 /tmp 缓存因环境变化不可见后，恢复只读消费原 Library 保全 ZIP 的对应成员，未重新运行旧资格。COMPILER_RESTORATION_COMPLETE 记载原路径、原成员和新缓存位置，原旧协议完整保留。原 99 件共 2,224,700 B，每一件 SHA 不变；不得借机更新系统/live provider 或以主分支更新替代这些原字。

新 10 件主机对象已实际重新哈希，全部与旧资格身份一致：CPython 3.12.16、Linux x86_64、小端 LP64、glibc 2.41、page4096、affinity0..8，原 Python/linker/libc/libffi/ctypes/mmap 路径与解析目标明确。HOST_METADATA 只做元数据与原字读取，不 import ctypes 或目标。它是选定运行时对象的身份合同，不声称冻结整个操作系统。实际 worker 还须验证 ABI 大小；前后两次核对全部 frozen inputs，全部执行的 hepta.* 模块必须来自 99 件闭包。

新输出、持久 claim 和最终协议位于 workspace；已完整保全的旧 ZIP 缓存可留独立 /tmp。只搬了本任务两份旧已 Library 缓存，不删除其他任务或原科学目录。恢复后空间曾归零，后来再次有余量；冻结与执行前各自检查，原 64 MiB 最低空间门不变。

## 一次资格内的真实操作计数

只调用一次 fixture factory。固定顺序 32 接受后 16 前置拒绝，共 48 个独立例；不按结果补例或挑选通过子集。

编译路径计 1 次 assembly、3 次原 Core verify、2 次 machine emit（1 显式与 1 compile 内部）、1 次 shared compile。原 linker capture 的两个真实子进程分别为 --version 和实际 shared linkage，使用原 parent-death guard；记录完整 argv、日志及终态。计数 wrapper 仅转发原函数一次，不重写返回、重试或替代算法。外部 helper 调用 0。构建阶段只有建成 ELF，不代表执行资格。

参考是独立全有限 F64 numeric-rank 二分，不 import 目标布局/生成器/旧 Arithmetic，不共享 quotient/sticky 实现。每个成功例至多 64 个比较，32 例累计上限 2,048；完整 workspace bookkeeping 共 32 次 bigint divmod。16 个前置拒绝各返回原 output/workspace，搜索比较与 divmod 都为 0。48 次参考与 48 次 target 分开计 intent/return。若任何意图未返回，原前缀是 UNKNOWN，不拿 intent 当完成，也不重跑。

每次先将完整原 reference 返回保存，再检查字面期望和长度；包括拒绝的原 sentinel 原字。target 的完整实际页先写入证据，再判返回/匹配。第一项不匹配即保留失败并停止，不自动尝试第二候选或补跑剩余例。

## 页、完整证据与拒绝语义

每例 3 个独立 4,096 B mmap，64 B frame header 后拼接全部 3 页；active buffer 在每页 offset32，其余全部 0xcc。原 output/workspace 分别填 0xa5/0x5a。输入页在调用前设为只读，正常结束释放本任务 144 个映射；48 次只读设置独立计 intent/return。没有故意崩溃或故障注入用例。

单 frame 12,352 B，48 frame 的每条流 592,896 B。INPUT、REFERENCE、NATIVE 三条流共 1,778,688 B，包括所有原 input、64 B output、832 B workspace 与整页周围字节；对拒绝还保留其较短或较长声明长度。父只读检查器不调用数值参考/ELF，逐一核完整 frame、原 reference 返回、u64 状态、first16 字面字、所有 SHA、计数和 156 个事件。其新 raw-return 检查差异单独保留。

每个写入即时计已写字节；部分写或回读失败标 poison，不能在该流续写或重试。worker RESULT 与最终父 COMPLETION 分开；构建临时文件、失败日志、已有 raw 前缀和收集错误保留。父只在原 child 正常退出、全部观察后代终止、逐字集合和全部 gate 通过时报告成功。主导失败不被结尾 JSON 缺失掩盖。

## 资源封套与计时范围

本次申请 CPU soft/hard 30/31 s、父计入全部 startup 与 collection 的 aggregate CPU 终门≤30 s、父 wall 45 s、worker alarm40 s、address space1 GiB、单文件4 MiB、stdout/stderr各128 KiB。原 linker 单次 timeout35 s 是该同一 worker/父封套内的子阶段上限，不能追加到总预算。

早期计划的 raw_output_bytes6 MiB 保持：全部三 raw 流仅 1,778,688 B。为了不依赖压缩且完整保留编译对象、linker日志、所有 JSON 和父终态，另显式申请 worker总7 MiB、全部 execution总8 MiB；冻结协议列各项硬上限与求和，不把 raw 上限冒称包括所有元数据。claim另有64 KiB独立上限；终态三件各256 KiB，stdout/stderr与 PROCESS_STARTED也单独计。每项与总量同时约束，不能靠实际压缩率放行。

父进程跟踪 (pid,start_ticks)+PPID 后代闭包，包含 linker guard 创建的不同 session；只在普通资源/异常清理时处置本请求已观察的后代，不设计进程终止测试。采样 CPU/RSS不是连续硬件总账；最终 wait4 child CPU 加父 process CPU 是合格终门。collection仍受原 CPU/AS/文件限制，其 wall 是实际观察及终门检查，不冒称外部工具提供持续硬 wall kill。普通进程工具的原始 start/poll/terminal 必须保留。

计时 wrapper、durable事件、原件写入、全页保存和独立参考都有成本。目标/参考局部计时可能低于计时分辨率，不能写成无成本或由该小矩阵推出速度优势。整 child、parent、collection、linker和编译阶段成本分别保存且不重复相加重叠项。

## 执行权限与完成范围

REQUEST_FROZEN 只规定唯一命令、原 key 和物理路径；它不自行提供根节点准入。执行前根节点须完整审源码/协议/来源、核 claim/output不存在并确认实际空间。根唯一派发后，仅对原 session/status/files 只读对账，不换 key 重跑未知或失败工作。

本门即使通过，也只得到有限 48 例的计算正确性与完整保全事实，不是全输入机器证明，不在 live <=64ops 无环 refinement 范围内，也不等于 18,117 次保存 inverse-add 已原生完成。真实 all147 链、所有 fixed prefix/suffix 的原字来源、完整 planner、模型质量/NDU 与生产资格仍独立。
