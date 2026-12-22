# B49 保存分数区间：整数 HIA 借用缓冲接口

状态：**源码审阅稿，尚未编译、加载或调用此内核。** 本目录独立于已完成的 B49 十源预检。唯一已经完成的本目录派生操作是将符号 Builder 渲染为 `.hia` 文本；其回执列明 HIA assembler、compiler、native、参考求值和真实载荷读取均为零。

## 1. 数学对象

输入固定六动作合法集合、教师动作和四个有限 binary64 分数原字。分数图为

`(Q0, Q1, Q2, Q3, −g, g)`，其中 `Q0` 必须为正零或负零，`g` 是闭域 `[-1,1]` 内的实变量。

输出使教师恰好等于原 first-legal argmax 的完整实数区间。编号较小的合法竞争动作要求教师严格超过它；编号较大的动作允许相等。这里没有 sigmoid、logit、参数求解、图遍历或风险推断。非空实数区间不证明存在 binary64 可表示的 `g`，也不证明存在一个共享的 49 维 logit 权重实现所有区间。

区间计算只需要有限分数的比较、精确变号、零和 `±1`。比较前把两种零规范为正零；正数序键是原字，负数序键是原字 XOR `0x7fffffffffffffff`，随后用 **wrap cast 的 i64 有符号比较**。负键对应整数 `−1−m`，其中 `m` 是去符号的幅值编码，因此严格保持有限实数序。变号是 XOR 符号位，再规范零。此规范化不作用于原分组键或原保存分数文件。

全部四字都先拒绝指数域 2047，包括非法动作槽中的 Infinity/NaN。内核不把 NaN、无穷或不合法记录解释为数学空集。

## 2. 外部 ABI 与权限

目标名：`hia_b49_scalar_interval_v1`。

HIA 类型为 `(readbuf, mutbuf) -> u32`，效果 `read/write/trap`，schema 为隔离研究 **v9**。已钉本地编译器将它导出为 SysV AMD64：

`(const void *read_ptr, u64 read_len, void *write_ptr, u64 write_len) -> u32`。

调用器用 `ctypes.c_uint64` 观察整个返回寄存器，正常 Core 返回的高 32 位必须为零。借用封套自身的范围/指针拒绝码不是 Core 的数学 empty reason。内核使用的 `int.cast mode=wrap` 保持 64 位；checked cast 不可替代。

本次 harness 为输入、输出建立两个**存活且互不重叠**的 mmap，输入页通过 mprotect 只读，两个实际数据窗口均从页内偏移 **32 字节**开始。调用前后保留完整页与 canary，并核输入完全不变、输出整页恰好等于预期窗口更新。既有借用封套还检查 extent、空指针、地址加法溢出和涉及 mutbuf 的重叠；这些源级检查不等于任意裸地址的可访问性证明。本次不测试悬空/任意裸指针，不声称任意 alias 安全。

只允许冻结审阅者显式给出的 `native_load_authorized=true`、本事件 basis 和最大 37 次调用。数学证明、ELF 摘要或旧资格收据都不产生加载权限。该方案不使用 live v8 export，不部署或替换当前 Runtime，不声称整个后端已通过形式精化证明。

## 3. 输入线格式

所有整数为 little endian。输入头为 8 个 u64，共 64 字节：

| word | 内容 |
|---|---|
| 0 | ASCII `HWSBGI01` 的 little-endian u64 |
| 1 | 版本 1 |
| 2 | 记录数 N，范围 1..21417 |
| 3 | expected N，必须与 word 2 相等 |
| 4 | 记录宽度 48 |
| 5 | 头部宽度 64 |
| 6,7 | 都为 0 |

每行 6 个 u64：`legal_bits, teacher, Q0_bits, Q1_bits, Q2_bits, Q3_bits`。

`legal_bits` 必须为 1..63；teacher 必须为 0..5 且合法。四个 Q 都有限，Q0 幅值必须为零。输入长度必须精确为 `64+48N`，输出长度必须精确为 `64+32N`；都小于 1 MiB，不接受多余尾字节。

第一遍验证头部及**所有**行，发生拒绝时不写输出。第二遍才计算和写入。状态码优先级如下：

| 返回值 | 含义 |
|---|---|
| 0 | 全部记录完成，数学空集仍属于成功记录 |
| 1 | 头部不足，或合法头之后的精确输入/输出 extent 不符 |
| 2 | magic、版本、stride、header 或 reserved 不符 |
| 3 | N 越界或 expected N 不同 |
| `16(i+1)+4` | 第 i 行 mask 越界 |
| `16(i+1)+5` | teacher 越界 |
| `16(i+1)+6` | teacher 不合法 |
| `16(i+1)+7` | 任一 Q 非有限 |
| `16(i+1)+8` | Q0 不是两种零之一 |

行号 i 为从零开始，第一处错误即返回。所有移位发生在动作范围核验之后。

## 4. 输出线格式

输出头为 8 个 u64：

`HWSBGO01, 1, N, nonempty_count, empty_count, first_empty_or_u64max, 32, 1`。

每行 4 个 u64：`lower_bits, upper_bits, flags, reason`。

- flags bit 0：下端开；bit 1：上端开；bit 2：空区间；其余位为零。
- reason 0：非空。
- reason 1：教师已经输给固定分数竞争者；严格保留原 Python 特例，输出 `+0/+0`、两端闭、empty=true。
- reason 2：终点分数约束不相容；保留最终有限端点及开闭标记，端点可能越出 `[-1,1]`。

reason 1 的优先级高于 bounds 冲突。单点区间只在两端闭时非空。严格端点不使用 nextafter 改写。合法成功记录的 lower/upper 只会是输入 Q 的精确正负号、0、±1，保存输出零字规范为 +0。

## 5. 固定功能资格

原 B49 完成事件为 `1a29e500b3e-d253-b2d2`，177 个已曝光世界、76984 全轴状态中保存了 1236 条教师正概率支持行。本次只读这些完成事件的 177 个区间报告，不打开 H48、world、边图或父/教师动作数组，不重新 BFS 或分组。

独立输入准备先核原 H durable exit 0、完整双日志、result/terminal、完整 manifest 和 aggregate；随后开放固定 177 报告。实际 input 从其 `legal_bits/teacher/fixed_score_hex` 解码，expected 从其原区间的 Fraction 字符串及开闭/reason 解码。解码只核表示与原字身份，不重新求实际区间。

36 个固定合成用例另用通用仿射不等式消元的 Fraction 参考求 expected；该参考不使用 HIA 的三分支位序实现。18 例为合法线格式（其中包括数学空集），18 例为拒绝。覆盖 signed zero、最小 subnormal、最大有限值、相等 first-index、单终点 mask、越界、非有限及后行错误不得部分写入。

唯一 native 资格将先完整冻结这 36 对输入输出，再增加**一个**含全部 1236 条保存行的轴，总计 37 次原生调用。实际轴的 expected 不由 host 重新求解。一次 assemble、一次 emit、一次 compile/link、一份 `.so`、一次加载；内部观察到的既有编译器入口上限固定为 assemble 1 / verify 3 / emit 2 / compile 1。不追加失败重试、变体、模型、LP、DP、PMF 或参考评估。

## 6. 成本与完成范围

输入准备与 native 资格为两个不同唯一事件，成本分列。输入准备草案为 15/18 CPU 秒、active 13 秒、active wall 25 秒、alarm 28 秒、H 30 秒、1 CPU、512 MiB AS/MemoryMax；读与回读 16 MiB、metadata 2 MiB、源 256 KiB、保存报告 8 MiB，单文件 1 MiB，完整输出（含 claim 与 64 KiB 日志预留）4 MiB。

native 草案复用已完成过滤器的 50/55 CPU 每进程、50 秒已退出子进程加自身的完成验收、60 秒 alarm、75 秒 H、1 CPU、512 MiB AS/MemoryMax、单文件 4 MiB。跨父子累计 50 秒是**完成验收门**，不是运行中的硬聚合 CPU 限。GNU ld 最多 20 秒；固定工具版本按原 snapshot 钉住，运行时不一致就失败。

native 的 16 MiB 写前账是 `native_once` 工件加 linker 的 12 MiB 逻辑路径预留；根目录 `NATIVE_CLAIM.json` 单独上限 1 KiB并另列实际字节，H stdout/stderr 也单独保留。这不是整个工作目录所有写入的总量声明。64 MiB 是 harness 完整 pin/回读的累计范围，不包括 loader 内部读取或 compiler 自己的再次哈希。`RUSAGE_CHILDREN.ru_maxrss` 是已退出子进程的历史峰值统计，不是所有子进程同时使用内存之和。

只有原 H durable exit 0、完整未截断日志、全部 37 例 expected/status/整页一致、完整源前后 pin 和 post-fsync/post-flush 资源门全部满足才可称该次功能资格完成。UNKNOWN 留在原身份；失败保留部分记录，不换 key 自动重跑。SIGKILL、native abort 或主机失联可能阻止完整失败尾部。

即使全部通过，结论仍只是该隔离 v9 核在固定输入集上的字节语义一致：风险 mask、原教师、支持图、参考区间的科学含义来自外层已完成事件。它不证明新策略收益、不实现 49 维共享权重、不验证全 backend，也不产生生产 NDU 采纳。
