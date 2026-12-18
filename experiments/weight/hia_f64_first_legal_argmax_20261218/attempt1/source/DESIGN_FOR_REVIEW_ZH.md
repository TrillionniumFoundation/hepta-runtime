# 六动作有限 binary64 的原生 first-legal-argmax

本增量实现一个有界 HIA 整数 kernel：输入每行六个已保存的 binary64 分数原词和合法动作掩码，返回最先出现的合法最大值动作。它补齐 score→action 这一环；参数→hidden→score 的原生前向、真实 First-Passage/Reset、NDU 价值和候选采用仍需各自验证。当前只完成源码生成和控制输入冻结，尚未调用 HIA 编译器或 kernel。

## 协议与资格范围

输入为 little-endian。48 字节头由六个 u64 组成：ASCII `HFARGM01`、版本 1、行数 N、动作数 6、行宽 56、保留字 0。随后每行是合法掩码 u64 和六个 binary64 原词 u64。N 必须在 1..4096，掩码必须在 1..63，所有六个分数必须有限；被掩掉的 NaN/Inf 也拒绝。输入长度必须恰好为 48+56N，输出恰好 N 字节。最大输入 229,424 字节，最大输出 4,096 字节。

导出 `hia_f64_first_legal_argmax_v1(readbuf, mutbuf) -> u32`。沿用冻结编译器的 borrowed-byte ABI，FFI 为 `(input_ptr, input_len, output_ptr, output_len) -> u64`，高 32 位是原 ABI 状态，低 32 位是 Core 状态。只导出此函数；两个辅助函数和逐行验证函数不对外导出。

Core 状态：0 成功，1 错误 magic/version/action-count/row-width/reserved，2 错误行数或精确长度，3 非法掩码，4 任一非有限分数。ABI 原有状态不重定义：extent=1、null=2、address-overflow=3、overlap=4，位于返回值高 32 位。

整个批次完成所有元数据、长度、mask 和 finite 验证后，才开始写输出。对于有效可访问、不重叠、没有外部并发写入的 borrowed buffers，所有有意拒绝都发生在首个输出 store 前。异步终止不能解释成已经写入后的原子回滚；原 ABI 数值检查也不是任意裸指针有效性的证明。

## 比较正确性

对已验证有限的词 a、b，定义 sign=2^63，magnitude=word & (2^63−1)。两个 magnitude 都为零时直接相等，因而 +0 与 −0 不改变 first-argmax。否则：a 非负而 b 为负时 a 较大；a 为负而 b 非负时 a 较小；同为非负时按 u64 正序比较；同为负时按 u64 逆序比较。有限 binary64 的符号、指数、尾数布局保证上述顺序等于实数数值顺序，包含次正规数与极端有限值。没有浮点运算、浮点环境或 libm 依赖。

每行依次扫描动作 0..5，只检查合法位；首个合法动作直接成为 best，以后仅在候选严格更大时替换。归纳地，处理到动作 i 后 best 是已扫描合法动作中分数最大且索引最小者。非空掩码保证最终 best∈0..5，所有平局保留最小合法索引。

N 的范围在乘法前检查。对 i<N≤4096，行基址≤229,368，最后一个分数字节末尾≤229,424；写索引≤4095。内层循环最多六次，外层验证和输出各 N 次，没有递归、动态堆分配或数据决定的无界循环。所有移位量为 0..5。检查算术不会在已验证范围内溢出；源码仍使用 checked 加/乘/移位。

## 预声明资格输入

总计 233 次原生调用：161 个已保存 BP4 world batch，另加 72 个控制调用。实际数据严格读取原科学 manifest/index：161 worlds、71,433 行，完整 saved BP4 动作 SHA 为 `2fdea4188c14e79ffc9ed142061c34dc3d75a4005c1b008c03ec64982c9801f0`。每个 q.npy 保留原 little-endian F64 bytes；masks 来自同一原 world JSON，完整 world 身份按原 index 核验。saved actions 与独立 Python 数值 first-legal oracle 先一致，再作为 native 比较值。不会调用 Actor、优化器或价值 DP。

9 个正控制批次包含：64 种正负零模式×63 个非空掩码，共 4,032 行；20 个关键浮点词的 400 个有序二元组×63 掩码，共 25,200 行，分七批；单批最大 4,096 行边界。控制正行总 33,328。20 个词覆盖 ±0、最小/最大次正规、最小正规、1 的两邻居、普通值和最大有限值的两端邻居。Python oracle 使用数值比较和按 index 排列的 max，不复用整数词 comparator。

63 个拒绝控制覆盖元数据、N、短/长输入和输出、空/越界 mask、六个位置各六种 ±Inf/±signaling/±quiet NaN、非法动作中的 NaN，以及最后一行非法时整个输出保留填充值。另保留冻结 ABI 的 overlap/null/overflow/extent 五类数值拒绝。每次调用前后对照完整输入、输出 canary；拒绝时对照完整输出不变。

所有 233 个输入及 expected bytes 的 SHA、来源和完整清单在第一次编译及 native 调用前落盘并 fsync，native 计数为零。每次调用保留 before/after receipt；一旦不匹配或超时，保留终态并停止，不更换预算重跑。

## 工具链与资源

复用原生 reachability 已使用的 52 文件编译闭包，不修改编译器。commit `0ff780faf809fc111aaa89a6531c34a2171e429a`，闭包清单 SHA `4c6f28feef5fe9211087e97ea80890c4374362528b9ff173cc360390eeea85e4`，implementation SHA `fa3a1064a78f0a3c292e42cee36453e6627366c23e39793dc3db17e9308334f9`。Python 与 ld 的绝对路径/词节 SHA 沿用已冻结清单，执行前重新读回验证；所有 HEPTA_HIA_* owner selector 必须缺席。

计划唯一编译、唯一固定资格序列；单核亲和性，每进程 CPU soft=hard=60 秒，AS=512 MiB，单文件=16 MiB。linker 独立 timeout=30 秒，并启用现有 parent-death guard。整个监督墙钟 90 秒，终止宽限至多 2 秒；不声称全进程组 CPU 总和≤60 秒。编译/运行须在 root 完成源码与执行封套审阅后，并与 neuron 的 desktop 窗口错开。

结果可支持“这份 HIA kernel 在指定控制和 71,433 个保存行上正确执行原 first-legal-argmax”。它不使诊断 ok 等价于参数预算通过，也不使参数预算通过等价于候选质量采用。没有新模型、训练、质量样本、统计槽或生产工具替换。
