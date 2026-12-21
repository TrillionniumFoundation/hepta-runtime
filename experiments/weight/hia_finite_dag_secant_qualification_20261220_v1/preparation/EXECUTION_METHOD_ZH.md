# 有限 DAG F64 成对支配门：32 项原生功能资格

## 范围与真实源

本次只资格一个新组合入口 hia_finite_dag_secant_pair_v1。16 件实际源含 12 件已审 generator/helper、3 件独立 codec/reference/cases 与已经发射的 HIA 文本。程序文本 112356 B，SHA256 77d125ca03d679e04ea267e6fdf804840b804a3f5dd6392b5f5f27eece0623a4。执行时不再发射该文本、不重复旧 Q147/Belief/32 项门。恢复期间第二次符号发射已单独记录，不能算本次 native 资格。

52 件编译器闭包 695781 B 完整复用旧资格原件；implementation SHA256 1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275。一次 assembly、一次顶层 emit、一次 compile wrapper；wrapper 内再次 emit，所以实际 emit 总数固定 2。GNU ld 仅一次 --version 与一次共享链接。实际 ELF 预期全部公开符号为目标入口与 secant_compare_f64_bits；后者不进行任何外部调用。装载 ELF 仅一次。

本模式为 F64_PAIR_DOMINANCE。有限 F64 原字在 2^-1074 格上精确展开，34×64=2176 magnitude bits 加独立符号容纳完整四词 forcing。参考实现使用 Python 无界整数，直接求差、四词和及符号拓扑，不调用 HIA 或 limb helper，不用 float/NumPy。比较码 0/1/2 分别为零/负/正，reach==2 选择正 forcing。

原 177 状态的非二进有理 Fraction 不属于此接口。保存数值与 hybrid 来源资格仍由外层绑定；功能通过不等于真实来源、NDU、权重质量或生产准入，输出这三项始终为零。root_count=0 合法，仅检查全节点关系；严格根要求仍独立检查。return 7 在本版合法位宽范围内没有另造触发样本，不调用未准入 helper 追求该码覆盖。

## 固定样本与次数

32 项：18 项结构合法，其中 11 项充分条件成立、7 项数学拒绝；另 14 项 preflight 拒绝。名称、顺序、状态、pair 判定从 cases 源的字面常量静态绑定，准备阶段不调用 cases 或 reference。

覆盖严格/弱/无根、完整部署残差、零割线阻断、正割线传播、反号与零分母、±0 原字差异、正负最小 subnormal、最大有限值的四项和与大中间值相消。唯一极限样本为 n=4096、E=16384。其余样本最多 3 节点和 2 边。拒绝覆盖固定头、数量/尺寸、独立 expected header、nonfinite、DAG/CSR/ordinal/hybrid 链和根计数。

运行仅一次 cases 矩阵生成，逐项一次独立 reference 和一次目标 native，总计 32+32。entry 计数通过六个明确函数包装器观察，原函数源码不变、异常不吞掉；不使用全局逐事件 profiler。编译器内部第二次 emit 由同模块绑定观察。全部 intent、return 计数及固定上限保留，未知返回不能当成未调用。

## ABI、环境及逐项验收

Host 固定 Linux x86_64、LP64、little endian、7 件实际 host 原字；Python -I -S，CPU8、nice15。目标的 ctypes 返回类型是完整 u64，高 32 位 wrapper 状态必须为 0，低 32 位与固定 Core 状态完全相同。expected header 与 graph 是两个独立只读 mmap，不与 output 重叠；完整输入原字、前后 canary 和每个输出字全部比较。preflight 拒绝要求整个 output 哨兵不变；数学拒绝仍返回 0 和完整失败图。

32 项各分配三个 mmap：共 96；两个输入改为只读：共 64 mprotect。正最小 subnormal 项安装一次 hostile MXCSR 0xffe5，其他项使用原环境。每次目标调用均保存原32B fenv、调用前后和恢复后快照，核 MXCSR 原字不变及原环境恢复。计 97 次 fegetenv、33 次 fesetenv；不把快照保存误称整个 fenv 的逐字等价证明。

原生输出在语义验收前先写原件，拒绝与异常前缀保留。若 native trap 或外层被杀，最后 intent 表示可能已调用，不能自动重试。事件流写失败后 poison，不续写同流；独立失败 RESULT 仍可保全。

## 预算、成本与终态

新科学 key 为 wsp601614-finite-dag-secants-functional32-20261220-v1。新隔离 claim/output 均 create-only；二者位于本任务独立研究卷，不能声称抵抗整卷丢失。已有工具、Git、Library 记录仍约束执行身份，目录消失不授权重跑。

worker 每进程 CPU30秒、AS1GiB、FSIZE8MiB、CORE0；linker 继承。父进程自身 CPU10秒、AS256MiB；采样跟踪跨 session PPID 闭包和(pid,start_ticks)，CPU30秒采样阈值；正常验收还要求 wait4 与 worker自身+已回收子进程两项实际 CPU 都不超过30秒。不是 aggregate cgroup hard quota。45秒 worker/group wall、55秒外层 timeout，保留 parent-death guard；失败时未知未见子进程终态保持未知。

完整合成 wire/header/native/reference 原字上界1962864 B。新 object/text 各最多1MiB、最终 ELF 最多2MiB。worker自写输出总量6MiB，含262144 B末尾保留；每个普通对象不超过2MiB。父层最终核 execution+claim 两根完整输出不超过8MiB，另给最终 receipt 131072 B 保留；冻结 source packet 单独保全。COMPLETION_RECEIPT、LAUNCH_RESULT、worker RESULT 与真实外层终态共同验收，不能只读 functional passed 忽略后续保全失败。正常输出不会依赖压缩率。

独立记录 parse/emit/link、case 构造、reference、native 调用及全进程 CPU/wall。native ns 计时只计目标调用区间，源级操作计数不冒充硬件指令数。资源上限不是对完成速度的保证；失败或 unknown 不自加预算、不改 key 重跑。

编译、fixture、reference、native、模型在准备阶段均为 0。唯一冻结请求须经 root 阅读完整 runner/launcher/协议后准入；所有原件先有 Library 保全，实际执行后立即再次保存完整原始结果。
