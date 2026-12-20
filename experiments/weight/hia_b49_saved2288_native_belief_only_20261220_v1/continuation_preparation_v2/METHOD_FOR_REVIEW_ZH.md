# 同一 scientific key 的原生 Belief-only 2,288 状态续验合同 v2

## 1. 原失败与修正范围

原请求已真实执行并正常收集为 exit 1。它在 `load_bound_data → validate_identities` 预检停止：新的解析器把原文件顶层当成列表，而原字为 `{"domain_codes":{"0":"design161","1":"fresh128"},"rows":[...]}`。这是实现中的源绑定错误，不能归因于模型、输入数据或候选质量。

原 worker RESULT 为 3,340 B，SHA-256 `0cdd2aee54ac38e9dd54edbc31946ff1e44e90ed381b4203e9adc741cf9f1c17`；原 launcher RESULT 为 3,588 B，SHA-256 `2eff7387e193a24573ae63c0a310fda11fa157933003e7128c9e7299c34d2b76`。全部计数为零：ELF 加载、目标调用、参考模块导入、整数 head 参考、sigmoid 区间参考、模型、body、H、argmax、DP、训练均未发生。原 launcher 和 worker 两个进程已发生的成本必须保留。

原完整失败包含所有 10 个运行文件、3 个 durable 原件、原源准备包、原 Root 审阅与工具终态，21 成员，3,091,495 B，SHA-256 `ef45fcf60bd52e9158b3d70ce04d82662bee368b9973099fb9204fb7176215c2`，Library `libfile_fde3_f-7ac329d6084c819195957b1185594c7a_8da960a3c0b48191a74898256d846263`。

唯一数据解析修正是核对原顶层恰为 `domain_codes`、`rows` 两键，核对精确 domain_codes，然后读取 rows。内层 design161 的 4 字段和 fresh128 的 6 字段规则、原值域、原行顺序、全部 2288 行身份 SHA 不变。准备阶段必须直接静态解码完整原 JSON，并逐行检查这些规则，写 `IDENTITY_SCHEMA_STATIC_CHECK.json`；这不是模型或数值参考执行。

## 2. 同 key 继承与一次性入口

scientific key 继续为：

`wsp601614-b49-saved2288-native-belief-only-20261220-v1`

不得重发原 REQUEST，不得删除、覆盖或重新建立原 claim。本次源位于 `belief_saved2288_continuation_preparation_v2`。新的运行目录仅是原临时运行目录的 `continuation_v2` 子目录，durable claim 也仅是原 claim 目录的同名子目录。

`predecessor_integrity.py` 在建立续验 claim 之前读取冻结协议，验证原 13 个完整文件的路径、字节、SHA、原正常失败状态、全部零计数、原 73 文件身份通过记录，以及原两份 durable terminal 与原运行 terminal 逐字一致。原目录中除这个明确的 continuation 子目录以外，不允许新的前缀文件或软链接。续验 claim 和输出目录均须不存在，并只用 create-only 建立一次。

同样的完整前缀检查在最终终态再次执行。未知、连接中断或临时卷消失都只允许对当前原 key 只读对账。这个合同不会创建第二个 scientific key，也不把原失败写成未执行。

## 3. 扣除原成本后的预算

原实际记录彼此分开保留：

| 指标 | 原观察 |
|---|---:|
| wait4 完整 worker CPU | 0.281883 s |
| worker 自报 CPU | 0.265914 s |
| 原子进程组墙钟 | 0.3143954569968628 s |
| launcher 自身 CPU | 0.36798299999999995 s |
| launcher 总墙钟 | 0.6117009909939952 s |
| 原工具观察墙钟 | 0.666389855 s |

不能把 worker 自报 CPU 与 wait4 CPU 相加：它们是重叠观察。原 worker CPU 扣账采用较大的完整 wait4 数；launcher 自身 CPU 另计。工具墙钟含工具等待/传输观察，不冒充内核计时，仅用来保守收紧原外层封套。

续验采用更小的整数上限：

| 作用域 | 续验上限 | 与原观察的关系 |
|---|---:|---|
| worker RLIMIT_CPU、采样阈值、最终实际 CPU 通过门 | 29 s | 0.281883 + 29 < 30 |
| 子进程组墙钟和 alarm | 44 s | 0.3143954569968628 + 44 < 45 |
| 外层 timeout | 54 s | 0.666389855 + 54 < 55 |
| launcher 自身硬 CPU | 9 s | 0.36798299999999995 + 9 < 10 |

这些加法在前驱验证中按原十进制字符串作 Fraction 精确检查。采样阈值依然不是内核累计 CPU 配额；通过要求 wait4 与 worker 最终完整观察都不超过 29 秒。无 child worker，PID/start 与 PPID 闭包、终止收集和 parent-death guard 沿用已审监督器。内存仍为 worker 512 MiB、launcher 256 MiB；仅 CPU 8、nice 15；per-file FSIZE 8 MiB、core 0。

原 worker 写出 556 B claim + 3340 B RESULT 共 3896 B，从原 8 MiB worker 文件累计预算中扣除。续验 worker 累计文件上限为 8,384,712 B；普通单文件 2 MiB、两个终态各 131072 B、262144 B 终态预留保持。监督器回执是另一个既有作用域，不能把该 worker 限额描述为覆盖整个 ZIP 或所有监督器输出。

## 4. 科学输入、调用、数值与质量门保持原合同

原 `belief_saved2288_preparation_v1/METHOD_FOR_REVIEW_ZH.md` 与其协议完整保留并重新绑定。两臂模型固定为原 BP4 与 b980；全 2288 个已有 H48、原 masks/labels/身份、原 NumPy OUT4/p/Q6/actions/matches、profile、所有两个已资格 ELF、数学常数、独立参考源码及原头输入 wire 均逐字复用，没有新权重、转换、body 或 H 计算。

仅有四次未消耗的 target：

1. BP4：原生 B49 dot→clip→sigmoid→两个 terminal，全 2288 行。
2. BP4：保留原保存 Q0..3，替换两个 native terminal，原 first-legal argmax，全 2288 行。
3. 固定 b980：同一原生 B49 链，全 2288 行。
4. 固定 b980：同样的 Belief-only argmax，全 2288 行。

没有 native Q147，因此不能称完整 HIA head。原 recursive posterior、mass、law、NDU、body、DP 和训练仍为零。

每个实际 native logit 各有一次整数 head 参考和一次独立 sigmoid 区间参考；总计 4576 + 4576 行。后者包围的是 `sigmoid(clip(native_z))`，不是 NumPy p。每行直接检查概率误差 < 2^-47 和两个 terminal 各自误差 < 2^-46，13,728 次精确区间比较。与保存 NumPy 数字的 18,304 项差异另作完整原字和精确 dyadic 差异记录，不虚构 NumPy exp 误差界或位同承诺。

保存 Q0..3 的 18,304 个词不变，9,152 个 terminal 词必须来自真实 native 输出。两臂所有 4576 个动作及匹配字节必须与原保存结果同一，原始总结必须仍是 BP4 2267/2288、b980 2186/2288、5 修复、86 回退、91 动作变化、16 两臂均错。当前候选质量继续拒绝。若 native 算术或动作迁移不同，则保留差异并拒绝该迁移，不能据此选择新参数或把原候选改称通过。

完整数值/策略差异按原计划完成余下固定臂后报告；native 状态、内存、MXCSR 或系统异常则当前次立即停止。原生返回读取完整 u64；输入只读、canary、12 次 fegetenv、4 次 restore、10 个 mmap、6 次 mprotect、两 ELF load 预算全部保持。3 个 chain public exports 中仍只调用 target head，probe 与 scalar helper 外部调用为零。

## 5. 源差异与审阅状态

`V1_TO_V2_SOURCE.diff` 完整列出：

- 仅身份文件顶层封装修正，内层四/六字段规则不变；
- worker CPU 30→29 与扣除 3896 B 的累计文件预算；
- launcher 同 key 前驱核验、嵌套 create-only continuation、29/44/54/9 收紧预算及最终原前缀复核；
- 新 `predecessor_integrity.py` 的完整源码单独列出。

全部旧源和失败记录原字不动。准备脚本仅复制、解析静态 JSON、做哈希/AST 检查、冻结文件和打包；不 import 参考模块，不加载 ELF，不求任何数学参考。

本目录在 Root 审阅精确 REQUEST 后方可执行。SOURCE READY 不是实际通过；最终报告必须保留两个 process attempts 的真实成本、原零调用失败以及续验实际计数，不能隐去失败或重复运行已经完成的旧资格。

