# NDU Q32 单步：已完成原生功能资格及证明边界

事件：`wsp4e1f-ndu-q32-native-step-20261221-r1`。本报告整理原有执行记录，没有重新调用 Core、VM、原生函数或模型。原 `METHOD_ZH.md`、`PREPARATION_SUMMARY.json` 中的 prepared-only 字段保留为执行前历史；实际终态以本报告和 `AGGREGATE.json` 为准。

## 1. 已完成的工作

固定 HIA 程序已通过 Core 准入、直接原生构建、同实现编码复核，以及全部 **496 个预先固定案例**的功能检查。两轮原生与两轮 VM 的四份结果角色各含 **488 个精确返回、8 个 trap**，全部与原冻结任意精度整数 oracle 的期望值相同。测量文件完整取回 27 页、1,725,181 字节；归档核验使用 Python 整数，避免把大于 (2^{53}) 的 u64 JSON 值经浮点数转换。[结果汇总](AGGREGATE.json)和[原回执索引](ORIGINAL_RECEIPT_PINS.json)给出身份及计数。

独立机器码精化验证没有通过：实际终态为 **unsupported**，具体原因是检查器的 Safe Core 域不包含 `int.shr.checked`。因此，本事件成立的是固定程序、固定环境、固定工作负载的功能资格，不能称为全部输入的机器码精化证明。

baseline 与 candidate 指向同一个共享库 SHA。预设指标是 artifact 大小，均为 13,720 字节，改善比例 0，终态 `unchanged`、`adopted=false`。这不是模型质量或速度改善试验，没有修改任何模型权重、运行训练或更新生产环境。

## 2. 数学对象与原程序关系

来源固定为 [hepta-private-ci@7e6060e2 的 recursive.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/codex-rs/hepta-ndu/src/recursive.rs) 及同提交的 [fixed.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/codex-rs/hepta-ndu/src/fixed.rs)。逐文件 SHA 在 `source_snapshot/SOURCE_IDENTITIES.json` 和 `TYPE_SOURCE_IDENTITIES.json`。

本次实现的数值步为

\[
V=\operatorname{clamp}_{[L,H]}\left(I+\operatorname{RNE}\left(\frac{DU}{2^{32}}\right)\right),
\]

其中 (I,U,L,H) 为有符号 i64 的值，ABI 用 u64 位模式传递，(D\in[0,2^{32}])。进入计算前要求 (L<H\)、(L\le I,U\le H\)；不满足则 trap。RNE 表示最近舍入，正好一半时取偶数。

原程序使用足够宽的整数中间量。HIA 核则在完整有效 i64 域上采用 u64 分肢：令 (M=|U|=a2^{32}+b\)，分别计算 (Da\)、(Db\) 的高低部分，再依据余数与商奇偶处理 tie，最后恢复符号。该构造能表达 `i64::MIN` 的绝对值，不依赖有符号 i64 中无法表示的正值。相加用模 (2^{64}) 字运算和符号位检测溢出；正、负溢出分别投影到 (H,L\)，否则按有符号顺序截断。这与在宽整数中先求和再投影的数值目标一致。算法说明和边界分析属于源级推导，不替代实际机器码的全输入证明。

这个核没有迁移完整产品协议：事件标识、去重、512 步调度、投影次数序列化、证据所有权和交易数据通路仍不在本次 ABI 中。它也不是 Joint196 的 Q147/Belief 模型。不能把一次整数递归算子的资格表述为整个 NDU 或 Weight-Space Programming 系统已原生化。

## 3. 固定工作负载与执行次数

案例在执行前由 `source/prepare.py` 固定，完整文件 `WORKLOAD.json` SHA 为 `7536415de44a6b1a3674792741c5deb0070eaf33dca05e90fa0b0e3bd33aaf6c`。

| 案例组 | 唯一案例数 | 内容 |
|---|---:|---|
| 全范围边缘组合 | 448 | 8 个 I 边缘值 × 8 个 U 边缘值 × 7 个折扣值 |
| 有界投影 | 40 | 5 个正、负及极端区间 × 4 组角点 × 2 个折扣 |
| 非法域 | 8 | 折扣越界、相等或倒置边界、I/U 越界 |
| 合计 | 496 | warmup=0，repetitions=1 |

四份结果角色是记录组织方式，不能据此把执行次数写成“四次调用”。实际保存的 `native_runs` 和 `reference_runs` 显示：

| 实际执行单元 | 数量 | 每单元工作量 | 合计 |
|---|---:|---:|---:|
| 正常原生子进程 | 2 | 488 次被计时返回调用 | 976 次 |
| 原生 trap 子进程 | 16 | 1 次触发 abort | 16 次 |
| VM 参考子进程 | 2 | 496 个案例，包括 8 个 trap | 992 个案例 |

所以原生部分是 **18 个子进程、992 次入口调用**，其中 976 次返回、16 次 abort。所有原生和参考子进程的记录都确认已终止。16 个原生 trap 的返回码为 -6。VM 参考运行不执行原生代码。总模型 forward 数为 0。

完整原工作负载最初因 inline 文本上限被拒绝，没有启动 Core 或原生执行。执行前的传输修订仅把 488 项普通返回的 expected 分离到本地 oracle 对照，保留全部参数、顺序以及 8 个 trap 期望；正式 `WORKLOAD_WIRE.json` 为 59,111 字节。实际测量随后与原完整工作负载逐项核对，覆盖没有减少。原拒绝、修订说明和独立审阅都留在私有完整包。[传输说明](TRANSPORT_AMENDMENT_ZH.md)

## 4. 原生产物和验证层级

| 项目 | 实际结果 |
|---|---|
| 函数 / ABI | `ndu_q32_step`；5 个 u64 参数、1 个 u64 返回 |
| Core | 3 个 block，56 个 operation |
| 栈帧 | 768 字节 |
| 共享库 | ELF64/x86-64，13,720 字节 |
| 机器码 text | 2,427 字节 |
| 目标文件 | 3,216 字节 |
| 生成路径 | HIA 直接机器码；无 C/Rust/LLVM 生成或外部 assembler；使用 GNU ld 2.42 链接 |
| 未解析外部符号 | `abort` |

源文件 SHA `cf52f281…354b5` 与规范化 Core SHA `2b2a75f4…65aed` 是不同字节表示。公开目录同时保留原格式源与实际规范化字节；没有把格式哈希混为编译身份。

- **Core admission：proved。** 原安装的 whole-program checker 接受此规范化 Core。这是准入谓词，不是整个语言可靠性的机器证明。
- **Encoding check：proved。** 对同一 Core 使用同一已识别实现重新生成和链接，完整 object/ELF 字节相同、符号与 ABI 库存一致。同实现仍可能共享缺陷，不能称独立语义精化。
- **Independent lowering refinement：unsupported。** 原证据明确指出 `int.shr.checked` 在检查域之外；solver 为 null，没有独立全输入证明。原 `deadline_met=false` 字段也保留，不擅自把不支持改写成超时通过或失败反例。
- **固定案例功能检查：PASS。** 返回与 trap 行为均和冻结 oracle 相同。该经验覆盖不等于穷尽全部 i64 输入。

原共享库 SHA 为 `df01bd668069f50a8578ebdb069bca084f4ab998d2055e60472a0180884a46a3`；目标文件 SHA 为 `b00778ec3162da6c4af81db849af3f88e5eeff88282c8d8cdd10001ebdfeedce`。交付阶段只将原 base64 读回字节解码到新文件并核 SHA，没有加载或执行这些二进制。

## 5. 成本口径与保全限制

正常原生两轮的 ctypes 标量调用耗时合计分别为 1,297,492 ns 和 1,404,412 ns；它们包含 FFI 开销，不包含所有子进程、链接、校验、传输和研究成本。相同 artifact 的两次计时不是速度优化对照。

原参考进程组墙钟字段为 9,455,408,158 ns。各原生进程和参考进程的单独墙钟均在汇总中逐项保留；不能把嵌套时段和组时段相加冒充端到端时长。

原已执行的保存输出 oracle 检查内部 CPU 为 0.037072289 秒，其外层记录回收 child CPU 为约 0.090259 秒。前者包含在后者中，不能相加。该检查没有新增 Core、原生或模型执行。

**本实验完整 CPU、完整端到端墙钟和外部助手成本仍未知。** 服务端 `full_cost_ledger` 混有历史 context-null 记录，不能全归因到此事件，也不能当成已完整本地取回。首次公开交付时，原 capture 元数据声明 393,216 字节，而当时文件中可核验的五页 prefix 只有 327,680 字节；原报告如实保留了这个差异。随后主代理从原先已经返回并保留在 functions.store 的原始 content 字符串恢复第六页，六页现共 393,216 字节；前五页与原文件逐字相同，原 next_cursor 保持不变。这次补齐没有新服务器读取或执行。它仍只是全局 ledger 的部分前缀，远端不可变完整 ledger 身份保留在私有原 evaluate 终态中；首版报告、归档 SHA 和 Library v0 历史继续保留。这不影响已完整取回的 27 页本事件 measurements，但限制成本总计的完整性。

## 6. 可复现材料与下一缺口

公开内容为原 HIA 核、固定 workload/oracle、准备与保存结果校验源、实际聚合和精确原件索引。私有包保留全部已存在原始回执、未通过的传输与 refinement 请求、分页测量、原生/object 字节和成本 prefix；它不把缺失的全局 ledger 页列为已保全。

在同一正式 HIA 后端复现需固定原 catalog/backend/worker 身份，以及目标 ABI、链接器和执行契约；公开目录不是编译器全环境镜像。纯 Python 准备源可以重建冻结数值输入，校验源可检查已保存 measurements，二者都不调用模型。

下一工程缺口是扩展或选择能覆盖该已冻结核的独立精化验证路径，并把单步核接入原事件所有权、状态序列与回滚合同后另行验证。本次没有执行这一步，也没有证据说明它提升 Hepta Neuron 的端到端收益。
