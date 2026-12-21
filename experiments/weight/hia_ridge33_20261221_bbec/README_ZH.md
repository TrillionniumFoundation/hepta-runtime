# HIA 原生 F64 除法与 33×33 Ridge 求解

在已有 `hepta.hia.program.fp64_words_research.v1` 和逐件校验的52份研究编译器源码上，新增并实际执行了有限F64除法和固定33×33、7个RHS的LDLᵀ求解。没有修改compiler、opcode、生产profile或borrowed-buffer gate。

## 实际结果

除法资格26/26通过：2个成功批次包含4,115个商，其中19个手写字值核对；另24项拒绝。Ridge synthetic资格30/30通过：7个成功例和23项拒绝，涵盖满秩、秩亏特征加ridge、零特征加ridge、广动态范围对角矩阵、非对称输入、非有限输入、非正pivot及中间溢出。

随后对**新的独立Tiny7复跑**中3种子×CE/Brier的六组冻结统计量执行6次原生求解。它们由全局FROZEN SHA `d825d09015ff9afaa68b3889157d14c834f7928e4a3e0571ba6d3908baf93770` 绑定；并非丢失的原run_v1六组输入。

| 实际六例检查 | 结果 |
| --- | --- |
| 原生返回、完整scratch/output页、只读输入、canary、MXCSR | 6/6通过 |
| 对NumPy解的最大元素绝对差 | 4.536301889679351e-16 |
| 最大相对∞范数解差 | 8.700612478809644e-15 |
| 最大scaled backward error | 1.2266412658848436e-17 |
| 同一定义的固定J：native minus NumPy | 六例均0.0 |
| native D→F32→官方safetensors实存重读 | 六例均通过 |
| 对对应冻结ridge候选完整1,031参数比较 | 六例均逐位相同，0差异字 |

读取实际统计量前，比较协议固定为SHA `26e9b192db8f36c97b817dbc7186a9d18504592096b0beb797d2ac4cd52c0139`，预先限定六个问题、统计量SHA、λ=0.01、CE η=1、Brier η=0.4、容差和F32比较规则。准备阶段只进行7项合成parser检查。实际比较没有打开数据集、标签、split、normalization或test文件，没有训练、模型前向或重选候选。

## 数学和数值顺序

求解 `M D=G`，其中上游已冻结 `M=HᵀH/n+0.01I`。程序依次构造单位下三角L及对角Δ，再作前代、对角除法、回代。H和G的构造仍由上游完成。

F64加、乘复用已有RNE及渐进下溢primitive；减法翻转被减数符号后执行加法，没有FMA。除法将有效数归一到53位、比值归一到 `[1,2)`。q从1开始且 `0≤r<den`；每轮使用 `2r`、比较和减法，整数中间值小于 `2^54`。normal收集53位，subnormal按指数收集所需位数；以 `2r` 与den比较执行ties-even，最小半个subnormal及signed zero另行处理。

除法独立参考使用 `Fraction` 精确有理数舍入；LDLᵀ另用顺序Python/Fraction参考核对完整工作页，并与NumPy solve比较解差和残差。固定J按 `J0−<D,G>+<D,MD>/2` 比较，并对照上游保存的直接目标值。这些资格结果不构成编译器整体形式化证明，也不保证每个实数SPD矩阵均能通过浮点pivot检查。

## 外部入口与helper前提

最终除法ELF**仅导出** `hia_f64_positive_division_v1`；求解ELF**仅导出** `hia_ridge33_ldlt_v1`。驱动强制导出集合检查，编译器再次核验二进制defined exports。

`finite_positive_divide_rne`、`ldlt_numerator`、`triangular_numerator` 均实际使用borrowed read view，没有scalar C导出。除法helper依赖有效operand offsets、有限分子、严格正有限分母；它不是不可信输入的公开wire入口。Numerator helper还依赖固定维度、有效workspace和已构造因子。公开入口及求解过程在调用前建立这些条件。

Ridge输入10,624字节、scratch 10,568字节、输出1,912字节。输入只读，三个buffer须有效且不重叠。Schema、精确长度、输入有限性与对称性均在首次scratch写入前验证；所有算术完成且结果有限后才写输出。失败可保留scratch中间值，输出整页保持原值。调用者需检查完整返回状态和完成字段；不宣称进程崩溃时的原子提交或生产owner事务。

资格驱动保护输入为只读，并比较完整映射页及canary；默认RNE与非默认rounding+FTZ/DAZ初态交替测试MXCSR保留。只链接已有 `abort`、`memset`，没有宿主浮点求解器调用。

## 失败和成本

前三个除法attempt均为0次native调用，并保留原源码、HIA、错误与成本。第一版自动暴露scalar helper，被资格驱动拒绝；第二版显式scalar export含resource descriptor，被type gate拒绝；第三版空scalar export与borrowed-byte契约混用，被ABI gate拒绝。最终改用真实读取operand的borrowed helper，满足既有契约，未放宽gate。

成功除法资格记录CPU0.263764秒，synthetic Ridge资格CPU0.341393秒。六个实际native调用累计CPU8.514101毫秒、墙钟8.608785毫秒；包含来源核对、参考、NumPy比较及F32存取的比较阶段记录CPU0.143345秒、墙钟0.151236秒。失败及记录范围见 `ATTEMPT_COST_LEDGER.json`；未计时的Agent推导、编写、准备、环境恢复及上游训练不被记为零。这些不是端到端训练加速或NDU收益测量。

## 复现与范围

`source/` 是本轮源码；HIA、冻结协议及聚合结果同目录保存。私有完整证据另含ELF、Core/object、每次调用前后完整页、参考字节、真实M/G、父/候选模型、依赖归档和失败attempt。公开子集不含实际权重、M/G或原始页。

跨目录复现可先设置 `native_harness.SOURCE`、`native_harness.COMPILER`、`native_harness.QUALIFIER` 为保留row源码、固定compiler和原资格驱动路径，再调用 `qualify_division.main(new_output)` 或 `qualify_ridge.main(new_output)`；固定SHA检查仍生效，输出目录必须为新目录。实际六例使用已冻结 `ACTUAL_SIX_PROTOCOL.json` 和相应私有输入。

本轮关闭固定尺寸原生求解及真实冻结候选参数一致性这一具体缺口。参数身份验证和质量/采用门分别报告；没有把本轮计为额外模型质量实验，没有生产模型或线上交易修改，也未宣称全局NDU最优搜索或任意神经电路理解已完成。
