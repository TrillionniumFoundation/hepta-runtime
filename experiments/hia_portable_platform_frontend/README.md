# 在 V8 运行五目标 HIA 汇编器的五条应用路径

复用[十一份 HIA 引导原文](../hia_portable_platform/README.md)，在 V8 内存中直接运行各组件。115 路源文件各生成 Linux、Android、macOS、iOS、Windows 五种 ARM64 对象，逐件核对长度和完整 SHA-256。新版覆盖全部 [113 路历史延后清单](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_deferred/matrix.jsonl)及两个三缓冲区样本。**115 条路径对应 112 种原文字节，575 件对象对应 545 种对象字节**。67/91、68/78、70/74 是相同原文，60/61 是语义相同的 v1 和 v2 拼写。编号均从 [Hepta 五目标清单](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_runtime_targets/hepta.jsonl)第零项起算。

## HIA 路径

| HIA 路由返回 | 原文 | 路径数 | 主要组件 |
|---:|---|---:|---|
| 1 | 基础 Core JSON | 51 | 准入、版本、发码 |
| 2 | 部分移动记录、存储借用记录、泛型枚举 | 3 | nominal 展开后走 Core |
| 3 | 协作任务、含任务的递归链 | 2 | task 展开后走 Core |
| 4 | v1 和 v2 类型化汇编 | 57 | frontend 直接生成 Core，再由 emit 发码 |
| 5 | 字节累加与非对齐字操作 | 2 | assembler 汇编、writer 写出 |

[调用流程](pipeline.mjs)对同一份输入构造五个「目标名 + LF + 原文」报文。HIA driver 返回目标号和头部长度。核实五份载荷相同后，共享一次 HIA 路由与 Linux 阶段，另四种对象分别由 driver 与 windows 从实际 Linux 对象生成。十一份模块均参与。JS 负责编排调用、分配和转交互不相交的内存、核对结果。未执行原生 ELF 的衔接指令或应用对象。没有用 Python、现成镜像、外部汇编器或链接器。

5 份复合程序的展开结果分别与 [独立规范 Core 记录](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_composite_five/report.json)的原文摘要、Core 大小和摘要一致。协作任务为 24,919 字节，泛型枚举 4,267 字节，部分移动记录 1,312 字节，存储借用记录 1,781 字节，递归链组合 33,381 字节。输入为未预展开的原始 JSON。

ARM64 原生桥在版本变换前对 JSON 做一次准入。这里对 56 路 JSON 另加一次变换后的准入复核，逐项记作 readmit。版本模块保留了命名标识符，解释器的输入语法要求编号。[适配器](promote.mjs)仅为这个固定模块做可逆编号，逐词还原后与输入完全相同。另由原始 HIA 汇编器分别编译命名版与编号版，65,536 字节中间镜像逐字节一致，正文 3,308 字节，与已发布摘要相符。

## 资源与反例

[局部解释器](wide.mjs)取自[共享模块](../hia_arm64_portable/portable.mjs)的三缓冲区函数。[入口校验](summary.mjs)固定共享源码并逐字检查局部副本。差异只有函数名、导出和输出、工作区、步数上限。发码器按真实接口分配 32 MiB 输出和 16 MiB 工作区。两者各自降到 8 MiB 时，HIA 会主动拒绝。本实验没有改动共享模块或生产预算。每次调用的深度上限保持 64。

通常每次最多一亿解释步。离线样本的 Core 超过 128 KiB 时，仅准入与发码可用四亿步。两项实际触发例外。数字是解释器计数，不能作为处理器性能。

| 编号 | 大小 | 单次超过一亿步的环节 |
|---:|---|---|
| 22 | 86,778 字节汇编生成 184,153 字节 Core | 发码 121,824,174 |
| 150 | 143,935 字节 Core 原文 | 准入 251,705,748、复核 251,783,016、发码 108,494,639 |

[低预算复验](limit.json)单独让共享解释器处理 150 的首次准入，确实在一亿步失败。[完整结果](results.json)包含 2,388,358,711 步，其中版本后附加复核占 740,702,915 步。总数只覆盖表内 115 路。每条 outputs 为该项五件对象的 SHA-256 小写十六进制文本依目标次序拼接后再取 SHA-256。object_ledger 按原文编号升序、目标次序拼接全部 575 项摘要后同样处理。

[额外检查](audit.mjs)包括 12 个拒绝。其中 u8 常量 256、未知运算和未定义操作数能通过文本渲染，随后由 HIA 发码器拒绝。另在 60 和 61 两种语法中把 u8 常量 255 分别换成 254、173、41。每对写法的 Core 和五件对象必须完全相同。30 个新对象都只在 MOVZ X0 的立即数字段变化，位置分别为 80、84、340、340、164。此处检验编码和分支选择，尚未运行这些函数或证明任意输入的正确性。

## 复跑

在 Runtime 根使用 Node 22，无需额外安装包。H 指向 [Hepta bd83e57e](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 的可信检出，W 为私有工作目录。test 覆盖 115 路和额外检查，耗时较长。limit 和 controls 可单独运行。object 接受固定编号与目标名，会先验收该原文的全部五件产物，再写所选对象。

~~~bash
set -euo pipefail
D=experiments/hia_portable_platform_frontend
node "$D/run.mjs" "$H" controls
node "$D/run.mjs" "$H" limit | cmp - "$D/limit.json"
node "$D/run.mjs" "$H" test | cmp - "$D/results.json"
node "$D/run.mjs" "$H" object 61 aarch64-pc-windows-msvc >"$W/u8.obj"
~~~

本次在 V8 内存中按组运行并汇总各项记录，用内存文件适配复验 controls、limit 和单对象返回。未在此环境运行 Node 文件系统入口。收据只证明这些固定版本、输入与预算的结果。未测五个系统上的应用行为，也未对其他原文作相同承诺。
