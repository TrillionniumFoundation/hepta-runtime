# 在 Linux ARM64 上从 HIA 源码构建七目标计划汇编器

这项实验把[跨函数提案](../hia_call_plans)和[七目标字节与算术核对](../hia_call_targets)推进到工具自身的重建。构建器读 HIA 原文，直接写 Linux ARM64 可执行文件。新命令 `seven` 读一条完整目标名、LF 和 HIAREG02 计划，直接写 ELF、Mach-O 或 COFF。该命令的运行期分派、解析、寄存器分配、指令编码和对象布局全部在 HIA 中。命令不接收 HIA v2 应用原文。原文展开、Agent 提案及其验证仍由上一轮流程承担。

## 从源码重放

需要可信的 hepta-runtime 工作树、Node.js 22 以上版本和 LF 检出。H 指向 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。[依赖表](pins.json)固定上游模块及两份清单。Hepta 需要 [平台清单](../hia_portable_platform/inputs.json) 中除 lean 和 ledger 外的文件，以及 [七目标清单](../hia_call_targets/dependencies.json)中的 hepta 部分。无需 npm 包。

```sh
set -eu
D=experiments/hia_call_bootstrap
W=$(mktemp -d)
node "$D/run.mjs" "$H" cold >"$W/builder"
node "$D/run.mjs" "$H" source seven >"$W/seven.hepta"
node "$D/run.mjs" "$H" core seven >"$W/seven.core.json"
node "$D/run.mjs" "$H" test >"$W/replay.json"
cmp "$W/replay.json" "$D/results.json"
```

`cold` 汇合并核对 11 个 HIA 模块，使用[专用 1 MiB 入口](../hia_flag_native/standalone.mjs)从第八个构建器模块生成专用 HIA 原文。由解释器执行该程序，输入为专用 HIA 原文自身，得到固定的 327,680 字节种子。其 SHA-256 为 `54c6f1dc152e09303f7c5bd792201782e206e0d76acf10020d2979f4d542b47a`。该步骤不读取旧编译器二进制。`source` 另支持 builder、x64、shift，`core` 另支持 x64、shift。

第八个原始模块的解释回执照旧保留。旧镜像启动段给编译器的两个缓冲区均为 4 MiB，违背 f0 要求的精确 1 MiB，实际命令无法完成自编译。专用入口仅调整 f55 生成的两条容量指令，详见[修正及对照](../hia_flag_native/README.md)。`source builder` 输出专用原文。独立构建需要一并检出 hia_flag_native 的 standalone.mjs、hia_portable_platform 的 elf.mjs，并保留 [wide.mjs](../hia_portable_platform_frontend/wide.mjs)。

`test` 独立重做三份工具前端转换、Core 接纳、四次可执行文件发码和上一轮完整模型核对。接纳器输出区为 8 MiB，工作区为 4 MiB，每份工具最多四亿步。仅三次工具接纳就需要约 10.34 亿解释步，建议给完整解释重放预留至少 30 分钟的 CI 预算。`native` 会用本机接纳器替代三次慢速解释接纳，可以单独运行。

## 原生重建与对象核对

仅在可信 Linux ARM64 主机及本机 ARM64 Node 中运行。需要可执行的私有临时目录。ADMISSION 必须来自受信构建阶段，使用固定 HIA Core 接纳器和本机 I/O 入口。它无参数，标准输入为 Core 原始字节，输出为恰好四字节小端 u32，进程成功退出。ADMISSION_SHA256 由该受信阶段提供。该值用于文件身份核对，调用者仍负责确认程序来源。此入口仅供本地 CI，不向 Agent 开放路径或命令参数。

```sh
node "$D/run.mjs" "$H" native "$W/builder" "$ADMISSION" "$ADMISSION_SHA256" >"$W/native.json"
```

[本机脚本](native.mjs)核对两份入口的文件摘要与 ELF 架构，把已核对的字节复制到私有临时目录，结束时删除目录。成功须满足以下所有条件。

1. 三份工具的 Core 返回零，错误输入 `{}` 返回 4294967291。工具原文及前端结果都与[冻结回执](results.json)逐项匹配。
2. 从种子编译自身三次，每代都逐字节等于最初的种子。三代各自生成 x64、shift、seven，九次输出均须符合单独固定的专用镜像摘要。对照原始解释回执中的同一工具镜像，除两条容量指令的立即数外每个字节均须相同。
3. 使用第三代产出的命令，分别将同一份固定计划交给对应的单架构工具和 seven。42 个请求产生 84 个对象。两个分支的输出均须逐字节匹配上一轮从原文语义重新核验过的对象。
4. 在七个合法目标行上将每个字节逐一替换为 #，包括 LF，共 160 个拒绝样例。再加一个 x86 未支持的左移四位提案。所有 161 例都须由 seven 返回拒绝，标准输出为空、退出码为 75。信号、超时和其他退出码均失败。

若要保留已核对的命令，可在同一受信构建目录内从固定种子重建。下面仅发出一份目标对象，不链接或运行它。

```sh
chmod 700 "$W/builder"
"$W/builder" <"$W/seven.hepta" >"$W/seven"
printf '%s  %s\n' 1b68c57ba45c65cca29044f00b94e724e466cc13891e63b7e35fea55f78e3728 "$W/seven" | sha256sum -c -
chmod 700 "$W/seven"
printf '%s\n' x86_64-unknown-linux-gnu 'HIAREG02 2 weight' 'mul w0 w0 w1' ret | "$W/seven" >"$W/weight.o"
printf '%s  %s\n' 9e003e9e2166185049389c90463959eda1060e5ae90eb850bb2c102ce741d63f "$W/weight.o" | sha256sum -c -
```

## 实测范围

| 工具 | HIA 字节 | Core 字节 | 解释接纳步数 | Linux ARM64 命令字节 |
| --- | ---: | ---: | ---: | ---: |
| x64 | 76,069 | 191,977 | 330,331,823 | 131,072 |
| shift | 77,362 | 193,267 | 329,732,185 | 131,072 |
| seven | 87,612 | 219,884 | 373,730,044 | 131,072 |

上表与冻结回执来自解释重放。三次接纳分别按 Core 摘要记录，汇总时复用对应的接纳结果。仓内 test 入口重新计算每次接纳。构建器最高变量号 1699，三个发码器最高 2382。原 94,480 字节合并方案的 237,714 字节 Core 超过四亿步预算。[新目标解析](selector.hepta.inc)在长度检查后按 8 字节小端载入覆盖 ARM64 目标名与 LF 的全部字节。尾段可与上一段重叠。两个 x86 目标沿用原解析器。两个前缀集合互斥，[合成脚本](merge.mjs)复用共同的 HIAREG02 检查与对象写入函数。

七个显式目标和 ABI 见[上轮表格](../hia_call_targets/README.md)。七目标命令本身只做目标与计划格式检查和发码，不证明调用者自拟计划等价。这里的语义证据限于此前三份无副作用 u32 样例的六份受检计划。原生重建验证的是构建器自身及其生成的计划汇编器。只有独立的 native 成功输出可证明在对应系统上实际运行过这些工具。没有执行任何应用候选、部署移动端程序或测量速度。
