# 在 Linux x86-64 与 Windows x64 上复用 HIAREG02 条件计划

本实验把 `hia_arm64_flags` 的五个固定优化计划交给 HIA 发码。输入第一行必须是
`x86_64-unknown-linux-gnu` 或 `x86_64-pc-windows-msvc`，后接 LF 和计划原文。
HIA 工具输出 ELF 或 COFF 可重定位对象。它在 Linux ARM64 上运行时也生成这两种 x86 对象。
运行脚本仅复验固定样本，不打开服务，不接受外部对象、计划或任意命令。

## 如何复验

在 hepta-runtime 根目录使用 Node 22 或更新版本。H 指向 Hepta
`bd83e57e522d5717e22e8b2bd2aded9208f0caaa`。保留 LF 原文，Windows 检出也需关闭自动换行转换。
两仓输入的路径、Git blob、长度及 SHA-256 见 `pins.json`。
`test` 和 `numeric` 仅用 Node 及已检出的源码，`tools` 还调用同仓的 HIA 自举实验生成构建器源码。

```sh
set -eu
W=$(mktemp -d)
R=experiments/hia_x64_flags
node "$R/run.mjs" "$H" source > "$W/flags-x64.hia"
node "$R/run.mjs" "$H" test > "$W/actual.json"
cmp "$R/results.json" "$W/actual.json"
node "$R/run.mjs" "$H" numeric
node experiments/hia_call_bootstrap/run.mjs "$H" source builder > "$W/builder.hia"
node "$R/run.mjs" "$H" tools "$W/builder.hia"
```

`tools` 对固定构建器 HIA 源码做一次自编，再用它生成发码器。两次都由解释器执行 HIA。
它用 HIA 前端把 84,613 字节的发码器转换到 212,746 字节 Core，
给 HIA admission 分配 8 MiB 输出和 4 MiB 工作区。原文状态须为 0，首字节改为零时须拒绝。
预算是 4 亿个解释步骤，正例计数为 364,007,098。工具摘要、步骤数、五个数值对照摘要见 `tools.json`。
解释步骤和指令长度均不代表经过时间。

Linux ARM64 上另可实调构建器及发码器。需要可执行的临时目录、`/usr/bin/prlimit`，
以及能原生执行 AArch64 ELF 的 Linux。这里不链接或执行生成的 x86 对象。

```sh
node experiments/hia_call_bootstrap/run.mjs "$H" cold > "$W/builder"
node "$R/run.mjs" "$H" arm64-emitter "$W/builder"
```

`arm64-emitter` 只接受 `54c6f1dc…` 的 1 MiB 专用构建器。
子进程读取 HIA 原文生成 131,072 字节工具，必须逐摘要匹配 `7a3d7a05…`。
随后逐件核对 330 次请求的退出状态及全部输出。拒绝约定为 75 和空输出。

原生调用者需要各自的系统和编译器。在 Linux x86-64 上使用 `/usr/bin/c++`。
在 Windows 上使用已激活 x64 MSVC 开发环境的 PowerShell。分别运行相应的一条命令。

```sh
node experiments/hia_x64_flags/run.mjs "$H" linux-x64
```

```powershell
node experiments/hia_x64_flags/run.mjs "$H" win32-x64
```

这两个入口用解释器运行 HIA 发码，验证完整对象的固定 SHA-256、结构与指令模型，
仅链接当前系统的五个固定对象及 `probe.cpp`。每个函数对照 131,072 组输入，包含边界值、
相等输入和伪随机 u32。任一返回值不同即退出。只有该模式的成功输出才统计该平台 655,360 次原生调用。
仓内 `results.json` 记录的原生调用次数为零。

## 生成和检查范围

`link.mjs` 严格核对 HIA 片段，沿用已有参数、目标、计划检查和容器写入函数，
把 `lower.hepta.inc` 接到同一源码。f11 至 f16 负责指令选择、分配暂存位置、编码与条件位转换。
HIA 在工作区使用规范化的 AArch64 字描述计划，逐条生成不同长度的 x86 指令。
受测计划包含整数算术、按位逻辑、移位加法、比较、条件选择、带进位加法、无符号饱和与连续条件比较。
本实验验证的是从这些计划到两种 x86 对象的转换。源函数到计划的证明仍依赖上游绑定和校验。

| 固定函数 | Linux 正文字节 | Windows 正文字节 |
| --- | ---: | ---: |
| flow_mix | 43 | 47 |
| flow_exchange | 30 | 31 |
| flow_logic | 233 | 249 |
| flow_saturate | 35 | 35 |
| z | 18 | 18 |

最多六个 u32 输入，一个 u32 返回值。叶函数保持 RSP，使用 EAX 作为中间寄存器。
Linux 用 EDI、ESI、EDX、ECX、R8D、R9D，临时字节位于红区 [RSP−24, RSP−5]。
Windows 用 ECX、EDX、R8D、R9D，从 RSP+40 和 RSP+48 载入第五、六个参数到 R10D、R11D，
临时字节位于调用者的影子空间 [RSP+8, RSP+27]。
各有四个 u32 槽保存 w6 到 w9，另有 C、Z 两字节和条件比较的两字节后备值。
普通指令可以改写 x86 的硬件标志。后续条件仍读取保存的 HIA 标志。
比较用 SETNC 表示无借位，加法用 SETC 表示进位。HI 成立恰好对应 C+256×Z 等于 1。
只处理指定的纯叶函数，排除跨函数调用、异常展开和任意内存访问。

`test` 重新生成上游 25 个 ARM64 对象并核对绑定。
每个 x86 目标复验 5 个实际计划、116 个肯定控制和 44 个否定控制。
`model.mjs` 分别把 ARM64 指令字与 x86 实际正文解为符号项，按 u32 环绕和布尔谓词解释，
比较每个虚拟寄存器、C、Z 和返回值，同时记录相对于入口 RSP 的读写偏移。
不支持的指令或符号项超限会拒绝。9 个改错样本覆盖进位极性、饱和条件、后备值、槽位与栈参数。
`numeric` 以独立的字节和寄存器模型解释十份实际正文，逐项与五个数值公式比较。
本次复验得到 1,310,720 个一致的解释返回值。该模型仅用于上述固定指令序列。
结论限于这些输入、所列指令语义和标准调用约定，尚未证明通用汇编器、处理器或任意程序的正确性。
