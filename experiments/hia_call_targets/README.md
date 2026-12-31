# 同一份 HIA 跨函数提案在七个目标上的返回值

[上一轮](../hia_call_plans)从 HIA v2 生成完整的 Linux ARM64 程序，逐个检查函数和内部调用，再验证一份展开后的 HIAREG02 提案。这一层复用同一份原文、Core 和提案，增加 Linux 和 Windows 的 x86-64 发码，并逐目标重验五个 ARM64 对象。七份产物都只暴露一个纯整数叶函数。完整多函数基线仍限 Linux ARM64。

## 使用

在可信的 hepta-runtime 工作树中使用 Node.js 22 以上版本，保留 LF。H 指向 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。[依赖表](dependencies.json)列出两仓 22 个输入的长度、Git blob 与 SHA-256。无需 npm 安装。

```sh
set -eu
D=experiments/hia_call_targets
W=$(mktemp -d)
node "$D/run.mjs" "$H" test >"$W/results.json"
cmp "$W/results.json" "$D/results.json"
node "$D/run.mjs" "$H" source >"$W/x64.hepta"
node experiments/hia_call_plans/run.mjs "$H" example >"$W/request.json"
T=x86_64-unknown-linux-gnu
node "$D/run.mjs" "$H" report "$T" <"$W/request.json" >"$W/report.json"
node "$D/run.mjs" "$H" artifact "$T" <"$W/request.json" >"$W/score.o"
sha256sum "$W/score.o"
```

`report` 和 `artifact` 接收[原有六字段 JSON](../hia_call_plans/README.md)，最多 65,536 字节。需要显式指明下表中的目标。先通过原有的 Core 接纳、展开预算、源程序与机器码比较和 Linux ARM64 缩小门槛。只有结果为 SelectCandidate 才尝试跨目标发码。其他目标无独立缩小承诺。预算不足、指令不支持、身份或结果不符时退出失败，不向标准输出写入替代对象。示例的 Linux x86-64 对象为 624 字节，SHA-256 应等于回执中的 `record.object`，即 `882479cbcaf5ea0eccdbbc338f3504bac83f1759809db405724deb056888011d`。

| 目标 | 容器 | 对应本机复验参数 |
| --- | --- | --- |
| x86_64-unknown-linux-gnu | ELF | linux-x64 |
| x86_64-pc-windows-msvc | COFF | win32-x64 |
| aarch64-unknown-linux-gnu | ELF | linux-arm64 |
| aarch64-pc-windows-msvc | COFF | win32-arm64 |
| arm64-apple-macos13 | Mach-O | darwin-arm64 |
| arm64-apple-ios16.0 | Mach-O | 仅核对对象 |
| aarch64-linux-android | ELF | 仅核对对象 |

## 发码与检查

1. [合成脚本](join.mjs)从固定的 Hepta `shift.hepta.inc` 复用 HIAREG02 解析、操作数检查、ELF 和 COFF 写入函数，加入[x86-64 HIA 代码](x86.hepta.inc)。`source` 输出合并的 76,069 字节 HIA 原文。冻结的 HIA 前端将它转为 191,977 字节 Core。实际发码由原有的 threeBufferProgram 在 V8 中解释这份汇编器原文。可用 `core` 输出该工具的 Core 供外部复验。汇编器自身的完整 Core 接纳在现用解释器一亿步限制内未完成，未声称已原生自举。三份被优化的多函数输入均已通过各自的完整接纳。
2. HIA 的 f4 只接受两个 x86-64 目标名加 LF。f1 把计划归一化为沿用 ARM64 位域的 32 位字，暂存于独立工作区。f6 和 f10 至 f14 选择物理寄存器、编码 REX、ModR/M、SIB 和立即数，写出不同的变长 x86-64 正文。f2 和 f7 写容器。输入为目标行和原计划，输出和工作区各 4,096 字节。候选指令限 w0 至 w5、单个 MOVZ 可表达的 lit、add、sub、mul、add.i、add.lsl 的左移 1 至 3 和末尾 ret，最多 96 个归一化字。
3. Linux 的形参依次在 EDI、ESI、EDX、ECX、R8D、R9D。Windows 使用 ECX、EDX、R8D、R9D，按形参数从入口 RSP+40 和 RSP+48 读取第 5、6 个参数到 R10D、R11D。两个 ABI 都用 EAX 返回，遇到差值覆盖右操作数时用 EAX 保留左值。无外调、栈指针调整、内存写入或非易失寄存器修改。调用者负责正确的返回地址、影子空间及栈参数。Windows 采用叶函数约定。
4. [独立编码](reference.mjs)直接从计划文本构造预期 x86 字节。[容器与指令检查](x86.mjs)从头核对布局、导出名、栈读取和每条实际指令的寄存器语义。ARM64 使用已固定的独立对象模型、指令解码器和计划诊断器。所有目标重新从最终正文恢复模 2³² 的返回值多项式，与[原程序的各条路径](../hia_call_plans/expand.mjs)做全输入域有限差分比较。脚本只交付 HIA 生成的原始字节。
5. 适用范围沿用上一轮的无递归、无循环、无效果、1 至 6 个 u32 参数、唯一 u32 结果的多函数程序。证明依赖前端、指令模型、ABI 假设、JS 解释与算术检查。模型不覆盖硬件异常、并发、任意汇编或整个操作系统。

## 冻结结果与本机复验

[回执](results.json)包含三个例子各两份提案在七个目标上的 42 份结果。六对 Android 与 Linux ARM64 叶函数 ELF 内容相同，共 36 个不同对象。表内数值为共享表达式方案和 Agent 方案的正文字节数。长度不能说明速度。

| 原文 | Linux x86-64 | Windows x86-64 | 各 ARM64 |
| --- | ---: | ---: | ---: |
| score | 22 → 14 | 25 → 15 | 32 → 20 |
| combine | 30 → 22 | 42 → 34 | 36 → 32 |
| weight | 40 → 6 | 51 → 6 | 44 → 8 |

[组合测试](cases.mjs)另有 2,928 项编码与算术核对，覆盖六个寄存器的别名组合、移位和立即数边界，另查五参数调用、13 个拒绝项和三个解码负对照。冻结结果来自 V8 工具解释与模型检查，`nativeRuns` 为零。

在对应系统和架构用下列命令单独复验 ABI，替换最后的参数。Linux 和 macOS 要求有 C++17 的 c++ 驱动，Windows 要求已配置目标架构的 Visual Studio 开发者环境并可用 cl.exe。只使用固定、可信的工作树与临时目录。该命令不读请求或外部对象。

```sh
node experiments/hia_call_targets/run.mjs "$H" native linux-x64
```

[本机驱动](native.mjs)先重放完整回执，要求每个字节和固定摘要都相符。随后分别把两组对象链接到同一个 [probe.cpp](../hia_call_plans/probe.cpp)，每组 3 × 65,536 次函数调用。所有返回值与独立 C++ 表达式对照，每组前 2,048 个输入的三个校验和须分别为 3580057518、3430384 和 2564932435。只有该命令的实际成功输出才构成本机运行证据。没有移动端运行或跨语言性能结论。
