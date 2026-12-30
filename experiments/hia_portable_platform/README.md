# 由十一份 HIA 源码在 V8 构建五目标汇编器

[输入](inputs.json)取自 [Hepta bd83e57e](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_platform_boot)。本包只用 Runtime [共享解释器](../hia_arm64_portable/portable.mjs)与 JavaScript 承担引导。没有读取旧二进制、调用 Python 引导器、外部汇编器、链接器或 QEMU。实测的是首代构建。重建结果作为数据比对，未加载执行。

| [构建收据](results.json) | 字节 | SHA-256 |
|---|---:|---|
| 十一段连续 HIA 原文 | 2,531,633 | `f42080e110e266a785a01cf43ba9a076c94e71246f740eeec7e6bfd297c7b80c` |
| Linux AArch64 静态 ELF | 3,145,728 | `7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584` |

## 从原文得到首个镜像

1. [原文恢复](source.mjs)按固定顺序读取 11 个源文件，按原行号和上下文应用 12 份 HIA 差分。依照已发布的启动协议，三个组件只调整首行模块名。另读取历史差分收据、Lean 调用表和五目标清单作为验收依据。Node 入口校验 26 份输入的 Git blob、长度与 SHA-256。源和期望输出均固定，摘要只用于校验。
2. [主流程](build.mjs)先把完整连续原文交给原始 HIA 路由器。路由状态必须为 6。检查 HIA 返回的十一对偏移和字节数是否完整、连续、逐段还原原文。接下来直接从连续输入取这些实际区间作为被编译数据。
3. 共享解释器运行第八模块 assembler 的 f0，依次读取全部模块，包括它自己的原始 HIA 文本。每次都由 HIA 解析文本、生成机器码、编排栈帧和分支并写出静态 ELF。每件中间 ELF 的入口为 0x4000f0，从文件偏移 8192 到程序头中的使用末尾是模块正文。十一份正文逐件和 Hepta 已发布的参考摘要核对，合计 3,129,732 字节。JavaScript 无须实现 AArch64 指令发码，也无须单独调用生成启动区的内部函数。
4. [写出检查](elf.mjs)顺序暂存这十一份完整中间 ELF，共 3,538,944 字节。原始第九模块 writer 在 4 MiB 工作区协议下读取这段真实输入，输出最终 ELF，入口 0x2000f0。核对每个实际正文的放置字节、偏移 8192 至 9056 的 864 字节衔接区、整件摘要和 21 个 BL 的目标。文件实际使用 3,138,788 字节，64 KiB 对齐后余 6,940 字节。

上述一次分段、十一次汇编和一次整体写出共 283,872,296 个 V8 解释步。每次分段最多 5 千万步，汇编 1 亿步，整体写出 2 千万步。深度上限 64。每次汇编输出和工作区各 1 MiB，路由和整体写出各 4 MiB。按原有接口在内存复现跨模块调用，缓冲区由宿主分配并转交。整个过程没有放宽共享解释器限额。

## 五目标调用

HIA driver 对 `targets` 加 LF 返回 112 字节目标清单，并拒绝未知目标。[实际发码](direct.mjs)使用清单编号 h567 的 `experiments/hia_x64_additional/version.hepta` 未改动原件。这份程序带有命名入口。先构造成目标名、LF 与源码，交给 HIA driver，再把它返回的头长度用于切分源码。HIA route 对该原件选择 5，即三缓冲区汇编路径。每一目标都单独调用 HIA assembler 和 writer。后四项还将实际 Linux 对象交给相应 HIA 转换器。原件作为数据，不由共享解释器当作工具执行。

| 配置 | 容器 | 字节 |
|---|---|---:|
| aarch64-unknown-linux-gnu | ELF | 3792 |
| aarch64-linux-android | ELF | 3792 |
| arm64-apple-macos13 | Mach-O | 3664 |
| arm64-apple-ios16.0 | Mach-O | 3664 |
| aarch64-pc-windows-msvc | COFF | 3634 |

五件对象均与 [Hepta 清单](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_runtime_targets/hepta.jsonl)的完整 SHA-256 相同。启动协议中名为 pipeline_native 的模块和这个未改动原件保留各自的输入摘要。

## 改写、拒绝与验证边界

[变体](checks.mjs)轮流将一个模块中的指定常量改成实际加减表达式。每次都把整条新源码流交给原始 HIA 路由器。确认只有一个区间内容发生变化，复用其余十件已核对的中间结果。重新汇编变化部分并由 HIA 写出全件。变体只作为数据，原始受信编译工具保持不动。

[差分结果](changes.json)中 11 个镜像互异，version 的正文增长 40 字节，其他各增长 56 字节。逐一检查改写后的正文、所有兄弟模块、分支变位和整件摘要。七个负例分别是九段、十段、十二段、缺末尾换行、未知操作、错误方言和超长分段。未知操作通过分段后由汇编器拒绝，另外六个由路由拒绝。原版的 Lean 证明范围是指定向前 BL 等式，本包核对了源表与指令的对应关系，未运行 Lean 或证明整个编译器。

## 复跑

使用 Runtime 源码树和上面指定版本的 Hepta。H 指向 Hepta 根，W 指向私有临时目录。Node 无需另装包。test 包含首代与小样本五目标发码。changes 在同一进程中先重建首代，再跑全部改写和拒绝，耗时较长。后四条是独立的字节输出接口，object 只接受上述固定原件及目标名。

```sh
set -eo pipefail
D=experiments/hia_portable_platform
node "$D/run.mjs" "$H" test | cmp - "$D/results.json"
node "$D/run.mjs" "$H" changes | cmp - "$D/changes.json"
node "$D/run.mjs" "$H" stream >"$W/stream"
node "$D/run.mjs" "$H" image >"$W/g0"
node "$D/run.mjs" "$H" targets
node "$D/run.mjs" "$H" object aarch64-pc-windows-msvc >"$W/version.obj"
```

在 V8 内存中完成首代流程和逐项变体、拒绝、目标发码检查，另复验 Windows 返回字节。共享解释器 Git blob 为 `7ef5c33f18ac5202ac8a770e1720b1464163bba3`。尚未启动 Node 的文件读取入口。没有用这次输出启动下一代、执行应用、复验全部 6,820 个对象或检查其他设备。
