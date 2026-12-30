# 在 V8 从 HIA 汇编器原文生成首代镜像和五目标对象

配合 [Hepta dce6ad09](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac) 和 Runtime 的[共享解释器](../hia_arm64_portable/portable.mjs)。本包依赖支持工作区快照的版本，测试时 Git blob 为 `7ef5c33f18ac5202ac8a770e1720b1464163bba3`。输入限[固定清单](inputs.json)。全程不加载返回的代码。

## 两份首代静态 ELF

[自举检查](bootstrap.mjs)读取原始 HIA，同时将同一原文作为编译输入。cli 直接接收字节。cold 使用 HIA64CF1 模式 0，历史对象长度字段均为零。两者都不需要旧机器码、外置启动对象、链接器或 HIA 宿主包。每个结果均为 327,680 字节的 AArch64 静态 ELF，入口地址 0x4000f0。

| 输入 | HIA 解释步数 | 完整 ELF SHA-256 |
|---|---:|---|
| [h479 cli](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_a64_cli) | 19,769,062 | `eee46716f782ce94cf82179086a08351993fd23132c56c1a587801ed6d36ce2f` |
| [h480 cold](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_a64_cold) | 22,651,017 | `4cc3ed67ead7396869c26fe863e37a59b45d28d955d5ad6df04bf646bc507d0f` |
| cold 单行等价改写 | 22,651,017 | `0ac381ee4c8b88c216c28915679f1cc871e97929b9e106f9133b4fa7c04eb774` |

第三项把调用返回值传递从 MOV x9,x0 改成 ADD x9,x0,#0。编辑版解释器输入和被编译源码均使用这一行改动。结果与原版相差 2,997 个字节，匹配既有编辑版稳定镜像。三项均用完整摘要对照既有原生记录。另检验旧对象字段非零、源码截断和输出短一字节的拒绝。

## 前端如何读回自身

1. h201 assembly_core_frontend 在 V8 读取自己 225,810 字节的原始 HIA 文本。54,381,352 步输出 565,947 字节紧凑 Core，包含 38 个函数、830 个基本块和 3,430 条操作。[独立结构模型](core.mjs)从固定编号汇编另行生成同一 JSON，逐字节相等。数字字面量保留原始十进制，避免 u64 经浮点取整。
2. h202 assembly_renderer 单次处理整个 Core 时触及共享解释器的 1 亿步上限。[分组器](render.mjs)仅沿完整函数边界切分，每组带同一模式和模块头，最长 77,473 字节。h202 解释各组，宿主去掉重复文件头并依次拼接。9 组共 526,552,456 步，单组最多 71,554,875 步。拼接后与原文逐字节相等。组内可以引用其他组的函数，组仅用于文本回译，没有独立的链接含义。
3. [发码阶段](targets.mjs)接收拼好的实际回译结果。按[冷启动源码恢复规则](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_arm64_cold_start)给 cli 应用四份 HIA 差分，给对象写入器应用两份。HIA 选择目标，汇编器产生内部 ELF，写入器接收原文和该 ELF 的真实字节，返回 Linux ET_REL。其他四个目标从这个对象继续重排和封装。宿主只调用 HIA 工具、分配缓冲区、转交结果并核验。每份源码的公共发码阶段只做一次。
4. h479 和 h480 也各从未经改动的原文走同一五目标路径。内部 ELF 由恢复后的新版汇编器生成，其摘要和两份早期汇编器的自身首镜像分列。[结果](results.json)记录每件长度、完整摘要和步数，逐件与 Hepta [五目标清单](https://github.com/TrillionniumFoundation/Hepta/blob/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_arm64_runtime_targets/hepta.jsonl)对照。保留原文的私有可见性。另测未知目标、无效汇编、无效写入器输入和前端语法错误。

| 原件 | Linux ELF | Android ELF | macOS Mach-O | iOS Mach-O | Windows COFF |
|---|---:|---:|---:|---:|---:|
| h201 | 285184 | 285184 | 284800 | 284800 | 289988 |
| h479 | 274976 | 274976 | 274440 | 274440 | 281870 |
| h480 | 274496 | 274496 | 273960 | 273960 | 281410 |

## 复验与限制

H 指向可信 Hepta 树。在 Runtime 根目录运行，W 是已有的私有临时目录。Node 不需安装其他包。test 包含较长的解释执行。image 和 object 的标准输出是原始二进制。只有摘要和结构通过后才返回字节。

```sh
set -eo pipefail
D=experiments/hia_portable_bootstrap
node "$D/run.mjs" "$H" test | cmp - "$D/results.json"
node "$D/run.mjs" "$H" image cli >"$W/cli.elf"
node "$D/run.mjs" "$H" image cold >"$W/cold.elf"
node "$D/run.mjs" "$H" object frontend aarch64-linux-android >"$W/frontend.o"
```

可选对象输入为 frontend、cli、cold，目标名见收据。Node 文件入口校验 Git blob、长度与 SHA-256。本轮在无宿主文件接口的 V8 中分阶段重放共享引擎、全部受测 HIA 和逐件核对，另测 image 和 object 返回路径。尚未在 Node 发起文件入口。

两份早期汇编器的输入输出各限 1 MiB，工作区 1 MiB，每次最多 3,000 万步。前端 2 MiB 输出、128 KiB 工作区。回译每组 4 MiB 输出和 4 MiB 工作区、65,536 个节点和 128 层 JSON 深度。前端和回译每次最多 1 亿步。对象各阶段最多 5,000 万步、4 MiB 缓冲区。解释调用深度上限 64。

本轮产出两份首代镜像、一个等价改写镜像和 15 份对象。解释器、分组与跨模块编排仍依赖 JavaScript。未从本轮首镜像执行下一代，未重新链接对象或在手机与其他设备运行程序。原文回译和历史摘要对照不能替代语义证明。
