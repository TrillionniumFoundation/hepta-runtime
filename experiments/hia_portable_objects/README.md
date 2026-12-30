# 在离线 JavaScript 中用 HIA 自己生成 ARM64 对象

[汇编入口](objects.mjs)直接解释 Hepta 的 [shift.hepta.inc](https://github.com/TrillionniumFoundation/Hepta/blob/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_arm64_leaf_shift/shift.hepta.inc)。保留全部 77,362 字节原文。目标行和 HIAREG02 寄存器文本进入三缓冲 f0。寄存器解析、指令、目标文件头、节表、符号、对齐和返回长度均由原始 HIA 决定。JavaScript 只提供解释器、显式目标与输入边界。它不修补生成结果，不执行返回代码。

直接使用[共用解释器](../hia_arm64_portable/portable.mjs)中的三缓冲区入口。保留 BigInt 定宽运算、块参数和调用检查。每次最多 1,000,000 个解释步，最大调用深度 64，输出 4,096 字节。这里的步数按块和操作计，和 Core VM 的预算口径不同。

## 直接生成

H 为 [Hepta dce6ad09](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac) 的本地根。R 为包含本目录的 hepta-runtime 根。Node.js 20 或更新版本，无 npm 包。生成命令从 H 只读取一份完整的 HIA 汇编器原文，先核对固定 Git blob 和 SHA-256。示例产生返回 `3*(x+y)+10` 低 32 位的单导出函数 pair。

```sh
set -eo pipefail
D="$R/experiments/hia_portable_objects"
printf 'HIAREG02 2 pair\nadd w0 w0 w1\nadd.lsl w0 w0 w0 1\nadd.i w0 w0 10\nret\n' |
  node "$D/run.mjs" "$H" assemble aarch64-unknown-linux-gnu > pair.o
```

| 目标 | 格式 | 代码起点 |
|---|---|---:|
| aarch64-unknown-linux-gnu | ELF64 ET_REL | 64 |
| aarch64-linux-android | ELF64 ET_REL | 64 |
| arm64-apple-macos13 | Mach-O 64 | 320 |
| arm64-apple-ios16.0 | Mach-O 64 | 320 |
| aarch64-pc-windows-msvc | ARM64 COFF | 64 |

也可使用无宿主依赖的 ES2020 接口。调用方从可信检出提供经[清单](inputs.json)核验的原文。纯模块检查长度和受支持语法，工具身份由宿主保证。

```js
import {objectAssembler} from "./objects.mjs"
const assemble = objectAssembler(verifiedSource)
const plan = "HIAREG02 2 sum\nadd w0 w0 w1\nret\n"
const result = assemble("aarch64-pc-windows-msvc",plan)
if (result.rejected) throw new Error("invalid register plan")
const objectBytes = result.bytes
```

目标必须显式选择。寄存器计划上限 4,096 字节，ASCII、单空格、末尾 LF。参数为 1 至 6 个 u32，返回 w0。最多 128 个操作再加单独一行 ret。详见 [原始方言](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_arm64_leaf) 和 [位运算扩展](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_arm64_leaf_shift)。未知目标、非 ASCII 和输入超长由宿主拒绝。原始 HIA 报拒绝时只返回空字节，命令行退出 2。只在退出码 0 时使用输出。

## 重放

```sh
node "$D/run.mjs" "$H" test | cmp - "$D/results.json"
```

[对照](replay.mjs)读取上述 H 和 [Runtime 00beba8e](https://github.com/TrillionniumFoundation/hepta-runtime/tree/00beba8e0175f25f996bf0e9d11d2a1681c4911d) 的固定输入。先取 16 份旧计划与 16 份新计划，按已发布证明清单的 136 个指令字位置独立还原全部目标对象。[测试专用布局模型](reference.mjs)根据 [独立读回器](https://github.com/TrillionniumFoundation/Hepta/blob/dce6ad09d80f1770a1151fac375a0557c23afaac/experiments/hia_arm64_leaf/leaf.py) 按字段构造对象，生产入口不导入它。再以 16 份额外样例检查新符号名、常数、最大指令数、最长符号、COFF 内联与长名称、7 种移位和位运算。

[V8 实测](results.json)逐字节比对 240 个完整对象。160 个历史对象按原始字节去重为 96 个，涵盖 18 种正文。每个目标还有 42 条 HIA 语法或寄存器使用拒绝。独立比较器检测到 720 次人为改变的对象字节。这些改动只测试比较逻辑。最大输出 1,640 字节，单次最多 87,877 个解释步。

V8 中核对的是完整对象字节、指令与已发布记录。Node 路径另用内置 crypto 检查计划和原生对象 SHA-256，当前环境没有实际启动 Node，也未重跑 Lean、LLVM、平台链接或真机测试。本能力限于 HIAREG02 的直线整数叶函数，不覆盖通用 Core、任意汇编器源码或应用级等价性。
