# 在没有原生汇编器的设备上重放两份 HIA 程序

这个 ES 模块解释 Hepta 中已经在 Linux AArch64 与 Apple Silicon 验过的两份 HIA 原文。[寄存器诊断](https://github.com/TrillionniumFoundation/Hepta/tree/3d972841bf74e33b67fa88c916c32548e1bc2877/experiments/hia_arm64_reg_diagnostics)返回错误位置或预期指令字。[计时判定器](https://github.com/TrillionniumFoundation/Hepta/tree/3d972841bf74e33b67fa88c916c32548e1bc2877/experiments/hia_arm64_trial_gate)处理既有配对观测。两者的算法均来自 HIA 原文。

[解释器](portable.mjs)只需 JavaScript 的 BigInt、DataView、Uint8Array 和基本集合。它不访问网络、不执行用户提案、不调用原生程序，也不会下载或部署对象。目标是给不具备原生工具的客户端一个可核对的参考路径。

## 命令行

使用 Node.js 20 或更新版本。H 指向 [Hepta 3d97284](https://github.com/TrillionniumFoundation/Hepta/tree/3d972841bf74e33b67fa88c916c32548e1bc2877) 的完整检出目录，R 指向本仓。文件须保留原始换行。加载器按[固定清单](inputs.json)检查两仓 10 份输入的字节数与 Git blob 身份。

```sh
D="$R/experiments/hia_arm64_portable"
node "$D/run.mjs" "$H" test
printf 'HIAREG02 2 sum\nadd w0 w0 w3\nret\n' | node "$D/run.mjs" "$H" explain
printf '%s\n' '{"name":"bitcase0_31","margin":50000}' | node "$D/run.mjs" "$H" count
```

第一个例子的 w3 未定义。替换为 w1 后，应返回 0x0b010000 和 0xd65f03c0。第二个例子的阈值单位为百万分之一，分组通过掩码为 15。这只说明已有 Apple M5 观测通过该条件。当前设备没有参加计时，也没有因此选用对象。

## 模块接口

从本地同版本的可信包中传入两份固定 HIA 源码文本。仅将待查的计划作为数据传递。Web 模块不依赖 Node 的文件加载器，集成方须自行确认程序来源和版本。

```js
import {portableTools} from "./portable.mjs"
const tools = portableTools(diagnosticSource,trialSource)
const feedback = tools.diagnose("HIAREG02 2 sum\nadd w0 w0 w1\nret\n")
```

`tools.count(bytes)` 接收 6,160 字节的 HIATRL01 定长帧。[配对工具](timings.mjs)使用两个种子组的固定顺序，按组内链接顺序稳定排列。计时数据的来源、目标环境与程序身份由上层确认。诊断位置按 ASCII 字节计算。

## 复核范围

[重放](replay.mjs)在独立的 V8 环境运行。[结果](results.json)包括 32 对名称和计划，其中 24 个不同文本，136 个指令字与 Lean 公式清单一致。再对照五目标的寄存器证明清单，核对 160 组对象摘要及代码偏移。另检查 24 个首次错误、最长指令序列和 6 个错误计时帧。40 次重放的 640 个分组计数与原生判定器相同，4 次通过，涉及 2 个函数。各阈值共用原始记录。

模块只解析本次需要的 hia-asm.v1、Core v9 三缓冲区子集。内存采用私有输出和只读输入视图，usize 按 64 位处理，先核对块参数、类型和操作，再按输入限制、步数和调用深度解释。它不实现完整 Core 所有权或效果验证。仅用于这两份可信程序。没有生成目标平台对象、重跑 Lean 内核或替代原生性能测试。此次重放直接提供已核实的 Git 内容，Node 文件加载和真机浏览器尚未实测。
