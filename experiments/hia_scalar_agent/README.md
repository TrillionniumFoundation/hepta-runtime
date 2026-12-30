# Agent 提交一次计划，在四个 ARM64 目标上共同验收

独立 stdio MCP 实验。Agent 从工具领取语法和样例，提交原始 HIA 与寄存器提案，读取精确指令、反例与对象。服务只运行用户选定的受信 HIA 工具。不执行提交的程序或生成的对象，不写入仓库，不启动网络监听，不改变现有 Rust 服务或生产工具表。

## 启动

在 hepta-runtime 根目录运行。使用 Node.js 22 或更新版本。H 为 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 的本地检出目录。服务检查固定工具的长度与 Git blob，并按[四目标清单](../hia_portable_multitarget/inputs.json)核对原文和模块拼接结果。

```sh
set -eu
D=experiments/hia_scalar_agent
node "$D/server.mjs" "$H" test | cmp - "$D/results.json"
node "$D/smoke.mjs" "$H"
node "$D/server.mjs" "$H" stdio
```

客户端设置命令为 node，参数依次是 server.mjs 的绝对路径、H 的绝对路径和 stdio。每行一个 UTF-8 JSON-RPC 消息，至多 65,536 字节，换行结束。先发送 initialize 和 notifications/initialized，再请求 tools/list。只声明工具能力。没有任务、订阅、取消执行或多客户端复用。

| 工具 | 输入与用途 |
|---|---|
| hia_scalar_guide | 空对象。返回 v1、v2、HIAREG02 实例、四个目标和选择条件 |
| hia_scalar_assemble | source、symbol、platforms。生成原始对象和摘要 |
| hia_scalar_diagnose | plan。返回指令或首条诊断，未判断源码等价 |
| hia_scalar_select | 将 guide 返回的 example 原样传入即可试用。另可改计划、平台、objective 与 minimumSaving |

tools/call 的第一个文本段是 JSON。无效原文返回 isError，调用方不可使用任何产物。对合法请求先看 receipt.action，逐平台的 local 仅说明该目标单独采用的条件。objects 按请求顺序给出小写十六进制对象，调用方应与 artifactSHA256 对照。

## 语义和共同选择

使用[四目标普通 HIA 汇编](../hia_portable_multitarget)、[显式寄存器对象写入](../hia_portable_objects)、[多项式检查器](../hia_portable_choice)和独立对象模型。每个目标重新汇编，要求 Core 逐字节相同。只接受 1 至 6 个 u32 参数、一个 u32 结果、无效果的单块标量子集。返回值比较覆盖该域全部输入，前提是受信模型和检查实现正确。需要额外的 Lean 寄存器定理时另见[带检查的 MCP 客户端](../hia_arm64_checked_client)。

所有请求目标都满足等价、严格节省、指定门槛后，才一起选用。示例原文为 3x + 3y + 10。正文均节省 248 字节。以对象总长为指标，Linux 和 Android ELF 节省 320 字节，macOS 和 iOS Mach-O 节省 248 字节。门槛设为 300 时，共同请求返回四份原件，只请求两个 ELF 目标则返回两份提案。ELF 相同并不能推导系统加载器、依赖或 ABI 全部可互换。

## 复验范围

[协议测试](test.mjs)在 V8 中完成 29 条带编号的请求，核对 10 组选择和 38 份对象，覆盖反例、参数错误、恢复和平台顺序。另有初始化通知及格式错误测试。[分帧测试](frame_test.mjs)对 131,613 字节的输入采用六种分段，九条回复完全一致，并保留末尾没有换行的半条消息。V8 复验使用等价的 UTF-8 解码适配器。旧版 Android 回归结果不变。见[冻结结果](results.json)。Node 进程管道由 smoke.mjs 单独验证，不能从内存回放推断该命令已通过。没有对这四套系统的实机速度、链接、安装或局域网分发作出结论。
