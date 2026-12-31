# 由 Agent 显式选择七目标条件码计划

这是独立的本地 stdio MCP 实验。它复用 [原协议和分帧](../hia_scalar_agent/)、
四个标量工具、[五个跨函数工具](../hia_call_plans/) 和两个已有 HIA 发码器。
旧命令与生产路由保持原样。服务不打开网络、不写入请求文件、不调用链接器或执行生成的对象。

## 运行

使用 Node 22，从 Runtime 根目录执行。H 指向 Hepta 的
`bd83e57e522d5717e22e8b2bd2aded9208f0caaa` 树，两个仓库均保留 LF。
[inputs.json](inputs.json) 绑定 Runtime 的 52 份文件，Hepta 路径和摘要来自这些已固定的输入清单。
主机目录只能由启动方传入。

```sh
set -eu
R=experiments/hia_flag_agent
node "$R/server.mjs" "$H" test | cmp - "$R/results.json"
node "$R/replay.mjs" "$H"
node "$R/server.mjs" "$H" stdio
```

MCP 客户端使用 `node`，参数依次是 server.mjs 的绝对路径、H 的绝对路径、`stdio`。
每条消息为一行 UTF-8 JSON-RPC，最长 65,536 字节，末尾 LF。
按顺序发送 initialize、notifications/initialized、tools/list。
在 tools/call 的第一个文本段读取 JSON。若 isError 或 JSON-RPC error 存在，调用方不能采用任何产物。

## 一次实际选择

六个新工具均以 `hia_module_flags_` 开头。完整客户端见 [session.mjs](session.mjs)。

1. 空参数调用 `guide`。从 samples 或 v1 取一份完整请求 q，指定有序的 platforms、objective、minimumSaving。
   七个显式目标分别为 Linux、Android、macOS、iOS 和 Windows 的 ARM64，以及 Linux 和 Windows 的 x86-64。
2. 用 q 调用 `assemble` 获取基线对象与 context，或调用 `suggest` 获取同一 context 和手写计划 plan。
   后者只给出建议。用 `diagnose` 和参数 `{plan}` 读取 HIA 诊断与指令字。
3. 用 `{...q, context, plan}` 调用 `select`。当 receipt.action 为 KeepBaseline 时返回全部基线。
   改动计划可能返回具体的 counterexample。没有找到反例的未绑定计划也不能采用。
4. 只有 SelectCandidate 才能继续。把 receipt.artifactSHA256 放入 selectedSHA256，
   连同上一步所有参数交给 `emit`。它重新生成并核对每个目标。对象按请求顺序提供小写十六进制正文和容器，
   应分别核对 `objects[i].sha256`。artifactSHA256 标识整批决定，与单件摘要用途不同。

context 绑定原始字节、导出、Core、目标和顺序、度量、门槛、逐目标基线和两个候选绑定记录。
服务不保存授权状态。context 用于检测旧提案，不能证明调用者身份。更改请求后请重新取 context。
相同 Core 的 v1 和 v2 输入也要分别取 context。

## 选择边界和证据

新工具仅接受随附的五份纯 u32 函数及各自两种精确拼写。每份候选计划必须与
[已核验的 HIAREG02 计划](../hia_arm64_flags/plans.json) 完全一致。
[ARM64](../hia_arm64_flags/) 和 [x86-64](../hia_x64_flags/) 的实际指令选择及对象写入由 HIA 在本地解释器中完成。
新工具用原 HIA 前端、Core 检查和 [flow 或 typed](../hia_portable_flow_targets/) 生成基线，
按目标从可用的冻结尺寸中选最小者，再核对 Core 和对象。进程只缓存核验后的固定基线，最多 110 件。
提案每次重新生成。ARM64 比对独立容器模型和指令读回，x86-64 核对容器、寄存器及条件码符号项、
栈访问集合和固定正文。服务按完整身份复用既有语义检查结果，不会在请求中运行证明器。

取 textBytes 比较指令正文，取 objectBytes 比较完整对象。仅当所有目标都严格节省且每件达到 minimumSaving 才采用。
例如 z 的 ARM64 Linux 对象从 typed 基线 576 字节变成 616 字节，macOS 则从 412 字节降到 356 字节。
共同请求 objectBytes 时全部保留基线。这里没有设备计时、执行吞吐或加载能力的结论。

[冻结回放](results.json) 含 15 个工具、80 条编号回复和 182 次针对新工具输出的对象核对，
覆盖 5 个程序、2 种拼写、7 个目标。70 份被选择的对象在两种拼写间逐字节相同。
五个改错计划均得到实际数值差异，另测了无绑定但等价的改写、旧 context、错误整批摘要、
无效诊断、错误参数和共同回退。真实子进程管道还检查了错误 UTF-8、过长输入和恢复。
数值反例来自受限符号项的有限求值，仅作诊断。测试没有调用生成物。
