# 解析原始 JSON 并更新内存键表

本实验用三份固定 HIA 原文将 JSON 消息转换成带类型的键，在内存中插入、替换和删除。所有输入均为合成数据。没有真实连接、任务或外部操作。没有新增原生台账记录。

## 离线复验

在 hepta-runtime 根目录使用 Node.js 20 或更新版本，无需第三方依赖。

```sh
node experiments/hia_portable_message_chain/check.mjs
```

[检查程序](check.mjs)逐字节复算[调用记录](chain.json)和[计步对照](ticks.json)，并执行[原有指令与范围对照](../hia_arm64_portable_inputs/checks.mjs)。每条记录含输入、初始工作区、完整输出和最终工作区摘要。V8 内存环境中已重放测试，文件读取与摘要由内存绑定提供。

## 语义判据

原文固定在 [54f82e3](https://github.com/TrillionniumFoundation/hepta-runtime/tree/54f82e39baf0510a5d3a8ae2981a92643e21a2ab)，路径和 SHA-256 见[源码清单](chain.mjs)。同一消息分别经 536 和 537 两套原文解析。每次核对完整的 HRCJR001 布局和正文。再交替选取其中一个解析器的**实际返回字节**作为 540 输入帧的主体，不重新生成这段数据。

- 12 份记录覆盖整数、同形字符串、零、负数、可精确表示的大负整数，以及首尾空白变化。通知对象特意使用不同于规范 JSON 的键顺序。
- 540 的独立 Map 判据校验键类型、序号、重复插入、重复删除、旧项失效、活动项数量、整个回包和完整的 4096 字节工作区。最后活动项归零。
- 45 次调用包含 24 次正常解析、12 次状态观察、2 次格式诊断和 7 次拒绝。第 3 次插入后追加一份截断帧，核对拒绝的同时保留原状态。语法错误得到 256 字节诊断记录，长度或容量不符得到专门的拒绝码。

[共享的三缓冲区解释器](../hia_arm64_portable_inputs/core8.mjs)沿用原先的默认容量。只有显式选用 message 入口时才允许 sdk_message 原文的 64 KiB 工作区、布尔 select、无符号检查除法和余数。预检在解析前固定完整原文摘要。这是固定用例的解释证据，不代表所有语法、硬件或部署形态。

## 两种计步规则

[上一批七个入口](../hia_arm64_portable_inputs)的 63 条回执保留原样。[计步器](meter.mjs)复算各条的输入、输出、状态和步骤，并另记函数进入次数。V8 每个基本块与每个操作各收一步。[Hepta 91abfa71 的 VM](https://github.com/TrillionniumFoundation/Hepta/blob/91abfa71d5a5046958fc09f796f351652b27d77e/hepta/hia_program_runtime.py#L458-L473)还对每次调用计一步，包括最外层 f0。对七个入口，84,500,859 步加 34,476 次函数进入，换算得到 84,535,335 个 VM 计步。该换算只针对这些固定数据，不用于推断 CPU 耗时。

可选地用 Hepta 的 63 条冻结回执单独核对计数。参数只读，程序校验原始摘要 90f7af39f3a6ce8ed81a7bf76fd53f0ebf6bea22b545ff0a66672af0bde915e8。这里的比对只读取回执，不执行原生程序。

```sh
node experiments/hia_portable_message_chain/check.mjs \
  --native-receipts "$HEPTA/experiments/hia_runtime_memory_packing/events.jsonl"
```

## 逐字节复原调用帧

如已检出 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_runtime_memory_packing)，可额外复核完整传输。以下命令只读取冻结的 JSONL。

```sh
node experiments/hia_portable_message_chain/verify_frames.mjs \
  "$HEPTA/experiments/hia_runtime_memory_packing/events.jsonl"
```

[复原程序](wire.mjs)按调用器的 32 字节小端头、四段边界标记和三个缓冲区重新构造输入帧。用实际 HIA 解释结果的返回值、完整输出和最终工作区构造回读帧。逐次比较原始台账中的 initial 和 readback 摘要，同时复核各个缓冲区、帧大小和 VM 计步。

在 V8 中复算七个程序共 63 次调用的 126 个方向帧，发送和回读各 30,797,716 字节，计步 84,535,335。另检查四个帧边界与原生回执内容变更。本次复核没有加载打包产物，不增加原生调用或业务路径数。
