# 同一 JSON 正文的两条 HIA 投影路径

这里比较 [hepta-runtime 27536d0](https://github.com/TrillionniumFoundation/hepta-runtime/tree/27536d056f1e61517b6e3a02358461c034c149f6) 清单第 529 和 535 项。两个入口的入参布局不同。语义对照只提交内存中的合成文本，方法名 `tools/call` 和颜色名均为数据。没有真实工具注册、服务请求、文件操作或部署。

## 离线复验

使用 Node.js 20 或以上版本，从 hepta-runtime 根目录运行。无需第三方依赖。

```sh
node experiments/hia_portable_projection/check.mjs
```

[用例](cases.mjs)校验五份固定 HIA 原文的 SHA-256，重建[完整记录](result.json)，然后执行[七项错误控制](checks.mjs)并核对[两份固定前缀](prefixes.json)。已在 V8 环境中使用本地文件内容及 UTF-8 和摘要函数绑定复验。

| 路径 | 实际数据来源 | 独立核验 |
| --- | --- | --- |
| [529](../../hia/native/runtime_mcp_protocol.hepta) | HRJPRQ02、模式和 JSON 正文 | 解析得到 HRJPRR02 投影 |
| [536](../../hia/native/sdk_message.hepta) 或 [537](../../hia/native/sdk_message_target.hepta) | 同一正文包入 HRCJQ001，两个解析器交替使用 | 逐字段复核 HRCJR001 及完整正文 |
| [539](../../hia/native/sdk_request_target.hepta) | 上一步的实际返回字节 | 复核 HRQPO001、字段顺序、各段起点与长度 |
| [535](../../hia/native/sdk_frontend_bridge_target.hepta) | HRQFB001 中拼接原始正文及两个实际中间结果 | 与 529 及独立构造的 HRJPRR02 逐字节比对 |

12 个有效样例区分数字与同形字符串、负数、空字符串、嵌套对象、可选字段缺失与空对象、中文、转义、顺序和缩进。判据按原始 UTF-8 字节位置计算 arguments 和 _meta 段，不使用 JavaScript 字符序号代替字节。返回值 192 表示头大小，正式比对范围包括其后附带的 ID 与名称。529 在返回记录之外还会写临时区，完整输出只固定自身的回归摘要。

58 次解释调用包括 48 次有效路径运行、两条扩容请求、一条恰好足量的容量对照、四条拒绝和三条格式诊断。有效 12 对的头及正文全部一致。记录中的 steps 合计 7,822,037，另有 109,521 次函数进入。计步不表示 CPU 耗时。

## 解释范围

[共享解释器](../hia_arm64_portable_inputs/core8.mjs)需要显式选择 protocol、front 或 request。它支持固定原文中单个基本块内的只读借用，只允许转换索引、一次复制和配对结束。复制时核对范围及来源与目的缓冲区是否分离。不支持跨块或跨调用延长借用，也不证明任意程序的内存安全。

- 529 使用 16 KiB 工作区。按实际入口标签进入函数，含一处 b19 入口和 usize 结果。
- 535 和 539 各自使用逻辑长度为 96 MiB 的全零临时工作区，按写入需要分配 4 KiB 页，每次上限 64 页。本批实际至多 3 页。稀疏工作区的 state 摘要由逻辑长度及按页号排序的已写页摘要构成，不能直接与整个 96 MiB 的哈希比较。
- 本实验没有运行 Linux 原生对象，保留[336 条原生缺口](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_runtime_memory_packing/remaining.jsonl)。此前已有对照的 536、537、539 不重复计为新增路径。

## 两个明确要求空输入的入口

[328](../../hia/native/directory_service_prefix.hepta)和 [623](../../hia/native/workdir_service_prefix.hepta) 的 f0 先检查只读参数长度。非零会立即返回 0xffffffff，输出过短返回 0xfffffffe。只接受空输入。

[附加检查](prefixes.mjs)对两份固定原文分别执行六次，覆盖恰好足量、额外尾区、少一个字节、单字节输入、花括号输入及输入输出均不满足时的优先顺序。独立提取写入函数的偏移、宽度和原始整数字面量，要求全部写入连续。共提取 2,012 和 1,601 段，按小端重建 16,092 和 12,805 字节，与逐条解释结果和工作区一致。只比较内存字节，不保存或执行其内容。不能把空输入成功折算成非空业务正例。
