# HIA 直接机器码候选工具

[server.py](server.py) 给本地 Agent 提供两个接口，支持 JSON Lines 和 MCP stdio。
从零开始可运行 [example.py](example.py)。客户端没有预置的 HIA 程序。它从工具说明获得第一份源码，按自己的尺寸目标选择计划，核对并丢弃返回的对象。示例和服务均不会调用提交的函数。

## 接入

使用 Linux x86-64、Python 3.12、Hepta 的 Python 依赖和 jsonschema。MCP 测试使用 mcp 1.29.0。ROOT 指向 [Hepta 25d57f8](https://github.com/TrillionniumFoundation/Hepta/tree/25d57f8435b4d1f4370accd74641620c7948e09d)，F 是 [FRAMES](https://github.com/TrillionniumFoundation/Hepta/blob/25d57f8435b4d1f4370accd74641620c7948e09d/examples/hia_selfhost_capacity/frames/bootstrap.sh) 的 second/compiler。用绝对路径，并在未设置 HEPTA_* 变量的环境中启动。

```sh
set -eu
python3 -IB example.py --hepta "$ROOT" --compiler "$F" --transport mcp
python3 -IB example.py --hepta "$ROOT" --compiler "$F" --transport json
python3 -IB trial.py --hepta "$ROOT" --compiler "$F" > observed.json
cmp observed.json trial.json
```

在 MCP 客户端选择本地 stdio，命令填 python3，参数依次填下列各项。将大写占位符替换为对应的绝对路径。

```json
["-IB","SERVER_DIRECTORY/server.py","--hepta","ROOT","--compiler","F","--transport","mcp"]
```

用相同参数将最后一项改成 json，即可每行发送一份请求。第一行可以直接使用下列内容。

```json
{"tool":"hia_machine_options","arguments":{}}
```

## 谁决定改写

1. Agent 把返回的 `result.example` 作为参数再次调用 `hia_machine_options`。对实际任务，提供原始 source、明确的 target 和 max_stack。服务只接受 linux-x86-64-sysv，栈预算是调用者保证在入口 RSP 下方可用的私有字节数。零表示只接受无栈算术。
2. `ordered` 保持算术顺序。`share` 由 HIA 合并操作和有序输入相同的纯表达式。两个计划分别给出操作数目、寄存器需求、实际栈占用、代码段大小、对象长度、Core 和对象摘要。超预算的计划保留成本，不能领取对象。无合格选择时返回空列表。
3. Agent 可根据负载决定保留原实现或选取合格的 `choice`。将原参数连同 choice 交给 `hia_machine_object`。服务从原文重算两个计划，核对选择与预算，再按实际预算发射并完整检查选中对象。它返回 base64 编码的可重定位 ELF、源摘要、改写记录和发射凭据。没有跨会话隐式工作区。
4. 选择绑定原始文本（包括注释）、目标、工具身份、栈预算、两份候选及其摘要。文本或预算变化后要重新取回候选。选择可跨进程复核。回执没有安装或运行权限。

## 语义和限制

支持 v1 或 v2 文本指向 v8 Core，也接受字符串形式的 v8 JSON。限单一纯导出，1 至 6 个同型参数，一个同型结果，一个块。类型为 u8、u32、u64 或 64 位 usize。仅允许回绕加减乘和按位与、或、异或。可显式传入 helper 选择符合约束的私有函数，接受 [内联](https://github.com/TrillionniumFoundation/Hepta/tree/25d57f8435b4d1f4370accd74641620c7948e09d/examples/hia_selfhost_capacity/live) 和分组记录 v4 的受限形状。服务不会猜测会影响语义的转换、位宽或溢出行为。

启动时在私有临时目录内由固定编译器构建 HIA 工具。前端、准入、计划枚举、字节级检查和协议仍由 Python 承担。Agent 决定是否采用共享计划和是否领取对象。HIA 工具完成对应的显式改写和机器码发射。比较阶段可以在内部构造超出调用预算的候选以测量占用，不会将这类对象发给客户端。检查只覆盖该整数片段和声明的机器模型。还需由实际调用方确定库装载、调用者契约和独立性能门槛。

[冷会话验证](trial.json) 各启动两次 JSON 和 MCP，共 192 次请求。每个会话返回 16 个经检查的对象、14 份候选列表、1 份引导和 17 个明确拒绝。四种位宽的重复表达式样例在零栈预算下都只允许共享方案。无重复的压力样例在零栈预算下都保留空列表，提供 112 字节后两个方案都可用。单个示例从 16 字节缩为 13 字节，124 参数分组样例两案均为 373 字节。尺寸没有反映执行耗时。外部大模型的生成、调度、部署和真实应用收益仍待单独测量。
