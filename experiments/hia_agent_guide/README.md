# 给新 Agent 的 HIA 语法与诊断

这是面向 [hia_static_mcp](../hia_static_mcp/README.md) 的客户端工具。打开 [guide.json](guide.json) 可读到语法、模式、ABI 和失败处理规则。[selection.schema.json](selection.schema.json) 定义目标选择请求。示例来自当前服务的 `tools/list` 和 `hia_inventory_describe`。服务端仍只有发现、汇编、读取三项工具。此实验不注册新工具或写入 Agent 配置。

## 第一次调用

在本目录运行。使用 Python 3.11 以上版本的标准库。将 `HIA` 设为静态 MCP 离线包的完整安装目录，保持安装权限，先关闭占用该目录的客户端。脚本核对启动器、清单、Rust 服务和 `hia-all` 的固定身份。使用经核实的安装包，摘要不能证明发布者身份。

~~~sh
set -eu
HIA="$HOME/hia-static"
python3 -IB run.py discover --install "$HIA"
python3 -IB run.py select --install "$HIA" <<'JSON'
{"targets":["x86_64-unknown-linux-gnu"],"input":"text","product":"object","abi":"embedded"}
JSON
~~~

`selected` 给出可编辑的 `arguments`，不会自动提交示例。`needs_choice` 列出可选模式，保留歧义。`unsupported` 停止本次请求。`separate_endpoint` 说明还需独立的多目标服务和显式调用。目标列表不可省略。以下演示使用 jq 修改发现到的常量，发送完整源码，取回并核对全部产物页。

~~~sh
printf '%s\n' '{"targets":["x86_64-unknown-linux-gnu"],"input":"text","product":"object","abi":"embedded"}' \
  | python3 -IB run.py select --install "$HIA" \
  | jq -ce 'select(.status=="selected") | .arguments | .source |= sub("const [0-9]+";"const 23")' \
  | python3 -IB run.py assemble --install "$HIA"
~~~

默认输出元数据及核对后的摘要。需取得全部字节时增加 `--hex`。建议程序化接收大文件，避免把整段机器码放入模型上下文。已有 MCP 连接的应用可直接导入 [guide.py](guide.py)，使用同步的 `rpc(method, params)` 回调，传入解包后的 JSON-RPC result。

~~~python
from guide import Guide

guide = Guide(client.rpc)
plan = guide.select({"targets": ["x86_64-unknown-linux-gnu"],
                     "input": "text", "product": "object", "abi": "embedded"})
if plan["status"] == "selected":
    request = dict(plan["arguments"], source=edited_source)
    report, candidate = guide.assemble(request)
~~~

`candidate` 是核对过页边界、源摘要、工具身份、完整对象摘要与格式的 bytes，服务拒绝时为 None。客户端输入错误或协议不一致会抛出异常，CLI 返回 `client_error`。任何情况都不会执行对象、替换已审阅的版本或切换目标。

## 从模板写第一段程序

~~~text
hia-asm.v2 hepta.hia.program.v8 byte_demo
exports(shift)
fn shift(x:u8) -> (u8) effects() entry(start)
block start(*)
  delta:u8 = const 23
  result:u8 = int.add.wrap(x,delta)
  ret(result)
end
~~~

第一行分别指定汇编拼写、Core schema 和模块名。参数与结果显式标型。`block start(*)` 只在函数指定的入口块复用形参，其他块必须列出自己的参数。在同一块中先定义值再使用，跨块传递参数，块末使用终结指令。v2 可写 `delta:u8 = const 23` 和 `value:u8 = call step(x)`。显式声明并传播效果。不要擅自将检查溢出的操作换成回绕运算。

| 输入 | 产物 | ABI 选择 | 模式 |
|---|---|---|---|
| text | object | embedded | elf |
| text | object | external | exports |
| text | raw | three-buffer | flat |
| text | raw | stack-budget | bounded-flat |
| text | executable | three-buffer | exec-wide |
| text | object | v6-target | v6-elf |
| core-json | object | embedded | core-elf |
| core-json | object | external | core-exports |

- `embedded` 要求源码提供导出名单。`external` 要求省略内嵌导出，另传不同的 `exports` 名称和 1 至 1,048,576 的 `max_bytes_per_buffer`。示例中的上界需按应用实际约定复核。
- 三缓冲区入口使用 `input:readbuf,output:mutbuf,work:mutbuf`，返回 `u32`。显式声明读、写和陷阱效果。借用区域须同步有效，可变区域须独占，不得与其他活跃访问重叠。声明长度不能证明内存有效。禁止在 MCP 请求中提交地址或命令。栈预算模式要求所有函数声明 trap，预算耗尽可触发陷阱。`exec-wide` 使用 `selfhost_exec` 模块。
- v6 模式只覆盖受限的 `target(i32,i32) -> i32`。基础 Core JSON 以原始文本字符串放入 `source`，只接受支持的无转义基础表示。版本转换前后均有验收，v1 至 v7 提升至 v8，v8、v9 保留。复合类型需另行降为基础 Core。
- 文本加服务构造的协议头最多 1 MiB，Core JSON 原文最多 262,144 字节。不要自加协议头。原生阶段还有独立容量限制。

## 拒绝、位置与恢复

原生汇编器的拒绝只给原因。客户端的 `diagnostic` 是独立证据。默认可标出明确的 v2 u8 十六进制简写、保留协议前缀和 JSON 语法错误游标。可在调用 assemble 时增加 `--hepta-root "$HEPTA"` 使用来自受信任 [Hepta 13127fd](https://github.com/TrillionniumFoundation/Hepta/commit/13127fddfeb53bae9c595f2df8f5b1cc92237fd9) 的 `diagnose_assembly`。先清除 `HEPTA_HIA_*` 选择变量。可选解析器会导入该源码树，其余依赖也应可信。它不负责生成机器码。

- 使用诊断前先核对 `source_sha256`。字节范围为从零开始的 UTF-8 半开区间，行列从一开始，列按 Unicode 码点计。`source_line` 表示整行，不猜测具体列。`instruction` 标出整条指令。`cursor` 是解析停止位置，不断言根因。
- 宿主通过而原生拒绝、JSON 可解析但不满足 Core、来源或跨度无法核实时，都可能没有位置。这时核对模式、导出、容量、类型和效果，保留 `location: null`。
- 汇编请求进入服务处理后，上一次缓存失效。先取完全部页，由客户端单独保留已审阅版本。失败只返回诊断。按证据修改后重新提交，或明确重提原版本。不要静默替换 ABI、权限、溢出策略或平台。

## 其他目标

设置 `abi` 为 `portable-scalar`，明确提交一个至五个目标。仅在另有 [多目标服务](../hia_multi_target_mcp/README.md) 连接时，显式调用 `portable.collect(portable_client.rpc, plan, source)`。它首先检查独立发现结果和目标，全部对象按顺序核对后才返回字节。多目标子集限 Core v8、单个纯函数导出、一个块、0 至 6 个同型参数和一个同型结果。支持 u8、u32、u64、规范十进制常量及回绕加减乘。使用规范 ASCII 排版及末尾 LF，最多 64 条操作和 4,096 字节。支持的 Linux、Android、macOS、iOS 目标见 guide.json。生成手机平台的目标文件不说明设备可安装或可运行，脚本不连接设备。

## 复验

[verify.py](verify.py) 从实际服务获取模板，随后修改常量，对照 v2、宿主规范化的 v1 和 Core JSON 字节。它分别验证简写调用、错误入口块、类型范围、带中文注释的 SSA 错误、JSON 错误游标、旧缓存失效、修复重交和重提原版本。验证使用本轮生成的对象进行比较，无需给出预期机器码哈希。

~~~sh
python3 -IB verify.py --install "$HIA" --hepta-root "$HEPTA"
~~~

要复验 [observed.json](observed.json) 的跨目标部分，在上面命令中增加 `--portable-session "$SESSION" --portable-server-sha256 "$REVIEWED_SHA256"`。指向单独构建的私有多目标 session 及经独立核实的服务程序摘要。两个服务共 43 次实际请求。测试对同一编辑后的源码取得五种目标文件，另核实拒绝缓冲区输入。这些样本不证明通用语义等价、程序安全或速度。
