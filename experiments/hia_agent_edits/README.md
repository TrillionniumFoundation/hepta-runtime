# 用原始 HIA 文本做局部编辑、验证和回退

Agent 可以从任意符合约束的 v1 或 v2 汇编文本中列出可编辑指令，按函数、块和 SSA 输出选择一到十六条，再只修改获准的字段。通过检查的预览会返回完整候选源码、原始字节区间和替换前后的文本。中文注释、换行、其他代码和左侧声明都留在原处。不会写回文件，也不会运行生成的对象。

[edit.py](edit.py) 是本地 Python 客户端，以 JSON Lines 与上层 Agent 通讯。它复用 Hepta 的 `hia_edit_query`、`hia_edit_batch` 和源码映射，在一条真实的 [MCP stdio 连接](../hia_nominal_mcp/README.md)上使用 `hia_inventory_describe`、`hia_inventory_assemble` 和 `hia_inventory_read`。未修改汇编器、MCP 服务或生产工具登记。

## 先试一个真实请求

准备 Python 3.12、`z3-solver==4.15.4.0`、可信的 [Hepta 13127fd](https://github.com/TrillionniumFoundation/Hepta/tree/13127fddfeb53bae9c595f2df8f5b1cc92237fd9) 检出和 [hia_nominal_mcp](../hia_nominal_mcp/README.md) 的私有 Linux x86-64 安装。以 `HEPTA` 和 `INSTALL` 指向检出根目录和含有 `hia-mcp` 的安装目录。清除 `HEPTA_HIA_*` 环境选择器。默认使用相邻的 [hia_x64_policy](../hia_x64_policy/README.md)，分开放置时用 `--policy` 指定。操作期间独占该安装。

从本目录执行下面的代码。示例使用现场发现的标量函数，让它的偏移增加一，检查预览，再重新汇编原文、核对旧对象并结束计划。输入程序、目标值和校验摘要都来自当前会话。

~~~sh
python3 -IB - "$HEPTA" "$INSTALL" <<'PY'
import json, subprocess, sys

cmd = [sys.executable, "-IB", "edit.py", "--hepta-root", sys.argv[1], "--install", sys.argv[2]]
with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as editor:
    def ask(expected, **request):
        editor.stdin.write(json.dumps(request).encode() + b"\n")
        editor.stdin.flush()
        reply = json.loads(editor.stdout.readline())
        if reply["status"] != expected:
            raise ValueError(reply)
        return reply
    sample = ask("ready", action="describe")["sample"]
    plan = ask("prepared", **sample)
    print(plan["context"])
    binding = plan["binding"]
    preview = ask("preview", action="preview", binding=binding, edits=plan["suggestion"]["edits"])
    print(preview["splices"], preview["evidence"]["machine_to_goal"])
    previous = ask("restored", action="rollback", binding=binding,
                   candidate_sha256=preview["candidate"]["source_sha256"])
    print(previous["object_sha256"])
    ask("closed", action="close", binding=binding)
    editor.stdin.close()
PY
~~~

## 换成自己的源码

向同一个 `edit.py` 进程每次发送一个 JSON 对象并读取一行响应。客户端只接受源码字符串和结构化要求，不接收工具路径、命令或运行许可。

| action | 需要的参数 | 结果 |
| --- | --- | --- |
| `describe` | 无 | 实际服务身份、可编辑字段、限制和完整 prepare 示例 |
| `inspect` | `source`，可选 `offset` 和 `length` | 经宿主验收的指令列表，每页最多 16 条。下一页须重复原文并传 `expected_source_sha256` |
| `prepare` | `source`、`selections`、`goal`，可附 `expected_source_sha256` | 绑定原文、Core、对象、编辑上下文、目标、各指令摘要和本会话计划序号。返回依赖、类型、效果和可选建议 |
| `preview` | 原样返回 `binding`，提供 `edits` | 完整验证后的源码、局部变化、对象摘要和证据。每个站点须恰好出现一次 |
| `rollback` | `binding` 和预览的 `candidate_sha256` | 通过真实的 elf 模式重新提交旧原文，核对旧对象全部字节后返回原文 |
| `close` | `binding` | 释放当前计划。存在未回退的预览时拒绝关闭或提交另一候选 |

从 inspect 返回的 selector 添加 `fields`。只能选择具有 SSA 输出的指令，改动限于 `op`、`args`、`attrs`。多输出指令用第一个输出定位一次即可。保持输出定义和函数接口，禁止增加选定指令所需效果，调用指令还考虑被调用者声明的效果。同类型名称只表示此前已定义且类型匹配，活性和借用冲突由全模块检查决定。

以 [loans.hepta](loans.hepta) 为例，分别修改单个借用会制造冲突。准备计划时将下列选择与 `{"kind":"review"}` 和完整源字符串一起提交。

~~~json
[
  {"function":"work","block":"start","output":"reader","fields":["args"]},
  {"function":"work","block":"start","output":"writer","fields":["args"]}
]
~~~

把两个站点作为同一次 preview 的 edits 提交。原子批次只验收完整候选。按原文位置从后往前应用返回的 splices 可独立复原候选。起点包含、终点不含，坐标按原始 UTF-8 字节计算。

~~~json
[
  {"site":0,"changes":{"args":["b"]}},
  {"site":1,"changes":{"args":["a"]}}
]
~~~

## 目标和证据

- `{"kind":"review"}` 检查类型、资源、接口、效果和对象一致性，显式返回 `goal_checked=false`。适用于多函数、借用等需要人工复核行为的编辑。
- `{"kind":"preserve"}` 要求标量返回值对所有模型内输入与基线相同。
- `{"kind":"affine","coefficients":[1,1],"bias":7}` 要求两个输入的返回值为两者之和加 7，按位宽回绕。系数按形参顺序排列，系数和常数都须在该无符号类型范围内。单个站点可尝试调整常数、互换加减或交换操作数。建议先核对整个 Core 返回值。只有显式提交预览才会发码和核对机器码。

每次计划和有效候选分别通过文本 elf 和规范 Core 的 core-elf 路径实际汇编，首页限制 173 字节以测试翻页。客户端核对每页身份、长度、完整摘要和两条路径的全部对象字节。两条路径共享同一发码器。宿主侧局部编辑再次解析全篇，要求候选 Core 恰好等于原仓编辑接口的验收结果。

后两个目标只支持 v8、一个纯标量导出、一个名为 start 的块、1 至 8 个同类型 u8 或 u32 入参及同类型单返回值。最多 48 条指令，仅限常数、回绕加减和乘以常数。复用原实验的 Core 表达式解释器、Linux x86-64 SysV 对象解码器和 Z3 位向量检查。对任意 64 位实参字，分别询问两个值是否可能不同。`unsat` 表示在该模型中不存在区分输入，`sat` 给出反例。未知布局或无法确认时不授予预览。只检查模型覆盖的返回值，不证明外部内存、其他效果、真实 CPU、整个语言、工具实现或性能。

## 拒绝和恢复

- 原文摘要包括注释和换行。只改一个空行也要重新准备。每次编辑都要带计划返回的完整 binding。摘要绑定输入，不能授予权限或代替签名。
- 输入语法错误只显示能与原始字节对应的源码位置。v2 中一两位十六进制 u8 常量可获得十进制候选，不会截断超界数值。另有两条 v1 输入在 CRLF 下通过宿主解析却被此版本原生入口拒绝。客户端核对改为 LF 后的整个 Core 才提供独立拼写建议。两类建议都要求重新 prepare，不自动重试。
- 改写不符合目标时，拒绝结果带反例和实际重汇编旧对象的记录。预览前的类型、权限或摘要错误不会提交候选。通信中断或无法确认恢复时应保留本地原文，重新开启私有会话，不推断前次请求成功。
- 一次最多 128 个请求，每行最多 512 KiB，原文和候选各最多 64 KiB，规范 Core 最多 256 KiB。只接受带显式导出、能在当前服务生成对象的程序集。只保留内存中的一个计划。没有自动采纳、文件写回、链接、执行或部署。

## 复验

[实测记录](observed.json)覆盖 96 次客户端请求、169 次真实 MCP RPC。13 份不同原文形成 16 个计划。12 个有效预览均执行显式回退，10 个通过严格返回值检查，另两个分别是原子借用交换和多函数调用改写。37 次预期拒绝中，8 次是能生成对象但不符合返回值目标的修改，均重新汇编并逐字节恢复旧对象。另测过期摘要、重复或缺失站点、布尔与整数混淆、未定义 SSA、类型、效果、借用、诊断位置和原始注释换行保留。

~~~sh
set -eu
work=$(mktemp -d)
python3 -IB replay.py --hepta-root "$HEPTA" --install "$INSTALL" > "$work/observed.json"
cmp observed.json "$work/observed.json"
~~~

复验使用当前客户端与真实服务，记录文件仅供事后比较。宿主 Hepta 及其依赖、Rust 协议层、HIA 汇编器、Python、Z3 和所用语义模型属于信任范围。
