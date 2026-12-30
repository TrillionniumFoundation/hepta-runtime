# 在候选会话中诊断显式寄存器计划

本扩展从 [Hepta 00665b9](https://github.com/TrillionniumFoundation/Hepta/tree/00665b9708590c599c8ec7ae2953c8ea7447d246/experiments/hia_arm64_reg_diagnostics) 汇编诊断工具。它给[八工具服务](../hia_arm64_native_profile)添加 hia_arm64_explain_plan，使用同一套 stdio MCP 和分页协议。服务只执行固定工具。返回的指令字与目标对象不会被执行。

## 安装与核对

使用 Linux x86-64、/usr/bin/qemu-aarch64 和已有的 Python 3.14 环境 Z，需有 z3-solver 4.15.4。H 和 R 是两仓的绝对路径。KIT 为新目录，有现成八工具套件时也可用最后一个参数传入。安装脚本会核对其清单与每个输入。两种安装路径产生的清单 SHA-256 均为 926ad67718796f336ee96312e0ef63823962c5254d21fdd3ab06b57088c78d61。

```sh
set -eu
D="$R/experiments/hia_arm64_diagnostics"
python3.12 -ISB "$D/install.py" "$H" "$KIT"
"$Z" -ISB "$D/check.py" "$KIT" "$H" | cmp - "$D/results.json"
"$Z" -ISB "$KIT/client.py" describe
```

MCP 启动命令为 `"$Z" -ISB "$KIT/server.py"`。读取 describe 返回的 plan_help 和 leaf。一次性客户端可复现如下诊断。

```sh
"$Z" -ISB "$KIT/client.py" explain <<'JSON'
{"target":"aarch64-unknown-linux-gnu","plan":"HIAREG02 2 sum\nadd w0 w0 w3\nret\n"}
JSON
```

二元函数在入口仅定义 w0 与 w1。w3 引发 undefined，报告字节偏移 25、第 2 行、第 11 字节列。Agent 若需要两参数相加，可以将 w3 改成 w1 再查。已接受的结果含两个精确指令字、代码段及目标对象的摘要。错误报告的字节偏移从 0 开始，行、列从 1 开始。字段或目标不符合 schema 会导致 MCP 错误。计划不合语法则返回 accepted=false 和第一条诊断。

若用作优化提案，Agent 仍需将计划、目标和原始源码提交给 hia_arm64_compare_leaf。由该工具核对 Core、原始对象和改写结果。诊断不会发布新的 generation 或替换已选对象。两次调用应在同一会话中完成以保留分页读取能力。

[回归结果](results.json)覆盖 21 类诊断、5 个 schema 拒绝、同一会话内两个不同候选的读回、32 份计划在五个目标上的 160 次逐字核对。这里使用先前的 Lean 证明清单和目标对象摘要，未重新证明任意新提案，也没有测量性能。
