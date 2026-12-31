# 让 Agent 提交新的 HIA 算术程序

在本地 stdio 会话中，Agent 读取语法、提出改写、检查效果，再决定是否取回目标文件。汇编和 Core 往返由从同一颗种子重建的四个 HIA 工具完成。Python 负责 MCP、独立规格、检查和读回。服务从不装载或执行双方的目标文件。

## 在 Runtime 根目录构建

把 H 指向 Hepta 的 b271d618d9af23d38eef3e37c2ad7e91a6f90739 检出。Linux ARM64 使用 native，Linux x86-64 安装 qemu-user 后将 MODE 改成 qemu。需要 Node、Python 3.11 或以上、prlimit 及允许执行的临时目录。

```sh
set -euo pipefail
umask 077
MODE=native
W=$(mktemp -d)
mkdir "$W/lessons" "$W/tools"
node experiments/hia_call_bootstrap/run.mjs "$H" cold > "$W/builder"
D=experiments/hia_native_roundtrip
TMPDIR="$W" node "$D/run.mjs" "$H" "$MODE" "$W/builder" "$W/gate" "$W/lessons" "$W/tools" > "$W/core.json"
cmp "$W/core.json" "$D/expected.json"
cmp "$W/lessons/v2.json" "$D/v2.json"
U=experiments/hia_u8_agent
python3 -ISB "$U/install.py" "$W/tools" "$W/kit" | cmp - "$U/kit.json"
python3 -ISB "$U/verify.py" "$W/kit" | cmp - "$U/results.json"
python3 -ISB "$W/kit/server.py"
```

将最后一行的绝对路径作为 MCP 客户端的本地命令。保持目录私有，工具清单在 [kit.json](kit.json)。[verify.py](verify.py) 演示初始化、工具发现、逐次请求和分页取回。

## 一次完整决策

1. 调用 `hia_u8_guide` 取得完整例子。保持固定的四行头部，使用单块、单参数、无效果、单返回的 `calc`。允许 0 至 32 条 SSA 定义、字节常量、回绕加减乘、注释及 LF 或 CRLF。整个输入至多 4096 个 UTF-8 字节。
2. 将 `example` 交给 `hia_u8_assemble`。它返回原程序的上下文及目标、正文和结果表摘要。
3. 把 `example`、该 `context` 及 Agent 提出的 `candidate`、`objective`、`minimumSaving` 合并为 `hia_u8_compare` 的参数。可选目标为正文或整个 ELF 字节数。只有 256 个结果全部一致且节省达到阈值才推荐替换。失败时返回首个差异或节省不足的数据。
4. 保留全部参数，附加收到的 `decision` 调用 `hia_u8_select`。服务重新生成并检查两个对象。用本次返回的代次、摘要、区域与偏移经 `hia_u8_read` 取回字节。操作限本地会话，不会替换已部署的程序。

[复验结果](results.json) 包含等价和不等价案例。对每个输入，独立的语义计算与 [AArch64 指令检查](../hia_u8_machine/) 结果逐项相同。上述协议没有运行 Lean。与模型和实物定理的关系见 [证明范围](../hia_u8_proofs/)。调用方需提供有效的独立栈帧。此入口限 Linux AArch64 ELF，衡量代码尺寸，未对耗时、任意 HIA 程序或整套系统安全作出推断。
