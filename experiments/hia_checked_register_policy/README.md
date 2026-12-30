# 用纯 HIA 复核寄存器提案的实际 ELF

这是 [hia_register_policy](../hia_register_policy/) 的独立本地变体。两项 MCP 工具、请求格式、提案顺序、原有等价检查和回退规则保留。增加了一项必须通过的字节检查。原有入口保持原状，安装到新目录后需明确启动新入口。

## 判定规则

1. 每份外部和自动提案都要符合原 Core 的导出名和参数个数。无效的计划语法或错误接口不会产生对象。
2. 每个实际生成的寄存器 ELF 都交给纯 HIA 检查器。预期接口来自原 Core。宿主核对检查器的固定 SHA-256、退出状态、64 字节记录、原样返回的完整对象，并将正文长度和指令数与 Python 解码器比对。
3. 原有逻辑继续用 Z3 分别比较候选机器码与 Core、基线机器码的返回值。通过编码检查仍可能产生语义反例。仅允许同时通过两项等价检查且严格改善目标的候选入选。
4. 入选寄存器方案重新汇编后核对全部对象字节，再用 HIA 复查并核对完整记录。即使请求回退也要通过这一步。回退时返回重新确认的基线。
5. HIA 拒绝时整个请求失败，返回 `isError`、`status=rejected` 和 `reason=register_validation_failed`，没有对象。检查器启动失败、超时、验证不确定或通信中断时，应保留调用方原件。禁止使用中间结果。

`hia_register_describe` 增加 `register_checker` 和 `register_gate`。在 `hia_register_plan` 结果中，检查过的候选有 `native_check`。其 `receipt_sha256` 覆盖 HIAOKR01 记录与对象，`header_sha256` 覆盖预期接口行。结果的 `native_validation` 给出检查器摘要、已检查候选数和选中复查摘要。客户端应解码 `object_base64` 后比对 `active_sha256`。采用寄存器对象时，还应核对 `active_receipt_sha256`、`confirmed_receipt_sha256` 与入选候选的记录摘要一致。使用基线或回退时没有活动寄存器记录，`active_receipt_sha256` 为 null。摘要用于一致性检查，没有签名或授权效力。

## 本地复现

使用可信私有工作区、Linux x86-64、Bash、GNU patch、Python 3.14.4 和 z3-solver 4.15.4.0。清空 HEPTA_HIA_ 开头的环境配置。按原策略说明准备 Hepta、Runtime 实验和 HIA 种子。测试使用 Hepta 574d910 的工具与下列独立实验源码，使用同一批文件的合并检出也可按实际目录指定。

| 变量 | 路径 |
| --- | --- |
| D | 本目录 |
| POLICY | 原 hia_register_policy 目录 |
| EXP | 含 hia_flow_policy 和 hia_x64_policy 的 Runtime experiments 目录 |
| E | Hepta 完整源码根目录 |
| R | Hepta 的 hia_register_x64 目录，含 assemble.hepta 和 register_check.py |
| C | Hepta 的 hia_checked_register 目录，含 check.hepta |
| HIA | 已核对的 hia-self-whitespace 可执行文件，摘要以 e4ff3f3 开头 |

~~~bash
set -euo pipefail
umask 077
W=$(mktemp -d "$PWD/checked.XXXXXXXX")
"$HIA" < "$R/assemble.hepta" > "$W/hia-reg"
"$HIA" < "$C/check.hepta" > "$W/hia-reg-check"
(cd "$W" && sha256sum -c - <<'SUM'
35184be981f40b2e82d543fea90045cfcaec00928233817bf3504af07cbf7040  hia-reg
5da8f3ba469cc3e9d0cb2d29795a207b1e561a92cf830b2a98cc73e6fa92c955  hia-reg-check
SUM
)
chmod 500 "$W/hia-reg"
python3 -IB "$D/stage.py" --policy "$POLICY" --checker "$W/hia-reg-check" --out "$W/tool"
args=(--hepta-root "$E" --checker "$R" --experiments "$EXP" --hia "$HIA" --reg "$W/hia-reg")
python3 -IB "$W/tool/plan.py" "${args[@]}" --replay | cmp - "$POLICY/observed.json"
python3 -IB "$W/tool/client.py" "${args[@]}" | cmp - "$POLICY/mcp.json"
python3 -IB "$D/verify.py" --home "$W/tool" "${args[@]}" | cmp - "$D/verified.json"
# MCP 客户端启动以下本地 stdio 命令，参数按数组逐项传递。
python3 -IB "$W/tool/server.py" "${args[@]}"
~~~

安装脚本的 `--checker` 指向 HIA 二进制，服务保留原参数 `--checker` 指向 Python 参考解码器所在目录。安装前后均校验文件摘要。只在新目录应用两个小补丁，不改原目录。运行期间请保持安装目录和依赖目录可信且无人修改。MCP 请求不能更换工具路径。新入口不安装、链接或执行候选对象，也不连接远端。

## 实测与证据边界

[复验脚本](verify.py) 通过 Hepta 的 MCPStdio 客户端实际发出 75 次 JSON-RPC 请求，见[摘要](verified.json)。原有 65 次请求的 53 个正常任务及 9 个无效请求结果一致。51 个任务返回不同对象，原有等价检查得到 295 个 unsat 和 2 个 sat。后两项来自同一份反向条件提案，它通过 HIA 结构检查，随后被语义检查拒绝。

另两次请求覆盖修正的外部计划入选和显式回退。两组正常回放合计生成 127 份自动和 3 份外部候选对象，另有 54 次选中复查。客户端逐件重新汇编、读取 HIA 记录并逐字节核对对象。报告的候选流摘要按顺序覆盖原文摘要、候选名、计划摘要、对象摘要、记录摘要、状态和选中名。使用 5bc24e4 旧种子复跑时，仅报告的 assembler 字段变化。

最后四个测试各启动独立 stdio 进程并完成初始化和一次请求。仅在测试进程内把预期导出名改为另一合法名称，分别作用于首份自动提案、外部提案、已有合格外部方案后的自动提案、最终复查。真实 HIA 检查器均返回 2 且无输出，服务也未返回对象。这是测试专用的接口不一致对照，安装目录不含该测试入口。

检查器只覆盖 Linux x86-64 SysV 的 HIAREG01 单导出寄存器叶函数，1 至 6 个 u32 参数，最多 128 个操作和末尾 ret。依赖调用方提供合法返回栈。普通基线使用原有流模型验证。语义比较只覆盖模型中的 u32 返回值。仍信任种子、检查器构建、Python 控制层及解码器、求解器、操作系统和 ABI。没有据此验证任意程序、实际耗时或生产环境。
