# 给 Agent 的寄存器计划工具

Agent 提交普通 HIA 源文和输入画像。工具根据控制流、参数位置和最后使用点提出寄存器计划，再交给[纯 HIA 汇编器](https://github.com/TrillionniumFoundation/Hepta/tree/51bdbb3ee94efc41fd0d5ff8d703405eec41fc81/experiments/hia_register_x64)直接生成 x86-64 ELF。服务在本地 stdio 上运行，不安装、链接或执行返回的对象。没有 API 密钥、模型请求或远程调度依赖。提出自动计划的是显式的 Python 算法。外部模型能提交自己的安排。

## 启动与调用

使用经过核对的 Linux x86-64 私有工作区、Python、z3-solver 4.15.4.0。实测 Python 3.14.4，Z3 4.15.4。保持相邻的 [hia_flow_policy](../hia_flow_policy) 和 [hia_x64_policy](../hia_x64_policy) 不变。HEPTA 为 [Hepta eaf7ab8](https://github.com/TrillionniumFoundation/Hepta/tree/eaf7ab813e23b268d57b27c9f700b8469abbcff0) 完整检出。D 为本目录。按该仓库的 hia_inprocess_build 或 hia_whitespace 说明准备 HIA，经 hia_register_x64 说明准备 REG。HIA 指向原 5bc24e4 或新 e4ff3f3 自举 ELF，REG 指向 35184be 寄存器汇编器。启动参数与导入目录属于可信配置，不能在请求中指定。清空 HEPTA_HIA_* 选项。

~~~sh
set -euo pipefail
args=(--hepta-root "$HEPTA" --hia "$HIA" --reg "$REG")
python3 -IB "$D/plan.py" "${args[@]}" < "$D/job.json"
python3 -IB "$D/plan.py" "${args[@]}" --replay | cmp - "$D/observed.json"
python3 -IB "$D/client.py" "${args[@]}"
# 由 MCP 客户端从标准输入和输出管理下一条命令。
python3 -IB "$D/server.py" "${args[@]}"
~~~

完成 MCP initialize、notifications/initialized 和 tools/list 后按以下顺序调用。

- hia_register_describe 接收空对象。返回实际装配器摘要、约束和完整请求 sample。可以直接把 sample 传给 hia_register_plan。
- hia_register_plan 接受 [job.json](job.json) 格式。source 是有显式导出的 HIA v1 或 v2 汇编。可用 source_sha256 绑定原文。profile 每行为正权重和一组 u32 实参。最多 64 行。objective 选 text_bytes 或 weighted_instructions。可选 max_text 只限制替换品。proposals 最多四个 HIAREG01 文本。rollback 为 true 时重建基线并以其作为返回对象。
- 成功时解码 object_base64 后检查 active_sha256。selected 给出提名结果，changed 表示返回对象是否不同于基线。candidates 含完整候选文本、成本和验证状态。若失败、求解不确定或通信中断，保留原件，不得采用中间输出。

## 选择与验证

[提案](schedules.py)先把无副作用、不会陷阱的有限无环函数展开为一个块，随后按两种次序分配易失寄存器。单次使用的比较可延迟到条件移动前。遇到回绕和与某个加数比较时，单独尝试复用加法进位。不会按函数名或程序摘要选择算法。寄存器不足不产生该提案。工具没有溢出到栈的路径。控制流上限、主机依赖、指令子集见 [flow 模型](../hia_flow_policy)。寄存器路线仅接受 1 至 6 个 u32 形参，结果为 u32。

[选择器](plan.py)分别检查基线 ELF、寄存器 ELF 和原 Core。解码所得的每份候选返回值都必须同时等于原 Core 与原机器程序。Z3 询问任意 64 位实参字上能否区分两者。画像只影响排序，不能缩小允许的输入域。所有二进制比较均基于实际输出字节。若找到反例，基线须重建一致。仅严格改善所选目标的计划才能替换。入选对象再汇编并逐字节核对。当前覆盖的是标量返回值模型，依赖可信工具和 ABI。指令数与体积都不保证真实耗时更短。未证明任意程序正确、硬件行为或绝对安全。

## 实测

[固定回归](observed.json)含 53 个选择任务及 9 个无效请求。36 个由六种比较与一到六个参数组合而成，12 个改变加法与比较的数据流，其余覆盖普通和嵌套分支、预算拒绝和回退。51 个任务返回不同对象。用实际 [Hepta MCPStdio 客户端](client.py) 复跑，经 65 次 JSON-RPC 请求取得[同样决定](mcp.json)。共 295 个不等式查询得到 unsat，另有 2 个 sat 对应同一个故意反转条件的计划。默认样例自动生成的 11 字节函数与[已测手写计划](https://github.com/TrillionniumFoundation/Hepta/tree/51bdbb3ee94efc41fd0d5ff8d703405eec41fc81/experiments/hia_register_x64)的完整对象相同。该函数的计时结论只适用于此前测试条件。
