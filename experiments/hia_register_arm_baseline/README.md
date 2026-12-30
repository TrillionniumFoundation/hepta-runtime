# 给 HIA 双目标寄存器策略加入普通 AArch64 基线

本地 stdio MCP 实验，独立安装，保留 [原双目标策略](../hia_paired_register_policy/) 及其已有入口。新服务 `baseline_server.py` 复用原有请求结构和两个工具。x86-64 沿用原决策。Linux AArch64 现在用同一份原始 Core 生成普通 AAPCS64 ELF，与寄存器候选按同目标成本比较。两个目标间不会交换产物。

## Agent 用法

完成 MCP 初始化和 `tools/list`，调用 `hia_register_describe`，以其 sample 为起点。将 target 明确设置为 `aarch64-linux-gnu` 或 `x86_64-linux-gnu`，按上下文填写 source、profile、objective 和可选 proposals，调用 `hia_register_plan`。客户端不传路径、工具或基线。profile 每行依次为正整数权重、各个 u32 参数。可选的 max_text 只限制替换对象的 .text，原件可超过这个限额。

| 结果 | 调用方行为 |
| --- | --- |
| Replace | 仅在核对目标、摘要、检查回执和严格改善后考虑采用 |
| KeepBaseline | 返回目标普通基线。含无候选、未改善、超预算、显式 rollback |
| isError | 无可用产物。保留调用方现有原件。不得从其他目标借用对象 |

成功时对 object_base64 解码后的完整 ELF 核对 active_sha256、target 和 machine。rollback 时 selected 可记录本来会选中的提案，活动对象仍是普通基线，active_receipt_sha256 为空。普通基线使用栈帧，超出 HIAREG01 的无访存契约。只有寄存器对象才有 HIAOKR01 回执。

[示例客户端](invoke.py) 做真实发现、调用、产物重建、摘要及入选回执比对。去掉 --sample 和随后的目标名可从标准输入读取一份含 target 的 JSON 对象。它信任本地服务的模型和证明结果。不要把旧策略的客户端审计器用于新服务，旧审计器要求 ARM 没有普通基线。

## 实现和信任边界

- [安装器](stage.py) 核对冻结的双目标策略、两种寄存器汇编器及检查器，复制到新目录。只对复制出的独立入口调整导入、发现信息和错误响应。原安装不改。服务在可信 Linux x86-64 主机运行，无联网、注册、部署、外部命令接口或候选执行。
- [策略](baseline.py) 先走原有双目标验证，在 ARM 路径上另取原始经验证 Core 的 canonical_bytes，逐字节核对其 SHA-256。用 `linux64` 和 LF 作前缀，送至 Hepta 的纯 HIA portable-flow 二进制。该程序是 build.sh 产出的 flow，安装副本改名为 hia-flow。服务不调用 shell 启动脚本、LLVM 或设备。
- [独立读回](baseline_read.py) 从实际 ELF 核实全部元数据、唯一函数、空重定位及 .text 范围。逐指令建模 32 位寄存器、已定义的四字节栈槽、无符号比较、条件选择、CBZ、B、成对的栈调整与返回。只允许在对齐的 576 字节私有栈帧内存取。遍历两条分支，包括常量条件，拒绝循环、未知编码和不可达正文。按实际指令路径计算各行成本。
- 验证原始 Core 对普通 ARM 机器码、原始 Core 对 ARM 候选及同一计划的双架构寄存器对象。另将普通 ARM 对候选 ARM 的差异查询记在 target_baseline。使用 QF_BV 和 64 位自由输入的低 32 位，要求采用的候选在模型内找不到返回值差异。ARM 普通对象重建须逐字节相同。普通对象无法取得或验证时拒绝请求，不退到跨目标产物。原策略保留对 x86-64 参考路径的依赖。
- 仅覆盖单导出、无副作用、全定义、无环的 HIA v1/v2、Core v8/v9 标量子集，1 到 6 个 u32 参数和 1 个 u32 返回。受原策略和 portable-flow 共同限制。后者最多 16 块、每块 12 个参数、128 个定义、40 个边实参，带前缀 Core 最多 65536 字节。读回上限 8192 字节正文、16 层条件、65536 次指令访问。独立的解析、求解和资源限制也可能拒绝请求。
- 仍需信任构建种子、工具与目录完整性、宿主 Python、Core 解析、ABI、可用栈、指令模型与 Z3。验证范围限这些输入对象的建模返回值及显式检查项。未验证实际硬件、时延、侧信道、任意机器码或编译器整体正确性。

## 复现

按 [双目标安装说明](../hia_paired_register_policy/README.md) 先得到可信安装目录 H，并保留其中的 Bash 数组 args 及 E、ZPY。Q 为 hia_paired_register_policy 源码目录，D 为本目录。ALL 是 Hepta hia_all_pipeline 的 hia-all，SHA-256 为 `21b29fee067e4f9b6d88c1f8a52c8a2396fcc11919a80e11f541aaa3832d1cdc`。使用 Hepta 574d910 的 hia_portable_flow。实测 Python 3.12、3.14.4 加 z3-solver 4.15.4.0、Clang/LLD 和 llvm-objcopy 21.1.8。LLVM 仅供复验。

~~~bash
set -euo pipefail
umask 077
W64=$(mktemp -d "$PWD/arm-incumbent.XXXXXXXX")
bash "$E/experiments/hia_portable_flow/build.sh" "$E" "$ALL" "$W64/portable"
python3.12 -IB "$D/stage.py" --paired "$H" --paired-source "$Q" \
  --flow "$W64/portable/flow" --out "$W64/mcp"
opt=(--home "$W64/mcp" --paired-source "$Q")
"$ZPY" -IB "$D/verify.py" "${opt[@]}" "${args[@]}" | cmp - "$D/verified.json"
"$ZPY" -IB "$D/invoke.py" "${opt[@]}" --sample aarch64-linux-gnu "${args[@]}" > "$W64/example.json"
# MCP 客户端启动以下本地子进程
"$ZPY" -IB "$W64/mcp/baseline_server.py" "${args[@]}"
~~~

## 实测

[复验程序](verify.py) 经本地真实 MCP 进行 [155 次 JSON-RPC 请求](verified.json)，含 64 对有效任务和 23 次无效或缺少基线的拒绝。另有 1 次仅 x86-64 通过的 42 个边实参对照。原 53 项任务的 x86-64 决策完全复现，ARM 为 51 次替换、2 次保留。含扩展测试时 ARM 为 55 次替换、9 次保留。这里的计数包含不同预算、回退和画像下的重复源码。55 个不同的普通 ARM 对象均经 Hepta 独立助记符生成器加 Clang 汇编逐字节比对 .text，再经 LLD 静态链接复核正文。没有执行生成的对象。

| ARM 对照 | 普通基线 | 最佳可比寄存器方案 | 结果 |
| --- | ---: | ---: | --- |
| 饱和加法 .text | 120 字节 | 20 字节 | 预算 20 时替换，预算 19 时保留 |
| 饱和加法的 90/10 画像 | 2290 | 500 | 替换 |
| 15 次加法，参数 1 和 2 | 18 | 20 | 保留 |
| 同一源码，参数 2 和 1 | 82 | 20 | 替换 |
| 13 次加法，参数 1 和 2 | 18 | 18 | 相同成本保留 |

表中的无单位数为按画像加权的解码指令数，包括前序、分支、恢复和返回。没有实机速度或全局最优结论。
