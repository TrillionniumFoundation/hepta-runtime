# 按目标汇编和验证 HIA 寄存器提案

本地 stdio MCP 实验，保留 [hia_checked_register_policy](../hia_checked_register_policy/) 的只读 x86-64 入口。新入口 `paired_server.py` 要求调用者显式给出 Linux 目标。在 x86-64 主机上运行，使用 HIA 写成的两个寄存器汇编器和两个对象检查器。宿主 Python 负责 MCP、提出和比较计划、驱动 Z3。没有网络发现、设备连接、部署、链接或候选执行。

## Agent 调用

1. 完成 MCP 初始化，调用 `tools/list`，再以空参数调用 `hia_register_describe`。核对 targets 中声明的目标、ELF 机器号、ABI、汇编器和检查器摘要。
2. 取返回的 sample，按实际需要替换 source、profile、objective 和可选 proposals。显式指定 target 后调用 `hia_register_plan`。接受的目标只有 `x86_64-linux-gnu` 和 `aarch64-linux-gnu`。请求不能设置工具、路径、机器号或基线对象。
3. 成功时先核对 target 和 machine，再根据 action 处理结果。任何错误、超时或不可验证的结果都应保留调用方原件。不要从候选列表中另取未经确认的方案。

| action | 目标 | 处理方式 |
| --- | --- | --- |
| Replace | x86-64 | 候选严格改善基线目标，返回选中的寄存器对象 |
| KeepBaseline | x86-64 | 返回重建的普通 x86-64 基线，活动寄存器记录为空 |
| Assemble | AArch64 | 返回可选方案中成本最小的 AArch64 对象 |
| NoUpdate | AArch64 | 无合格方案或显式回退，不含 object_base64 或 active_sha256，保留原件 |

AArch64 没有相应的普通 HIA 基线，所以 baseline 为 null，不返回 changed。reference 只描述语义对照所用的 x86-64 基线。rollback 时 selected 可保留拟选方案的名称，active_receipt_sha256 为空。对象存在时须对解码后的完整字节核验 active_sha256 和 ELF 目标。若采用寄存器对象，还应核对选中候选、重新汇编确认及活动记录的摘要一致。

## 选择与验证

- 输入沿用原工具的受限单导出无副作用整数函数，1 至 6 个 u32 参数，一个 u32 结果。最多四份外部 HIAREG01 提案。自动调度和外部提案采用相同的检查规则。原文、参数画像、资源和请求格式沿用原策略。
- 原策略核实 Core、基线和每份 x86-64 寄存器对象。选择 AArch64 时，对每份符合接口的计划重新调用目标汇编器。对实际 ELF 执行纯 HIA 检查，核对 HIAOKR01 记录及回显对象，再独立解码。检查器拒绝或两目标不一致时整次请求失败。语义与 Core 不同的候选标为 different。
- AArch64 候选的 core 字段比较目标机器码和原始 Core，machine 字段比较目标机器码和同一计划重建的 x86-64 对象。另核对 x86-64 参考对象的本地 HIA 回执。入选后再汇编一次并重新检查，必须与初次字节和回执完全一致。
- `max_text` 限制目标对象的 .text 实际字节数。`text_bytes` 按目标正文大小排序，`weighted_instructions` 使用实际解码的指令数与画像权重。寄存器计划无分支，权重总和只对其成本作同比缩放。并列时采用首个合格方案。没有用 x86-64 的成本、预算结果或选择结果代替 AArch64 的排序。
- `Assemble` 不代表相对已有 AArch64 原件获得改善。正文长度和指令数也不能推断实机性能。语义等价限于所用模型中的整数返回值。仍需信任构建种子、主机、解码器、ABI 和求解器。

## 复现与启动

使用可信私有可执行目录。实测 Linux x86-64、Python 3.12 与 Hepta 测试依赖、libseccomp.so.2、Python 3.14.4 加 z3-solver 4.15.4.0。清除 HEPTA_HIA_ 配置。设 E 为 Hepta 源码根目录，EXP 为 hepta-runtime 的 experiments 目录。D 是本目录，POLICY 是 hia_register_policy，CHECK 是 hia_checked_register_policy。R、T 分别为 Hepta 的 hia_register_x64 与 hia_register_arm64，C、F 分别为 hia_checked_register 与 hia_checked_register_arm64。A 为 5bc24e4 种子，B 为 801f109 的 hia-complete，HIA 为 e4ff3f3 的 hia-self-whitespace。ZPY 指向有 Z3 的解释器。所有依赖路径只由可信调用方在启动时给定。

~~~bash
set -euo pipefail
umask 077
W=$(mktemp -d "$PWD/paired.XXXXXXXX")
python3.12 -IB "$C/build.py" --root "$E" --register "$R" --seed "$A" --complete "$B" --work "$W/x64"
python3.12 -IB "$F/build.py" --root "$E" --register "$T" --x64 "$R" --seed "$A" --complete "$B" --work "$W/arm"
python3.12 -IB "$CHECK/stage.py" --policy "$POLICY" --checker "$W/x64/hia-reg-check" --out "$W/checked"
python3.12 -IB "$D/stage.py" --checked "$W/checked" --arm-tools "$W/arm" --arm-source "$T" --out "$W/tool"
args=(--hepta-root "$E" --checker "$R" --experiments "$EXP" --hia "$HIA" --reg "$W/x64/hia-reg")
"$ZPY" -IB "$D/verify.py" --home "$W/tool" "${args[@]}" | cmp - "$D/verified.json"
"$ZPY" -IB "$D/invoke.py" --home "$W/tool" --sample aarch64-linux-gnu "${args[@]}" > "$W/response.json"
# MCP 客户端以独立进程启动此命令
"$ZPY" -IB "$W/tool/paired_server.py" "${args[@]}"
~~~

[示例客户端](invoke.py) 可将 --sample 的目标改为 x86_64-linux-gnu。去掉 --sample 和目标参数即可从标准输入读取明确包含 target 的单份 JSON。它会重新汇编并逐个核对候选、成本和回执，打印完整结果，无需执行任何对象。客户端只用于本地受信环境，保持安装目录和依赖在运行期间不变。

## 实测

[完整复验](verify.py) 发出 [161 次真实 JSON-RPC 请求](verified.json)。先在两目标逐一重放原 53 项任务，原 x86-64 决策保持一致。含扩展测试共 61 对任务，每目标独立核对 154 份候选对象。24 个无效请求均拒绝。另有六次接口不一致对照，每个目标各覆盖外部提案、已存在合格方案后的自动提案和最后一次确认。它们只在独立测试进程内改变交给真实检查器的预期符号，均未取得对象。

| 同一输入 | x86-64 | AArch64 |
| --- | --- | --- |
| 饱和加法，预算 11 字节 | Replace，11 字节 | NoUpdate |
| 饱和加法，预算 20 字节 | Replace，11 字节 | Assemble，20 字节 |
| 返回 0，先复制再异或 / 直接字面量 | 5 / 6 字节，选前者 | 16 / 12 字节，选后者 |

返回 0 的例子若改为按指令数排序，两目标都选择字面量。不同的选择来自实际机器码成本。所有测试仅在本地进行，未验证真实设备可部署性。
