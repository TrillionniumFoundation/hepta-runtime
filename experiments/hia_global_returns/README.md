# 先核对跨函数提案，再交付六目标代码

这个本地客户端允许 Agent 明确提交原始多函数程序、一份消除调用后的 flow 文本和可选的多份寄存器计划。它不搜索或重写原始程序。先验算整个公开入口的返回值，再用[六目标 MCP](../hia_six_live)验证可重定位对象。程序输出只在本次检查通过后交付。[双调用示例](pair.json)可以直接作为请求。

## 合并两次调用

原始入口返回 `adjust(x)+adjust(y)`，其中 `adjust(t)=3t+5`，所有运算以 32 位回绕。正确提案为 `3(x+y)+10`。把 10 写成 5 的 flow 提案在汇编之前返回反例。如果只在寄存器计划里犯这个错误，服务会保留同次请求的正确 flow 版本供其他计划继续比较。每个目标还收到两个正确选择，分别为乘法与连续加法。

| 目标 | 提议的 flow 字节 | 选择后字节 | 实际选择 |
| --- | ---: | ---: | --- |
| Linux x86-64 | 130 | 18 | 加法 |
| Windows x64 | 130 | 28 | 加法 |
| Linux、Android、macOS、iOS 的 ARM64 | 96 | 28 | 乘法 |

[完整选择回执](pair_report.json)保留每个提案身份、长度、反例和决策。比较的是单函数 flow 与最终寄存器代码的长度，不代表原调用图的耗时或体积。[执行检查](check.sh)先按摘要锁定两份审阅过指令的 Linux 算术对象，只针对这两份建立测试程序。x86-64 原生和 QEMU AArch64 分别用 65,536 对输入检查原式，均通过，返回值累加和都是 141070731849712。C 和 Clang 用于构建测试调用方。客户端不执行用户提交或生成的代码。

## 范围与停止条件

- [检查器](graph.py)调用 Hepta 的验证器和汇编前端处理原始 Core JSON 或 HIA 文本。它解释单个导出的 v8/v9 程序，要求标量 u8、u32、bool、无副作用、无递归及遍历到的控制流无环。运算清单见 OPS。至多 32 个函数，每函数 32 个块，调用深度上限 16。每个符号计算最多经过 2,048 个块及操作，包含条件两臂。Z3 以有限宽度位向量检验所有参数取值，单次关键查询设四秒超时。预算、接口或证明不满足时停止。工具面向本机受信的开发目录，未提供进程级资源隔离服务。
- 原公开签名全部为 u32 时保持符号和接口。存在 u8 或 bool 时，提交者必须显式改用 `lift_` 前缀的新 u32 接口。低 8 位或低 1 位对应原参数，窄返回值零扩展，约束对任意其他高位也成立。这些情况需要适配调用方。无参数入口不增加虚假参数，使用普通 flow 发码。
- 每次先比较原始 Core 与单函数提案，再读回实际 flow 指令，检查模型覆盖所有返回路径且满足同一个原始表达式。寄存器版继续走既有 MCP 的独立验证。若没有更好的寄存器版，保留的是已通过核验的 flow 提案。原始跨函数等价性不成立时整次不交付。无法据此证明所有指令、异常、资源和 ABI 性质。Core 解析、验证、求解和选择在本机 Python 工具中进行，目标机器码由 HIA 工具生成。
- 读取反例时注意层级。此处的顶层比较将原始调用图作为 expected，候选 flow 作为 observed。沿用的 MCP 寄存器反例按另一方向检查，`core_vs_proposal` 中的 observed 是 Core，expected 是寄存器计划，`baseline_vs_proposal` 中的 observed 是普通对象。两种情况下都要求重放时两值不同。

## 仓内复核

沿用[原有跨函数清单](../hia_interprocedural_inventory)的九份原始文件和一份条件分支测试。它们包含四层调用链、重复调用和一个不在源文件首位的公开函数。[60 条目标检查](results.json)中，48 项选中已验证的寄存器计划，另外 12 项为两个无参数函数的六目标 flow 对照。每个原始程序另有一个错误常量对照。[独立 VM 复验](observed.json)重放十个错误方案的差异输入，正确方案共核对 1,587 组输入。另有[八组参数变化](variants.json)，覆盖零、回绕、重命名及错误偏置，无需重建检查器。

## 用法

H 为可信的 [Hepta 源码](https://github.com/TrillionniumFoundation/Hepta/tree/b58906a753cb6781ed28d5e060a5224848cc9f3a)，R 为含本目录的 Runtime 源码，K 是[六目标工具包](../hia_six_live)解包后的目录，Z 为安装 z3-solver 4.15.4 的 Python 3.14.4。仅最后一步测试调用方需要 Clang 21、LLD 与 qemu-aarch64。

~~~bash
set -euo pipefail
W=$(mktemp -d)
D="$R/experiments/hia_global_returns"
S="$R/experiments/hia_six_live"
"$Z" -IB "$D/graph.py" "$H" "$S" "$K" < "$D/pair.json"
"$Z" -IB "$D/graph.py" "$H" "$S" "$K" --object < "$D/pair.json" > "$W/chosen.o"
"$Z" -IB "$D/cases.py" "$H" "$R" "$S" "$K" | cmp - "$D/results.json"
"$Z" -IB "$D/vm.py" "$H" "$R" | cmp - "$D/observed.json"
"$Z" -IB "$D/variants.py" "$H" | cmp - "$D/variants.json"
"$Z" -IB "$D/pair.py" "$H" "$S" "$K" "$W/objects" | cmp - "$D/pair_report.json"
cmp "$W/chosen.o" "$W/objects/x86_64-unknown-linux-gnu.o"
bash "$D/check.sh" "$W/objects" "$W/test"
~~~
