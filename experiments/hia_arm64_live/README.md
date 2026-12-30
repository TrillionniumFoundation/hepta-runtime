# Agent 直接调用可自举的 Linux ARM64 汇编器

在[六目标 stdio MCP](../hia_six_live)上增加两项工具。原有六个工具仍可调用。将 Agent 的显式寄存器方案与保留调用的多函数原始机器码直接比较，无需 Agent 先手工写出展开后的 flow 版本。

| 工具 | 请求 | 结果 |
| --- | --- | --- |
| hia_arm64_object | source 原文、target | 一份 AArch64 ELF 对象的身份、函数与导出计数、指令区域和回读票据 |
| hia_arm64_verify_calls | source、target、proposal、objective、minimum_saving | 原始对象或经证明的提案对象、决策、回执和可用的反例 |

使用 `hia_cross_describe` 的 arm64 字段获取可直接提交的示例。target 固定为 `aarch64-unknown-linux-gnu`。用 `hia_cross_read` 分页获取 artifact 或 text。每个新构建请求使之前的票据失效。Agent 负责解释上下文和选择方案。两个接口不运行样本、写入项目或部署程序。

## 固定工具与复验

H 是 [Hepta 可信树](https://github.com/TrillionniumFoundation/Hepta/tree/d78ae8711c25991cee4a4acbecb48ed674a0cdec)，R 是包含本目录的 Runtime 根目录。A 是按[九模块自举](https://github.com/TrillionniumFoundation/Hepta/tree/d78ae8711c25991cee4a4acbecb48ed674a0cdec/experiments/hia_arm64_inprocess_boot)重建的第三代可执行文件。S 是按[六目标说明](../hia_six_live)准备的解包目录。两项输入均有完整摘要检查。使用私有 Linux x86-64 目录、libseccomp、系统 /usr/bin/qemu-aarch64 和可导入 z3-solver 4.15.4 的 Python 3.14 解释器 Z。普通工具和提案服务由同一个 stdio 会话提供。QEMU 只运行固定的 HIA 汇编器。

~~~bash
set -euo pipefail
umask 077
W=$(mktemp -d)
D=$R/experiments/hia_arm64_live
K=$W/kit
export Z
"$Z" -IBS "$D/prepare.py" "$S" "$R/experiments/hia_global_returns" "$A" "$K"
(cd "$K" && sha256sum --check --strict --quiet SHA256SUMS)
"$Z" -IBS "$D/arm_client.py" "$K" verify <"$K/calls.json"
"$Z" -IBS "$D/arm_client.py" "$K" object --area artifact \
  <"$H/experiments/hia_portable_flow/late.hepta" >"$W/late.o"
"$Z" -IBS "$D/corpus.py" "$H" "$H/experiments/hia_arm64_source_single" \
  "$H/experiments/hia_arm64_regions" "$K" | cmp - "$D/corpus.json"
"$Z" -IBS "$D/proposals.py" "$K" | cmp - "$D/proposals.json"
bash "$D/regression.sh" "$H" "$R" "$K" "$W/regression"
~~~

上面 Z 须为绝对路径。生成的 SHA256SUMS 文件本身的 SHA256 为 `7ffd0f60c626544b001691f0fa0386248ac94fc68c10afb322540b53ab15c76f`。启动 MCP 的命令为 `"$Z" -IBS "$K/server.py"`。默认不监听网络。首次构建、第三方库、系统工具、模拟器及宿主资源限制属于信任前提。只在可信本地环境使用。

[固定清单](corpus.json)通过公开协议逐一提交 570 份原文。原文、对象、代码段和每页均核对摘要。共 37,143 页、75,143,320 对象字节，14,209 个函数中 79 个具有全局绑定。所有对象都与[统一命令结果](https://github.com/TrillionniumFoundation/Hepta/tree/5ef1fd7148754942ecbbc2004f51cba7d533d6e5/experiments/hia_arm64_source_single)相同。局部函数不自动对外可见。原六目标的验证记录只调整工具总数预期，其余回执和 554 页结果仍匹配。

## 何时选择提案

[原文汇编](typed.py)接受 v1、v2 和部分 Core JSON，按汇编器约束限制大小。文本最长 1 MiB，基础 Core 受 256 KiB 限制。复合输入和不同操作另有更小界限。[对象核对](objects.py)检查五节布局、符号顺序和函数范围。普通发码不附带返回值证明。

[提案检查](typed_worker.py)要求 64 KiB 以内的汇编文本、一个 u32 入口、1 至 6 个 u32 参数、纯函数、可展开的无环图和 4 KiB 以内的同名 HIAREG01 方案。复用[调用图语义](../hia_global_returns/graph.py)并直接读取 HIA 前端的结果。[指令模型](typed_model.py)从原对象的全局符号开始，跟踪调用、返回地址、栈局部字、分支和逐条计算。原件所有返回路径都需与 Core 一致。候选先经过原生布局检查，再对照寄存器计划与实际指令。求解器保留参数高位为任意值。结论仅涉及既定模型下的 u32 返回值，假设栈可用。未证明性能、内存管理、并发、机器时序或完整操作系统行为。

[16 组测试](proposals.json)各包含两个内部调用。10 组正文从 196 字节缩至 28 字节。6 组含条件分支或选择，从 272 字节缩至 40 字节。每组还验证一份错误提案的反例、明确保留和阈值不足。仅 objective 为 text_bytes、返回值证明成立且达到 minimum_saving 才替换。baseline 永远保留原件。有效但超出证明范围的直接调用与缺失求解器均保留原件。格式、接口或工具错误可整次拒绝。所有方案由调用方显式提供，不预测哪项在设备上更快。
