# 用显式寄存器计划替换一个纯函数

在[六工具包](../hia_arm64_standalone)上新增 `hia_arm64_compare_leaf`。调用方决定何时提案、使用哪条寄存器序列、目标平台和最低节省量。接口只通过标准输入输出返回决策、对象和机器正文。它不运行用户产物，不访问设备，也不部署。

## 第一次使用

在 Linux x86-64 私有工作目录，H 指向 [Hepta db70906](https://github.com/TrillionniumFoundation/Hepta/tree/db709069ac9a6daf5786d7bb5cd364af19672ca7)。需要 Python 3.12 或 3.14、patch 和 /usr/bin/qemu-aarch64。Z 是安装了 z3-solver 4.15.4 的受信 Python。R 指向本仓库，K 是尚不存在的输出目录。

```bash
set -euo pipefail
umask 077
D="$R/experiments/hia_arm64_leaf_mcp"
python3 -ISB "$D/install.py" "$H" "$K"
"$Z" -ISB "$K/client.py" describe > discovery.json
python3 -ISB -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["leaf"]["example"]))' < discovery.json > proposal.json
"$Z" -ISB "$K/client.py" leaf < proposal.json
```

直接注册 stdio MCP 命令 `"$Z" -ISB "$K/server.py"`。先读 `hia_cross_describe` 的 leaf 字段。发送以下字段，收到决策后，在同一个会话中、下次构建前调用 `hia_cross_read` 获取机器码。CLI 的 `client.py leaf artifact` 或 `client.py leaf text` 每次会发起一次新请求，先确认对应哈希和选择结果再消费字节。

| 字段 | 约束 |
|---|---|
| source | 显式公开一个纯函数的 HIA v1 或 v2 文本，最多 65536 字节 |
| plan | [HIAREG02 文本](https://github.com/TrillionniumFoundation/Hepta/tree/8ec83283ac072680708a3c6a41544197a6729ef0/experiments/hia_arm64_leaf)，含末尾换行，目标行单独传递 |
| target | 描述返回的 Linux、Android、macOS、iOS 或 Windows ARM64 精确目标名 |
| objective | text_bytes、artifact_bytes、stack_bytes 三者之一。baseline 可强制保留原实现 |
| minimum_saving | 对指定指标的最小节省字节数，1 至 1048576 |

例如 `pair` 原文在两个参数上各调用一次 `adjust` 再求和。Agent 可按上下文合并为模 2³² 的 `3*(x+y)+10`，再显式提交以下计划。

```text
HIAREG02 2 pair
add w0 w0 w1
add.lsl w0 w0 w0 1
add.i w0 w0 10
ret
```

## 验证与回退

[安装器](install.py)核对基础包，直接用 HIA 构建新汇编器，按摘要配对独立对象读回器。Python 3.12 从源码构建与 3.14 从已核验的基础目录扩展所得 SHA256SUMS 摘要相同，为 `5177ef64d62457a0678af8dbe4c93b65c80a7cdac32d69f3498666184317a780`。可选第三个参数指定原六工具目录。两版分别安装到新位置。

1. [服务](plugin.py)用 HIA 组装原对象，单独将原文解析到 Core。寄存器提案经另一份 HIA 汇编器生成对象。要求完整对象读回、指令与计划逐行一致、读寄存器已定义，条件码有来源，末尾正常返回。名称和签名需匹配。
2. [隔离子进程](leaf_worker.py)对原始 Core 及原始机器指令分别求返回表达式，检查模型内路径覆盖与逐路径结果。然后将实际寄存器指令读回表达式与同一 Core 对照。输入是 1 至 6 个任意 u32，基线寄存器的高半字独立量化。候选只读 W 寄存器。发现差异时报告一组具体输入和两个返回值。
3. 仅在上述检查成立、目标达标、栈不增长时选择。无证明、超时、签名不匹配、计划格式错误或收益不足会保留可构建的基线。原文不可构建或请求违反参数模式时拒绝请求。无 Z3 环境已验证 `proof_unavailable` 并读回基线原件。

只覆盖受支持的纯运算和无环直接调用，栈为模型估算。要求调用方提供足够可用栈、有效 ABI 上下文及符合约定的链接环境。文本前端、图解释器、对象解码器、位向量实现、求解器与运行平台仍需信任。未证明全程序、异常路径、调试名称、执行时间、外部副作用、防护页、加载器或任意消息环境安全。以下实验使用固定计划，未测语言模型自主发现这些优化的成功率。

## 五个目标的复验

[矩阵](matrix.py)沿用 10 个仿射和 6 个低位条件算例。每个平台执行 112 条比较，包括 64 次选择、32 次保留原实现、16 次错误计划反例，另有 8 条请求或接口控制。每个成功响应都分页取回对象和正文。两个安装目录均逐字节复现。

```bash
for i in 0 1 2 3 4; do
  "$Z" -IB "$D/matrix.py" "$K" "$i" | cmp - "$D/leaf$i.json"
done
```

| 目标及回执 | 16 例原正文总字节 | 提案总字节 | pair 原栈 → 叶函数栈 |
|---|---:|---:|---:|
| [Linux](leaf0.json) | 3592 | 272 | 8192 → 0 |
| [Android](leaf1.json) | 3720 | 272 | 8192 → 0 |
| [macOS](leaf2.json) | 3720 | 272 | 8192 → 0 |
| [iOS](leaf3.json) | 3720 | 272 | 8192 → 0 |
| [Windows](leaf4.json) | 3848 | 272 | 8224 → 0 |

## Apple M5 实测

[独立模型](reference.py)从 HIA 文本重建 835872 字节未签名汇编器，摘要 `c34b4beb84856bb1d0c32e2092c571a7e7895332bee8f3b578e95350bd738e5c`。macOS 26.6.2 实际用 [hia-maker](https://github.com/TrillionniumFoundation/Hepta/tree/db709069ac9a6daf5786d7bb5cd364af19672ca7/experiments/hia_darwin_cross_source) 直接写出相同文件。两次独立的本地临时签名所得 855776 字节可执行文件相同。原版和源码改写版用同一仓的 hia_darwin_targets_cold 的 g3 生成。48 份固定数值测试对象按[记录的 MCP 摘要](mac_objects.json)核对后才链接。只运行这组已审查的纯算术测试。

在 Mac 上 W 是新的私有目录，MAKER、G3 是上述两份本机工具，使用 Apple Clang 21 和 Rust 1.99.0，均 -O3 或同级，目标 apple-m5，无跨单元 LTO。除实测计时和构建环境信息外可独立重算。以下分析脚本也可以直接以 D 为参数核对仓内计时记录。

```bash
python3 -ISB "$D/reference.py" "$H"
python3 -ISB "$D/darwin.py" "$H/experiments/hia_arm64_leaf/leaf.hepta.inc" "$MAKER" "$W/hia-leaf"
python3 -ISB "$D/measure.py" "$G3" "$W/hia-leaf" "$W/separate"
python3 -ISB "$D/analyze.py" "$W/separate"
python3 -ISB "$D/trio.py" "$W/hia-leaf" "$W/same"
python3 -ISB "$D/paired.py" "$W/same" loops
python3 -ISB "$D/paired.py" "$W/same"
```

每次计时为同一输入链的 262144 次外部直接调用，包含循环开销。每个函数先核对 100 组边界、4096 组序列输入、8192 步预热和完整链最终值。每轮每项取 HIA 寄存器版耗时除以同轮对照耗时，跨算例取几何平均，再跨轮取中位数。小于 1 才表示 HIA 更快。

| 方案 | 轮数 | 相对原 HIA | 相对源码改写 | 相对 Rust | 相对 C++ |
|---|---:|---:|---:|---:|---:|
| 分进程第一组 | 24 | 0.0913 | 0.1551 | 1.0946 | 1.1626 |
| 分进程第二组 | 24 | 0.1204 | 0.1820 | 1.2215 | 1.1972 |
| 同进程第一组 | 36 | — | — | 1.0807 | 1.1625 |
| 同进程第二组 | 36 | — | — | 1.1289 | 1.1047 |

[分进程原始样本](timing.jsonl)、[构建信息](build.json)与[统计](performance.json)覆盖五种实现，每轮随机化进程次序。第二组 16 例逐项中位数均低于原 HIA 和源码改写版。随后追加[同进程交错对照](paired.jsonl)，每组平衡三种链接次序和六种运行顺序，使用新种子。参见[构建](trio.json)、[调用循环](trio.c)、[反汇编检查](loops.json)和[统计](trio_summary.json)。144 个计时循环都保留直接调用，Rust 在两种低位条件源程序之间合并了相同函数。第二组对 Rust、C++ 的轮级重采样区间分别为 [1.080,1.193] 和 [1.062,1.182]。其中十个仿射算例的中位比为 1.049 和 1.004，六个条件算例为 1.313 和 1.378。应优先试验移位与条件选择的不同调度。

这是一次单机微基准。计时受同一台机器的负载、调度和频率影响，未固定核心或频率。轮级重采样仅描述记录的波动，无法估计跨主机或任意程序的收益。没有将小体积直接等同于更快。
