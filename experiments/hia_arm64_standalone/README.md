# 从两仓源码安装可以比较两份 HIA 的本地 MCP

Agent 提交原文、改写原文、平台、目标和最低收益。两份源码均由 HIA 前端转成 Core，分别交给同一 HIA 汇编器直接发出目标文件。工具读回两份实际对象、判断支持范围和返回值等价性，再按 Agent 指定的条件选择返回哪个对象。全程不覆盖源码、不执行应用、不下载工具、不部署服务。

## 安装

H 指 [Hepta 300dde5](https://github.com/TrillionniumFoundation/Hepta/tree/300dde5ebf979e2be69059e914a26fad4ce9a6c1)，D 为本目录，Z 为可信 Python 的绝对路径。测试在 Linux x86-64 使用 Python 3.14.4 与 z3-solver 4.15.4，另以 Python 3.12 标准库独立重建同一包。需 `/usr/bin/qemu-aarch64`。从干净可信源码树执行。K 是私有、允许执行且尚不存在的目录。

~~~bash
set -euo pipefail
umask 077
K=$(mktemp -d)/kit
"$Z" -ISB "$D/install.py" "$H" "$K"
(cd "$K" && sha256sum --strict -c SHA256SUMS)
"$Z" -ISB "$K/client.py" describe
"$Z" -ISB "$K/client.py" compare <"$K/example.json"
"$Z" -ISB "$K/client.py" compare artifact <"$K/example.json" >"$K/../selected.o"
~~~

本次两份安装清单 SHA-256 均为 `3d7ef38ef0f94d63d27a6dc79c4d4986a7add75c16e3c5c9e35af38181d1ed17`。先从固定源码[冷启动五目标工具并生成绑定器](https://github.com/TrillionniumFoundation/Hepta/tree/300dde5ebf979e2be69059e914a26fad4ce9a6c1/experiments/hia_arm64_direct_cli)，再用新命令直接生成前端。安装不依赖旧 Linux x86-64 工具包、预制 HIA 映像或额外 SDK。此独立版提供六个工具，保留了[另一个十工具包](../hia_arm64_dual_corpus)供既有寄存器与跨指令集工作流使用。

## 给 Agent 的调用顺序

用标准输入输出启动 `"$Z" -ISB "$K/server.py"`。执行初始化握手和工具枚举。服务进程只接受本地固定操作，参数不含文件名、远端命令或设备地址。

| 工具 | 输入及用途 |
| --- | --- |
| hia_cross_describe | 无参。先取 targets、示例、绑定前提和提案限制。 |
| hia_arm64_target_object | 传一份 source 和一个 target。得到对象、正文范围、摘要、符号和清单来源。 |
| hia_arm64_object | 与上一操作相同，限定为 Linux AArch64。 |
| hia_arm64_bind_entry | 指定已登记原件的 f0、摘要、别名与可用栈。生成独立 ELF 副本。 |
| hia_arm64_compare_sources | 传 [example.json](example.json) 的五个字段。先明确优化目标，再提交合法的 HIA 候选。 |
| hia_cross_read | 提供 generation、sha256、area 与页对齐 offset。下一次构建请求即使失败也会使旧读票失效。 |

### 策略和证明范围

- [候选选择](backend.py)默认保留本次请求的原件。显式目标为 `baseline` 时始终保留。其余目标是 `text_bytes`、`artifact_bytes` 和 `stack_bytes`。只有两份机器返回值分别与对应 Core 一致、两份 Core 对所有输入的 u32 返回值相等、达到字节阈值、候选没有增加模型栈上界时才选新对象。求解失败、超时、反例、目标不支持或接口变化均不授权替换。原件无法组装、请求本身不合法时返回拒绝。
- [验证进程](worker.py)处理单个公开函数和 1 至 6 个 u32 参数，允许受限的纯计算、内部调用与分支。64 位入参寄存器的高位是独立符号量。[机器模型](machine.py)从实际 ELF、Mach-O 或 COFF 的函数地址开始，检查特定平台的固定栈帧、栈槽、直接调用和返回序列。受限主体不得读写保存区。栈按每层 4,096 字节计算，Windows 另计 16 字节。工作量计数包含静态遍历的多条分支，不能当成处理器实际执行周期。
- 仍信任前端对 HIA 文本的解释、Core 计算模型、指令子集与布局建模、求解器、系统与设置。调用者需提供足够的对齐私有栈，链接和装载必须保持已检查的目标和指令语义。无法由这些检查推出整个程序、外部接口、设备状态或异步异常安全。该接口不自动测量速度。

### 复验与结果

R、X、F 使用[两仓五目标复验](../hia_arm64_dual_corpus)的相同清单。每个测试经真实 stdio 重新请求对象。选择测试需 Z3 4.15.4。另在标准库环境中验证了缺少求解器时返回 `proof_unavailable`，核对原件摘要不变。

~~~bash
platform=(linux android macos ios windows)
for i in 0 1 2 3 4; do
    "$Z" -ISB "$D/../hia_arm64_dual_corpus/replay.py" "$K" "$H" "$R" "$X" "$F" "$i" |
        cmp - "$D/${platform[i]}.json"
    "$Z" -ISB "$D/scenarios.py" "$K" "$i" | cmp - "$D/compare_${platform[i]}.json"
done
for group in hepta runtime; do
    "$Z" -ISB "$D/entries.py" "$K" "$H" "$R" "$X" "$F" "$group" | cmp - "$D/$group.json"
done
~~~

- 两仓全部 6,820 个对象匹配，已读回 518,785 页对象和正文。Linux 绑定 [Hepta](hepta.json) 451 项，[Runtime](runtime.json) 767 项。其余 146 项按条件拒绝。
- [十六组源级提案](scenarios.py)含十个回绕算术与六个分支或选择样例。五平台合计 480 次比较，240 次按指定目标选择候选，160 次按原件策略或门槛保留，80 次给出反例。另有每平台六个拒绝或回退对照。候选是明确给出的规则实例，未评估自主搜索成功率。

## 单独的 Apple M5 实机计时

[计时程序](measure.py)在 Mac 上用[直接自举的前代](https://github.com/TrillionniumFoundation/Hepta/tree/f66e337fafab7a077040d1adc596a5fe9043040c/experiments/hia_darwin_targets_cold)已签名 g3，从原文重建 32 个指定算术对象。每个对象须先匹配 [mac_objects.json](mac_objects.json) 中由 [macOS 逐案回执](compare_macos.json)提取的原件或候选摘要。对照为 Rust 1.99.0 和 Apple Clang++ 21 的优化实现，均选 Apple M5。使用相同 [C 调用者](bench.c)，对每个实现独立链接，无跨模块内联。这里测量固定 ABI 下有数据依赖的外部函数调用及循环。测试套件启动四个受信、固定的本地算术程序，与 MCP 服务分开。

每次每个函数先对照 100 个边界和 4,096 个生成输入。校验预热和计时循环结果后才记录。每组每个函数 262,144 次更新，四个实现的启动顺序随机配对。两个事先固定的种子各跑 24 轮，第二组不据第一组结果更换源码。每轮先取 16 个耗时比的几何平均，再在轮次间取中位数。下表区间是对 24 轮有放回重采样 10,000 次的 95% 百分位区间，限定本机、本批样例和同一代码布局。

| 第二组耗时比 | 中位数 | 区间 | 候选中位耗时更低的样例数 |
| --- | ---: | ---: | ---: |
| HIA 改写 / HIA 原件 | 0.693 | 0.619–0.730 | 14/16 |
| HIA 改写 / Rust | 6.072 | 5.463–6.428 | 0/16 |
| HIA 改写 / C++ | 6.724 | 6.090–7.106 | 0/16 |

**不能拿字节数当速度。** pair 在 macOS 由 204 缩至 144 字节，第二组实测却由 6.259 增至 7.058 纳秒。见[原始观测](timing.jsonl)、[构建记录](build.json)和[逐函数统计](performance.json)。计时含调用者循环，不含提案、验证、组装和部署。没有拿这批计时授权对未见输入或设备的自动切换。

~~~bash
python3 -ISB "$D/analyze.py" "$D" | cmp - "$D/performance.json"
# 在匹配工具链的 Apple Silicon 上重新测量。W 为一个新的私有工作目录。
/usr/bin/python3 -ISB "$D/measure.py" "$G3" "$W"
/usr/bin/python3 -ISB "$D/analyze.py" "$W"
~~~
