# HIA AArch64 无栈叶函数的逐字证明

这个入口同时检查原始 HIA 文本、普通栈版和显式寄存器版，并要求两版在同一目标、同一初始状态、同一调用约定下得出相同结果。寄存器版只使用 W0、W8 和返回寄存器，不读写内存。验收时只读取对象字节。

## 复验和对接

在 hepta-runtime 根目录使用 Python 3.10+ 和可信 Lean 4.19.0。检出时保留 LF。

```sh
d=experiments/hia_u8_leaf_proofs
python3 -ISB "$d/replay.py" /absolute/path/to/lean > /tmp/leaf-recheck.json
cmp "$d/report.json" /tmp/leaf-recheck.json
```

日常验收无需样本文件。原文是 str，对象为 bytes。Linux 用同一份 ELF 作栈版基准。Apple 还要传入当前目标的真实 Mach-O 栈版，作为比较的一方。

```python
from experiments.hia_u8_leaf_proofs.certify_leaf import certify_leaf, theorem_source

proposal = {"shape": "affine", "multiplier": 3, "offset": 0}
args = target, source, linux_elf, apple_or_none, proposal, leaf_object
preview = theorem_source(*args)
receipt = certify_leaf(*args, lean=lean_path)
```

`theorem_source` 只返回可审阅的 UTF-8 Lean 源文。正式验收必须取得 `kernelChecked=True` 并重新核对目标、原文、基线和候选摘要。错误或超时保持原件。是否切换由上层按成本与使用场景决定。不得将 Apple 的验收回执复用于放宽调用约定后的输入。

| 目标 | 基线参数 apple_or_none | 参数域 | 比较的结果 |
| --- | --- | --- | --- |
| aarch64-unknown-linux-gnu | None | 任意 X0，取低八位 | 整个 X0 等于结果的零扩展 |
| arm64-apple-macos13 | macOS Mach-O | W0 已按 u8 零扩展，X0 高 32 位任意 | W0 等于结果的零扩展 |
| arm64-apple-ios16.0 | iOS Mach-O | 与 macOS 相同 | 与 macOS 相同 |

Apple 恒等函数只有 RET。若传入 X0=256，裸 RET 仍返回 W0=256，而栈版会掩码为零。该状态不满足 Apple 的 u8 调用前提。Lean 的 `identityBoundary` 明确给出这个界限。Linux 恒等函数必须包含 AND 掩码，省略它的错误定理在重放中被内核拒绝。

## 证明内容

源码沿用 hia_u8_agent 的 v9 单块 `calc(x:u8) -> (u8)` 契约，0 到 32 条 const 或 add.wrap、sub.wrap、mul.wrap，任意合法返回槽。候选沿用 U8LEAF01 的两类计划。仿射为 m × x + b，平方为 x × x + b 且 m 字段为 0，m 与 b 都在 0 到 255 内。结果取模 256。任意满足上述约束的新程序可直接交给入口，原文不必来自回放集。

1. Python 固定检查器核对 ELF 或 Mach-O 容器、符号、正文边界、平台、提案格式与原文。驱动从实际字节再逐字提取，向 Lean 写入限定的数值和枚举。源码标识符和注释不会成为 Lean 代码。
2. Lean 分别证明普通栈版与 SSA 的对应及寄存器版与提案的对应。Leaf.lean.inc 使用独立小解码器，逐项检查 MOVZ、ADD 立即数与移位加、MUL、AND、RET。掩码按 32 位位运算建模，移位、加法和乘法先在 W 寄存器发生，再证明低八位公式。模板覆盖常量、恒等、单加、平方、移位加和通用乘数。另有 5 组纯码字例子检查立即数边界，不计作真实对象。
3. 双方绑定同一份 256 字节的顺序返回表。内核证明对任意满足调用约定的入口状态，结果寄存器符合上表，SP、LR、返回目标和约定的保留寄存器一致。X1、X8 可作为易失寄存器。叶函数内存完全不变，栈版可留下私有栈槽写入。
4. 证明假定基线有对齐且可用的 4096 字节栈，单线程正常返回。边界还包括 Python 源码和对象提取器、约定的指令语义、可信 Lean 安装。没有证明完整 ARM ISA、链接与异常、计时、侧信道或设备部署。

## 实测对象和证据

读取 hia_u8_timing 的三份源程序及已有的三份改写，Linux 与 macOS 使用其中的 12 个栈对象，iOS 另用 6 个。每个目标与 hia_u8_leaf 的三份真实叶对象逐一对照，共 18 组、4,608 个输入和目标组合，另有 7 项拒绝。

| 算法 | Linux 原始／已有改写／叶，字节 | macOS 和 iOS 原始／已有改写／叶，字节 |
| --- | --- | --- |
| 3 × x | 92 / 72 / 12 | 96 / 76 / 12 |
| x × x | 132 / 52 / 12 | 136 / 56 / 12 |
| x | 72 / 32 / 8 | 76 / 36 / 4 |

表中只比较机器码正文长度，不能据此推断运行速度。report.json 中每行保存目标、两方长度、Lean 模块和内核日志的摘要。独立 KIT 可将 certify_leaf.py、Leaf.lean.inc 加入 hia_u8_apple_proofs 的扁平包，并在其中保留 experiments/hia_u8_leaf/check.py。完整回放在 Linux 上约 118 秒，峰值约 650 MiB。迁移后在不同工作目录核对过 Linux 和 macOS 的 3 × x，证明和日志摘要一致。

可选的 iOS 重建使用已固定摘要的四份 HIA 工具，沿用 hia_u8_agent 在 Linux 上的独立编译通路。x86-64 需要 qemu-aarch64。实际运行两次相同，期间同时核对 12 份已有 ELF 与 macOS 对象。原文含注释和 CRLF，重建须先按既有工具生成 Core、核准并转成规范文本，再交平台后端。

```sh
python3 -ISB "$d/capture.py" /absolute/path/to/pinned-tools > /tmp/leaf-ios.json
cmp "$d/ios.json" /tmp/leaf-ios.json
```
