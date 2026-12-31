# 为新的 u8 提案生成并检查 Lean 定理

[certify.py](certify.py) 为已经完成 HIA 源码接纳与汇编的一份程序或一对替换程序提供可选的 Lean 验证。输入不限于原来 41 个样本。每次调用重新解析原始文本，读回实际 ELF 中的指令字，重新生成完整定理，并调用 Lean 4.19.0。工具不执行目标文件，也不选择、发布或部署程序。

## 在提案选择前调用

```python
from pathlib import Path
from experiments.hia_u8_certify.certify import certify

# source 和 candidate 是原文 str，两个对象是 bytes。Lean 来自可信配置。
receipt = certify(source, baseline, candidate, replacement, lean=Path(lean_executable))
```

若只核对一份程序，调用 `certify(source, baseline, lean=Path(lean_executable))`。在已启用证明要求的流程里，只有正常返回、`kernelChecked` 为真且回执匹配本次源文、对象和目标时才继续选择。任一环节异常、超时、回执过期或目标不同均保留原件。原有上下文、指标和节省阈值仍需单独满足。证明没有授权选择某个程序。

回执的 `baseline`、`candidate` 分别绑定原始 UTF-8 的 `source`、ELF 的 `sha256`、正文的 `text` 和完整 256 项输出的 `values` 摘要。另有 `textBytes`、`operations` 及整份证明的 `proofSha256` 和 `proofBytes`。与当前发布的对象逐项核对这些标识。使用 `theorem_source(source, baseline, candidate, replacement)` 可以单独获得相同的 Lean 文本，返回类型为 bytes。仅生成文本没有完成验证。

## 输入与证明范围

* 复用 [Agent 的 contract](../hia_u8_agent/backend.py) 和 [机器检查器](../hia_u8_machine/check.py)。仅支持 `aarch64-unknown-linux-gnu` 的 `arithmetic` 模块、v2 语法、Core v9、单个导出 `calc(x:u8) -> (u8)`、无效果、一个块，最多 32 条有类型的常量与加减乘回绕运算。允许返回较早的值或直接返回 x。输入原文与对象必须配套，返回表相同也不能混用不同的运算序列。
* Python 先核对原文导出的 SSA 计划、返回槽、每条指令与 256 个结果。只有固定关键字、受限整数和提取的指令字会进入 Lean 定理。原文里的标识符、注释和程序文本均不插入 Lean。多个程序可有不同的原始文本摘要和相同的证明摘要。
* [ByteBlock.lean](../hia_u8_proofs/ByteBlock.lean) 提供通用定理。每次用 `decide +kernel` 核对当前码字与计划，用 `rfl` 核对完整表，替换时再由 `sameTable` 证明提案实现原计划的返回值规格。对所有初始 X0，输入取低字节，返回 X0 的高 56 位清零，SP 和 X30 恢复，模型回到原 X30。假定正确调用且具备 4096 B 独立有效对齐栈。源码解析、ELF 提取、指令语义对应硬件和宿主工具链仍受信任。
* 此接口位于已有汇编通路之后，不能替代 `h201`、Core admission、规范渲染及原文往返、固定平台汇编器或 Agent 的选择策略。数值关系的证明不涉及实际速度和通用程序安全。

## 安装与复验

运行所需文件为本目录的 `certify.py`、相邻目录的 `hia_u8_machine/check.py`、`hia_u8_agent/backend.py` 和 `hia_u8_proofs/ByteBlock.lean`。也可以将这四个固定文件平铺到一个可信新目录，三个依赖的摘要写在 `PINS`。另需 Python 3.11 或更新版本、Lean 4.19.0 及随附 Std。把验证器作为可信宿主模块导入，Lean 的绝对路径由调用者固定，禁止从提案参数取得。验证器在临时空目录中使用单线程 Lean，限时 90 秒，核对退出状态、版本与预期公理输出。

从 Runtime 根目录运行。L 是可信 Lean 可执行文件绝对路径。以下步骤只读冻结的 [七组原文和 ELF](cases.json)，复算 [完整回执](report.json)。

```sh
set -eo pipefail
D=experiments/hia_u8_certify
python3 -ISB "$D/replay.py" --lean "$L" | cmp "$D/report.json" -
python3 -ISB "$D/replay.py" --theorem square | "$L" -j1 --stdin
```

若 K 是已安装的 [hia_u8_agent](../hia_u8_agent/) 套件，额外检查固定 HIA 工具并从原文重新生成实际对象。Linux x86-64 需要 QEMU AArch64，Linux ARM64 可原生运行这些固定工具。

```sh
python3 -ISB "$D/replay.py" --kit "$K" --lean "$L" | cmp "$D/report.json" -
```

独立工作目录下的两次实测覆盖平铺后移动的套件和标准兄弟目录，证明回执一致。

| 用例 | 核对内容 | 正文字节数 |
|---|---|---:|
| single | 直接返回 x | 32 |
| triple | 三次加减换成常量 3 与乘法 | 92 → 72 |
| square | 带 CRLF 和中文注释的展开多项式换成 (x+7)² | 152 → 92 |
| power | 连续 32 次自乘换成 6 次自乘 | 672 → 152 |

六个拒绝对照覆盖不等价、语义相同但原文与对象配错、不完整配对、无效常量、无效 Lean 路径，以及将恒等函数在 0 处的申报结果改为 1 后由 Lean 拒绝。没有在验证失败后降级采用提案。
