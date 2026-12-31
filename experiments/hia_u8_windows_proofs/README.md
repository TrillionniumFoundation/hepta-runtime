# 在 Lean 中检查 Windows ARM64 的 HIA u8 算术正文

使用仓内固定实物、Python 3.10+ 和 Lean 4.19.0。下列命令在 hepta-runtime 根目录执行，Lean 的路径指向受信安装。

```sh
d=experiments/hia_u8_windows_proofs
python3 -ISB "$d/replay.py" /absolute/path/to/lean > /tmp/windows-recheck.json
cmp "$d/report.json" /tmp/windows-recheck.json
```

## 对接 Agent

`certify_windows` 接受一份或两份 HIA 原文、对应的完整 AArch64 Linux ELF 和经过容器检查的 Windows ARM64 正文字节。仅接受 hia_u8_agent 的 v9 单块 `calc(x:u8) -> (u8)`，最多 32 条 const、add.wrap、sub.wrap、mul.wrap 和一次返回。拒绝时保持原件。

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path("experiments/hia_u8_machine").resolve()))
from experiments.hia_u8_portable.formats import WINDOWS, compare_other
from experiments.hia_u8_windows_proofs.certify_windows import certify_windows, theorem_source

def checked_text(linux, coff):
    info = compare_other(WINDOWS, linux, coff)
    start = info["textOffset"]
    return coff[start:start + info["textBytes"]]

text = checked_text(linux, coff)
single = certify_windows(source, linux, text, lean=lean_path)
replacement_text = checked_text(replacement_linux, replacement_coff)
args = source, linux, text, candidate, replacement_linux, replacement_text
preview = theorem_source(*args)
pair = certify_windows(*args, lean=lean_path)
```

`source` 和 `candidate` 是原文 str，其余内容是 bytes。正式入口先重验原文、ELF 和实际 Windows 正文，调用现有 `certify.py` 的内核验收，检查版本、退出状态和公理清单后才返回 `kernelChecked=True`。预览仅生成待核对的 Lean 模块。回执中 `sha256` 和 `text` 都是 `.text` 摘要，`digestArea` 固定为 text，`linuxSha256` 和 `linuxText` 分别标记 ELF 和它的正文。调用方还应检查并绑定完整 COFF 的摘要、目标、符号和展开元数据。回执不决定成本或自动切换版本。

独立 KIT 在同一目录提供 check.py、backend.py、ByteBlock.lean、certify.py、AppleFrame.lean.inc、WindowsFrame.lean.inc 和 certify_windows.py。将 KIT 加入 sys.path 后可直接导入 certify_windows。Windows 验收无需加载 Apple 的 Mach-O 检查器，仅复用其 Lean 正文归纳。

## 定理和限制

ByteBlock.lean、AppleFrame.lean.inc 和 WindowsFrame.lean.inc 按顺序拼接。Python 把已检查的实际小端码字、槽和 256 项返回表写入定理，Lean 核对每个 Linux 和 Windows 模板与同一计划的关系。Windows 每个过程的正文为 40 + 20 × 运算数 个字节。

- Windows 序言先把旧 FP、LR 写入预减 16 字节的栈，FP 指向该帧对，再下移 4096 字节并写零到新栈底。按最低 SP 计算，旧 FP 位于偏移 4096，旧 LR 位于 4104。局部数据槽从 1024 起，间距 16，至多 33 个。
- `winSound` 证明在这个模型中，正文完成时 FP、SP 和三个固定栈字段保持正确。尾声从活跃 FP 计算实际读取位置，恢复旧 FP、LR 并后增 SP，RET 目标为初始 LR，结果 X0 是低八位输入的零扩展规格值。X1 可以改变，其他建模寄存器及写入范围外的内存槽保持。
- `winSameTable` 证明同一 256 项返回表对应的候选可以实现原始规格。描述的是值等价和约定的帧性质。不同计划可在私有栈槽留下不同内容。

模型假定 入口 SP 按 16 字节对齐、至少有 4112 字节可写栈空间，单线程、无异常、按正常返回路径执行。形式证明不覆盖栈增长机制、缺页异常、展开处理器、装载、链接或硬件。本实验信任源码与容器提取器、模板指令语义及 Lean 工具链，不运行 COFF 或 ELF。

## 复验样本

先调用 hia_u8_portable/test.py 的 verified() 检查完整实物。按 examples.py 中 cases() 的顺序，把 41 个 COFF 的 SHA-256 二进制值拼接后再取 SHA-256，固定为 `7a5978ce5b006942317ada999844a974cdae5607d1f8e06ee0c8f79d3da90385`。四个 Lean 批次覆盖 41 份 Windows 正文和 10,496 项输入。两轮单独替换检查 earlier → double 和 argument → chain00，分别从 100 降至 60 字节、80 降至 40 字节。另有整对象误传、缺字段、运算不等、源码和正文错配，以及在定理中错写栈底清零、错写 LDP 后增指令的拒绝对照。报告保留逐批模块与回执摘要和两份完整配对回执。 在 Linux 上复验约 99 秒，峰值约 1.70 GiB。另在改名并切换工作目录的 KIT 中重验 32 运算和 argument → chain00，替换证明摘要与原布局一致。
