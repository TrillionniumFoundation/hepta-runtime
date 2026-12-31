# 给 Apple 的 HIA 算术对象补上帧和结果证明

在 hepta-runtime 根目录使用 Python 3.10+ 和 Lean 4.19.0，指定受信的 Lean 可执行文件绝对路径。只读取随仓样本，不链接、不运行对象。

```sh
d=experiments/hia_u8_apple_proofs
python3 -ISB "$d/replay.py" /absolute/path/to/lean > /tmp/apple-recheck.json
cmp "$d/report.json" /tmp/apple-recheck.json
```

两种目标为 `arm64-apple-macos13` 和 `arm64-apple-ios16.0`。每一例同时需要原文、对应 Linux AArch64 ELF、对应目标的完整 Mach-O，均使用 HIA v9 显式导出的 `calc(x:u8) -> (u8)` 单块。限定零至 32 条 const、add.wrap、sub.wrap、mul.wrap 和一次返回，沿用 hia_u8_agent 的精确语法。

```python
from experiments.hia_u8_apple_proofs.certify_apple import certify_apple, theorem_source

one = certify_apple(target, source, linux, apple, lean=lean_path)
args = target, source, linux, apple, candidate, replacement_linux, replacement_apple
preview = theorem_source(*args)
pair = certify_apple(*args, lean=lean_path)
```

原文类型为 str，对象用 bytes。预览只生成可审阅的 UTF-8 Lean 模块。仅当内核成功、版本和公理清单相符时，正式入口才返回 `kernelChecked=True`。宿主应该将目标、原文和两种对象的摘要绑定到正在处理的输入，异常时保留原件。回执的 `baseline` 和可选 `candidate` 中 `sha256`、`text`、`textBytes` 属于 Apple，`linuxSha256`、`linuxText` 属于 ELF，`values` 对应从 0 到 255 的输出序列。是否采纳和成本判断归调用方。

## 内核覆盖范围

Python 固定校验依赖摘要，使用现有 ELF、Mach-O 检查器及源码契约提取实际机器字、SSA 槽号和返回表。Lean 分别重算 ELF 和 Mach-O 正文与同一计划的精确对应。AppleFrame.lean.inc 接在 ByteBlock.lean 后。它只接纳固定序言、正文、尾声，正文共用 ByteBlock 的受限指令解码器。对任意入口状态，`appleSound` 证明下列性质。

- 调整后的 SP 为原 SP 减 4096。进入正文时按 STP 保存旧 X29 和 X30，X29 指向新 SP。正文结束时两个栈字段和帧指针仍正确。
- 只写 0、8 及 `1024 + 16*i` 的八字节槽，0 ≤ i ≤ 32。LDP 恢复 X29、LR，SP 恢复，RET 目标等于入口 LR，X0 为低八位输入的规范结果并零扩展。X1 可以改变。
- 候选各自证明后，`appleSameTable` 由 256 个返回值逐项相等推出候选实现原计划。两种 Apple 目标的正文相同，平台和最低系统版本由宿主检查。

信任边界包括 Python 提取器、对象布局核对、Lean 工具链及受限 ISA 语义。模型假定可用且对齐的栈、无异常的单线程执行、正常返回环境。没有对 Mach-O 链接、设备可运行性、整套 ARM ISA、并发、系统和硬件提供证明。

## 离线回归

仓内 41 个不同的 ELF 计划各配两份 Apple 实物，82 份通过，覆盖 20,992 个目标和输入组合。四组内核重验后还检查两次替换。macOS 的 earlier → double 正文 96 → 56 字节，iOS 的 argument → chain00 为 76 → 36 字节。相邻语法、对象错配、平台错配、遗漏候选字段、结果不等和直接在定理中错误声明恢复指令共 14 项拒绝。报告保留四组定理、依赖样本、两组完整回执和拒绝原因。运行时间随主机变化，参考 Linux 复验约 106 秒，峰值约 1.82 GiB。

独立 KIT 可在同一目录放入 backend.py、check.py、certify.py、ByteBlock.lean、AppleFrame.lean.inc、certify_apple.py，并在该目录的 experiments/hia_u8_machine 和 experiments/hia_u8_apple 下各放相应 check.py。将 KIT 加入 sys.path 后从 certify_apple 导入。已在改名且工作目录不同的 KIT 中核验 32 条运算与一组替换。固定样本回放另需 examples.py 和三份夹具 JSON。
