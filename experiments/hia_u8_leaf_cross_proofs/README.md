# Android 与 Windows ARM64 叶函数的同目标证明

对同一 HIA 输入，同时读取原目标的栈版和叶版正文。Android 基线是 ELF，Windows 基线是有帧记录的 COFF。Linux ELF 用来交叉核对提取结果，最终比较定理中的两份码字都来自所请求目标的对象。核验过程不链接或执行候选。

## 复验与接口

在 hepta-runtime 根目录运行。使用 Python 3.10+、Lean 4.19.0 的受信绝对路径，保留 LF。

```sh
d=experiments/hia_u8_leaf_cross_proofs
python3 -ISB "$d/replay.py" /absolute/path/to/lean > /tmp/leaf-cross-proof.json
cmp "$d/report.json" /tmp/leaf-cross-proof.json
```

```python
from experiments.hia_u8_leaf_cross_proofs.certify_cross import certify_cross, theorem_source

args = target, source, linux, baseline, plan, obj, linux_leaf
preview = theorem_source(*args)
proof = certify_cross(*args, lean=lean_path)
```

- `target` 只接收 `aarch64-linux-android` 和 `aarch64-pc-windows-msvc`，`source` 是 HIA 原文 str。沿用 hia_u8_agent 的 v9 显式导出 `calc(x:u8) -> (u8)` 单块，0 到 32 条常量、回绕加减乘。
- `linux`、`baseline` 是对应的 Linux 和原目标栈版，`obj`、`linux_leaf` 是原目标和 Linux 的叶版，全部参数传完整对象 bytes。`plan` 是 hia_u8_leaf_cross 使用的仿射或平方计划字典。
- 预览只生成定理。正式入口成功后，调用方需核对 `kernelChecked`、目标、原文、提案及各个对象摘要。回执中 `baseline`、`candidate` 的 `sha256`、`text`、`textBytes`、`stackBytes` 指当前目标。`linuxSha256` 指相应 Linux 参考对象。出错、缺失或超时保持原件。选择与收益判据由调用方负责。

## Lean 检查什么

1. 源码经既有 HIA 契约提取出 SSA，Linux 栈版独立绑定同一份计划。宿主逐字节核对两种目标容器、符号和布局，从实际目标基线的指令区和实际目标叶对象的指令区分别读取小端码字。Windows 栈版从偏移 140 读取，Windows 叶版和两种 Android 版本从 64 读取。
2. Android 的实际基线保存 FP/LR 到下移 4096 字节后的栈底，复用 AppleFrame 的指令模型。Windows 采用先保存寄存器对、再下移 4096 字节并写零的 4112 字节帧。内核检查实际序言、正文和尾声以及两个平台各自的活跃帧条件。
3. 两个平台都允许 X0 的高 56 位任意。两个叶函数的恒等路径都要求显式掩码。对所有入口状态，`compareCross` 由 256 项返回表相等推出实际两版的完整 X0 返回值一致且零扩展，正常返回目标、SP、LR 和约定寄存器一致。X1、X8 可为易失寄存器。叶函数不改内存，基线可在私有栈范围留下写入。

假定基线有按 16 字节对齐且可用的对应栈，单线程、正常返回。信任 Python 的有限原文和对象提取、受限 ISA 语义以及 Lean 工具链。没有证明链接、异常展开、设备可部署性或速度。Android 算术叶 ELF 与 Linux 叶 ELF 恰好逐字节相同，容器不能单独证明 Android API 级别。

## 证据

用原始 Agent 三例和对应的已有源码改写，配对 12 个实际栈对象与 6 个真实目标叶对象。12 组共检查 3,072 个输入组合。拒绝测试包括目标或原文不符、错误参考、效果不等，以及仅在定理中漏掉 Android 恒等掩码或错写 Windows 恢复指令。两项错误声明都须被 Lean 内核拒绝。

可选重建 baselines.json 需要 hia_u8_agent 固定的四个 HIA 工具，Linux x86-64 上需要 qemu-aarch64。两次重建都重新解析、核准、渲染并检查 Linux 原始对象，随后由平台分发器直接生成请求目标的对象，两次结果逐字节一致。

```sh
python3 -ISB "$d/capture.py" /absolute/path/to/pinned-tools > /tmp/cross-built.json
cmp "$d/baselines.json" /tmp/cross-built.json
```

独立 KIT 在已有 hia_u8_leaf_proofs 扁平包上增加 certify_cross.py、Cross.lean.inc、WindowsFrame.lean.inc 和 experiments/hia_u8_leaf_cross/check.py。另需 hia_u8_portable 的 formats.py，既可放在 KIT 根目录，也可放入 experiments/hia_u8_portable。将 KIT 加入 sys.path 后从 certify_cross 导入即可。 实测两种路径都能重放两个目标的三倍算法，内核日志和证明摘要与仓库布局一致。完整复验约 92 秒，峰值约 646 MiB。
