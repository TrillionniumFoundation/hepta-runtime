# 对 x86-64 叶对象逐字证明 HIA u8 返回语义

本实验接收固定格式的 Linux ELF 和 Windows COFF，直接解析其中的机器码。Lean 对同一份 HIA 原文的 SSA 与寄存器计划分别求值，再证明完整返回约定。核验器只将对象当作数据。

## 对接

```python
from experiments.hia_u8_x64_proofs.certify_x64 import certify_x64, theorem_source

plan = {"shape": "affine", "multiplier": 3, "offset": 1}
review = theorem_source(target, obj, plan, source)
proof = certify_x64(target, obj, plan, source, lean=lean_path)
```

`obj` 是完整对象的 bytes，`source` 是 str，`lean_path` 是受信的 Lean 4.19.0 可执行文件绝对路径。目标为 `x86_64-unknown-linux-gnu` 或 `x86_64-pc-windows-msvc`。计划沿用 U8X64001，接受仿射 m × x + b 或平方 x × x + b，后一种使用 `shape="square"`、m=0。结果取模 256。

原文沿用 hia_u8_agent 的显式导出单块 `calc(x:u8) -> (u8)`，允许 0 到 32 条常量、加减乘回绕运算，可返回任意已定义的槽。原文可采用与寄存器计划不同的算法，只要所有输入结果一致。

`theorem_source` 返回 UTF-8 定理模块供审阅。正式入口要求 `kernelChecked=True`。还须核对回执的 `target`、`source`、`plan`、`sha256`、`text`、`textBytes` 和 `values`，分别对应目标、原文摘要、计划、整个对象摘要、正文摘要、正文长度、256 项返回值摘要。任何失败都应保留原件。本入口不作收益决策。

独立 KIT 根目录放入 certify_x64.py、X64Leaf.lean.inc、certify.py、ByteBlock.lean、backend.py 和原 hia_u8_machine 的 check.py。在 KIT 下另放 experiments/hia_u8_x64_leaf/check.py。加入 sys.path 后直接从 certify_x64 导入即可。依赖按固定摘要核对。ByteBlock 的 SSA、位向量和全输入表定理与原有 ARM64 证明共用，x86-64 验收无需提供 ARM 对象。

## 语义边界

- 宿主校验 ELF 或 COFF 的完整固定布局、符号和 ABI，再从真实偏移重新读取 3 到 11 字节。Lean 接收每个字节的整数值、受限计划及 SSA，正文必须逐字等于相应指令序列。独立前缀解码器解析最多四条正文指令，要求末尾只剩单个 RET。
- 约定 Linux 参数位于 DIL，Windows 参数位于 CL。输入高位任意，完整 RAX 返回零扩展的 u8。支持 XOR 清零、MOV、MOVZX、LEA 含比例索引和有符号 disp8、IMUL 立即数或平方、ADD AL。模型区分只改 AL 与改 EAX 清空高 32 位。按符号位填充 8 位或 32 位操作数，再证明模 256 结果。
- `xBridge` 用同一有序表连接原 SSA 和实际字节。对所有满足执行前提的入口状态，普通指令不访问内存，最终 RET 读取入口 RSP 指向的八字节返回地址，RSP 增加 8，内存和其余建模寄存器不变。未建模易失标志位。
- 假设返回槽和返回目标有效，单线程、正常返回、无异常。信任 Python 的源码契约、容器提取、受限指令语义以及 Lean 安装。没有证明加载器、异常展开、硬件或整套 x86 ISA，也没有从这份证明推出任何性能结论。

## 复验

在 hepta-runtime 根目录用 Python 3.10+ 与固定 Lean 版本运行。保留 LF。

```sh
d=experiments/hia_u8_x64_proofs
python3 -ISB "$d/replay.py" /absolute/path/to/lean > /tmp/x64-recheck.json
cmp "$d/report.json" /tmp/x64-recheck.json
```

样本由 hia_u8_x64_leaf 的 52 个原始对象组成，两个 ABI 各 26 份，含 127、128、255 等符号位边界。每份配一份用普通 HIA 运算表达的公式，再对两个目标分别加入以加减表达 3 × x 的原始 Agent 例子和 32 步恒等程序。合计 56 组对象与原文，14,336 个返回值对照。另有平台、计划、原文、超长程序和两个错误定理的拒绝测试。只改动待检的定理声明，实物保持原样。 复验实测约 71 秒，峰值约 1.13 GiB。在迁移的独立 KIT 中重跑两个目标的正式接口，证明与日志摘要均相同。
