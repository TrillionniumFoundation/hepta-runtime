# 从 calc 的 AArch64 对象回读全部 u8 输出

[check.py](check.py) 只依赖 Python 标准库，接收 ELF 原始字节，在内存中解释固定格式的算术指令。检查器没有外部命令、网络、动态加载、文件写入或机器码执行入口。

```python
from experiments.hia_u8_machine.check import inspect_object

info = inspect_object(elf_bytes)
if info["values"] != expected_256:
    raise ValueError("machine result differs from source")
```

输入必须是 `bytes`。格式不符合约定时抛出 `ValueError`。返回记录包含以下字段。

| 字段 | 含义 |
|---|---|
| `values` | 256 个字节，索引 x 的字节是入口 X0 低 8 位为 x 时的输出 |
| `operations` | 0 到 32 条计算，包含常量，参数和返回不计 |
| `instructions`、`text_bytes` | 真实指令字数和正文长度，分别为 8 + 5n、32 + 20n |
| `elf_sha256`、`text_sha256` | 整个目标文件及实际正文的摘要 |
| `decoded`、`result_slot` | 逐条解出的操作元组和最终实际读取的槽号 |

槽 0 是形参 x，第 i 条计算写槽 i，编号从 1 开始。例如 `(("const", 7), ("int.sub.wrap", 0, 1))` 表示 x 减 7。允许重复引用、返回早先的结果或直接返回 x。检查器不会要求最后一条计算恰好是返回值。

## 固定机器码合同

仅接受已经观测的 Linux AArch64 ELF64 小端可重定位布局。核对完整文件头、五个节头、两个符号、字符串表与填充。唯一全局函数 `calc` 从正文偏移 0 开始，覆盖整个正文，没有重定位。用不同布局生成的合法 ELF 也会拒绝。

入口开 4096 B 栈帧，将 X30 保存到栈顶，截取 X0 低 8 位并放在 SP+1024。计算槽 i 的地址为 SP+1024+16i，按 8 B 访问。常量由 MOVZ 加三条清零高半字的 MOVK 生成。二元计算用 LDR 按实参次序装入 X0、X1，执行 ADD、SUB 或 MUL，随后用 UBFM 留下低 8 位。所有结果都通过 STR 存入严格递增的新槽。读取必须指向既有槽，不能碰到保存的 X30。尾部只允许取一个已有结果、恢复 X30 和 SP、返回。模型假定调用约定正确，有效栈独立且对齐。

按槽保存 256 个值即可检查整个输入域。每一步 64 位回绕的低 8 位等于整数结果模 256，截断后 X0 的高 56 位为零。所有检查以对象的实际字节为准。模块名、书写版本、原文效果声明和作者意图无法仅由 ELF 确认。调用方需要核对原文、接纳结果及目标身份，再与独立生成的期望表逐字节比较。当前范围不含函数调用、分支、其他栈布局、一般内存程序或完整 ISA 证明。

## 离线复验

从 Runtime 根目录使用 Python 3.11 或更高版本。测试直接读取 [fixtures.json](fixtures.json) 中的 Base64 对象，未执行这些对象。

```sh
D=experiments/hia_u8_machine
python3 -IB "$D/test.py" | cmp "$D/report.json" -
```

[examples.py](examples.py) 只生成固定的纯算术样例。41 个正例涵盖 0 至 32 的全部操作数、0 与 255、平方、相消、减法次序、返回旧值与未用结果。对 10,496 组输入逐项比较源端标量计算与机器码回读，并核实操作及槽号。另 4 个真实邻近格式为 u32 计算、另一个导出名、双参数和 33 条运算，均须拒绝。

实物使用 [十一模块平台](../hia_portable_platform/) 的 Linux ARM64 入口，SHA-256 `7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584`。仅对核实过的该汇编器在私有目录用 QEMU 运行，CPU 限额 45 秒、core 0、文件大小限额 268435456 B。每份对象独立生成两次逐字节相同，之后又用第三轮产物复核。帧首行是 `aarch64-unknown-linux-gnu` 加 LF，随后是 UTF-8 v2 原文。夹具中的 `source` 摘要只覆盖原文。

可以查看单个输入帧，或在已有独立构建产物时将 O 指向含全部 `CASE.o` 文件的目录进行逐字节比对。

```sh
python3 -IB "$D/examples.py" square
python3 -IB "$D/test.py" --objects "$O" | cmp "$D/report.json" -
```
