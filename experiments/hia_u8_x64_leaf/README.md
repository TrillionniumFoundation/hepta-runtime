# 从 HIA 提案直接写出 x86-64 叶函数

[leaf.hepta](leaf.hepta) 负责全部指令、符号、节表与对象头的写入。支持 Linux SysV ELF 与 Windows AMD64 COFF。架构、调用约定和整数语义由请求明示。输出文件只含一个对外可调用的函数 `uint8_t calc(uint8_t)`。不需要 C 编译器来生成该函数。原生测试另用 C 工具链构建调用方。

## 提案到字节

报文长 16 字节。前 8 字节是 ASCII `U8X64001`，接着是下表各一个字节，再接 4 个零。输出缓冲区至少 512 字节。合法返回为实际写入长度，非法请求返回 u32 最大值。

|字段|含义|
|---|---|
|ABI|0 为 SysV，1 为 Windows|
|形状|0 为仿射，1 为平方|
|m|乘数。平方要求为零|
|b|偏移|

结果为 `m*x+b` 或 `x*x+b` 的低 8 位。输入取自 DIL 或 CL。高位可任意。固定指令选择包含常数、零扩展、LEA、带符号立即数乘法和平方。LEA 中的位移与 IMUL 的立即数按有符号字节扩展，低 8 位保留模 256 的结果。返回值为零扩展的 RAX。函数不分配栈帧，RET 要读取调用者提供的一个有效的 8 字节返回槽。调用者还需遵守目标 ABI 的其他约定。

## 怎样验证

下列命令在 Runtime 根目录执行。用 LF 检出文件。W 指向已生成工具的私有工作目录，L 是可信 Lean 4.19.0 的绝对路径，P 是装有 z3-solver 4.15.4.0 的 Python。复建只调用经过摘要确认的 HIA 工具。x86-64 Linux 宿主额外需要 qemu-aarch64，ARM64 Linux 可以直接运行。

```sh
set -euo pipefail
D=experiments/hia_u8_x64_leaf
python3 -ISB "$D/verify.py"
python3 -ISB "$D/verify.py" "$W/tools/x64"
"$P" -IB "$D/proof.py" > "$W/x64.json"
echo "34b4e93f005f58f154a7ea3c2d3bbc19d26eb0909067a48c310ca87e26326d0e  $W/x64.json" | sha256sum -c -
Q=experiments/hia_u8_x64_proofs
python3 -ISB "$Q/replay.py" "$L" | cmp - "$Q/report.json"
python3 -ISB experiments/hia_u8_x64_grid/review.py
```

- [检查器](check.py) 解析完整的容器和正文。52 份固定对象覆盖两个 ABI 各 26 组参数，包括偏移与乘数 127、128、255 等边界。复验检查 208 个不匹配对照。
- [位向量检查](proof.py) 再次按实际指令字节解码。对任意 64 位参数，寻找 RAX 与零扩展目标值不等的情况。52 项均为 UNSAT。只建模返回前的算术，未在 Z3 中证明 RET 的行为。
- [Lean 核验](../hia_u8_x64_proofs/) 绑定 56 份源文配对与实际字节，覆盖返回槽和栈指针变化。调用者须提供可读的返回地址。证明依赖指定的指令模型与提取规则。
- [完整参数网格](../hia_u8_x64_grid/) 将 HIA 解释器和 M5 原生 HIA 工具产生的全部 131,584 个对象逐组比对。每个对象都以独立模型检查 256 组输入。网格没有执行 x86-64 代码。

## 原生调用与 Agent

原生调用脚本只链接冻结的本地算术样本。用 C 函数指针读取实际加载地址的正文，与 HIA 输出的正文精确比较后再穷举全部参数。Linux x86-64 上核对 202 个正文字节与 6,656 次调用。Windows 需用本机 Visual Studio 开发者环境。这里给出各自在对应主机上的命令。ARM64 的三份样本来自同级的 [leaf](../hia_u8_leaf/) 和 [leaf_cross](../hia_u8_leaf_cross/)。

```sh
python3 -ISB experiments/hia_u8_x64_leaf/calls.py x86_64-unknown-linux-gnu
python3 -ISB experiments/hia_u8_x64_leaf/calls.py aarch64-unknown-linux-gnu
```

```powershell
python -ISB experiments/hia_u8_x64_leaf/calls.py x86_64-pc-windows-msvc
python -ISB experiments/hia_u8_x64_leaf/calls.py aarch64-pc-windows-msvc
```

[本地 MCP](../hia_u8_checked/) 的 `hia_u8_x64_emit` 使用原始源文和显式方案，独立复核 Core 与完整值表，Lean 核验后给出可读回对象。预先选定的架构和两项字节系数都进入回执。这个接口没有跨架构速度比较，没有按任意 x86-64 程序选择寄存器，也不运行提案。
