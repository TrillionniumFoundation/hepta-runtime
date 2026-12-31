# 三个 HIA 教程函数的 AArch64 返回值验证

[check.py](check.py) 从被接纳的 HIA Core 建立一个表达式，从实际 ELF 的 `.text` 逐字译码建立另一个表达式。Z3 分别检查 Core 与数学预期、机器返回值与 Core 是否存在差异。只读数据，不链接、加载或执行三个对象。三个固定程序的全部返回值差异查询均为 `unsat`。

| 导出 | 数学预期 | 正文字数 | 入口字节偏移 | 路径 | 最大私有栈 |
|---|---|---:|---:|---:|---:|
| inc | (x + 1) mod 256 | 18 | 0 | 1 | 4096 B |
| dec_sat | max(x − 1, 0) | 45 | 0 | 2 | 4096 B |
| double_plus_one | (2x + 1) mod 256 | 34 | 52 | 1 | 8192 B |

## 复验

在 hepta-runtime 根目录使用 Python 3.11 或更新版本及 `z3-solver==4.15.4.0`。保持干净的宿主前端配置，不设置 `HEPTA_HIA_*`。令 H 指向可信的 [Hepta b271d618](https://github.com/TrillionniumFoundation/Hepta/tree/b271d618d9af23d38eef3e37c2ad7e91a6f90739)。Runtime 依赖取自 [8b07bff9](https://github.com/TrillionniumFoundation/hepta-runtime/tree/8b07bff9b93c96f3b43f16ea1b7a76a66caf2b9a)，另加本目录。

```sh
D=experiments/hia_lesson_proofs
python3 -IB "$D/check.py" "$H" | cmp "$D/report.json" -
```

[observed.json](observed.json) 存放原始三个 ELF 可重定位对象的 Base64 数据及 HIA 前端输出的 Core。脚本核对整份记录、三个对象、输入源文和显式导出变体的 SHA-256。每次用 Hepta 宿主前端重新接纳变体，要求所得 Core 文档与 HIA 输出相同。[report.json](report.json) 中 `words` 是按小端读出的 32 位指令字，`symbols` 和 `trace` 使用相对正文起点的字节位置。

若持有独立生成的对象，令 O 指向含 `inc.exp.o`、`dec_sat.exp.o` 与 `double_plus_one.exp.o` 的目录。第一条命令会逐字节比对后直接读取这三件实物证明。第二条使用 Node 22 或更新版本和 [Runtime 解释器](../hia_arm64_portable/portable.mjs)，从固定 HIA 前端及对象重新采集记录。

```sh
python3 -IB "$D/check.py" "$H" --objects "$O" | cmp "$D/report.json" -
node "$D/capture.mjs" "$H" "$O" | cmp "$D/observed.json" -
```

## 原文和对象的对应

输入为 Hepta [hia_v2_examples](https://github.com/TrillionniumFoundation/Hepta/tree/b271d618d9af23d38eef3e37c2ad7e91a6f90739/experiments/hia_v2_examples) 的三个 v2 文件。前两个只把首行 `program.v8` 改成 `program.v9`，紧接一行 `exports(inc)` 或 `exports(dec_sat)`。第三个沿用已有的 v9 导出。保留原始 UTF-8、注释和 LF。这项验证的源端从显式导出变体起算。

对象由 [十一模块 HIA 平台](../hia_portable_platform/) 的直接入口产生。输入帧为 `aarch64-unknown-linux-gnu`、一个 LF 和显式导出的 v2 字节。[capture.mjs](capture.mjs) 可单独输出固定请求帧，例如 `node "$D/capture.mjs" "$H" --frame dec_sat`。本目录只消费已有对象，平台的引导构建、请求分发和原生执行均在证明范围外。

采集时，`assembly_core_frontend.hepta` 直接解析 v2，与先用 `assembly_v2_frontend.hepta` 展开到 v1 再解析的 JSON 字节相同，`core_admission.hepta` 返回 0。三个工具均为 Hepta 的固定原件。

## 证明涵盖什么

* [machine.py](machine.py) 按 ELF64 小端 AArch64 符号表选择公开入口，核对函数区间完整覆盖 `.text`，只接受这里观察到的闭合对象布局与指令子集。译码从 32 位实物指令字出发，跳转位移按当前 PC 加有符号位移计算。所有 97 个指令字都被可达路径覆盖。
* 输入是任意 64 位 X0，算术规格只取低 8 位。上 56 位没有预设为零。每条可达路径的完整 64 位 X0 必须等于 Core 结果的零扩展。栈只在当前 4096 B 帧中按对齐的 8 字节槽访问，读取须有同帧的先前写入。入口假定栈有效、对齐、独立于代码和外部数据。
* `dec_sat` 通过 SUBS 的 Z、CSINC、低位截取和 CBZ 分流。分别验证两条路径等价于低 8 位零与非零，互斥且穷尽。每条路径还要求约束可满足。将饱和减法换成回绕减法时，差异查询得到 `sat`。
* `double_plus_one` 从字节 52 进入。字节 72 的 BL 目标为局部函数 `twice` 的字节 0。以符号化代码基址检验其 RET 返回到字节 76，并验证最外层 RET 使用原始 X30。模型检查所有返回时的 SP 恢复。另两例也核对外层 X30 与 SP。
* 源端只解释这三例涉及的单参数、无环、无效果 Core 操作。求解采用 QF_BV，未知或超时均导致验证失败。每个程序额外检查一个刻意不同的算术规格有可区分的输入。结果依赖输入记录、源码解析器、两侧的小型语义模型、Python 和 Z3。没有证明硬件、完整 AArch64 指令集、完整 ABI、加载器、性能或通用编译正确性。
