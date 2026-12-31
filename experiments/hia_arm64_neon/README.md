# HIAVEC01 ARM64 批处理汇编器

[vector.hepta.inc](vector.hepta.inc) 是 HIA v9 工具原文。入口接收计划字节、至少 4096 字节的输出和未使用的工作区。成功返回 ELF 可重定位对象的有效长度，拒绝返回 0xffffffff。失败时调用方必须丢弃全部输出。不要用作任意代码执行服务。

## 一条独立计划

~~~text
HIAVEC01 2 hia_batch_mix
cmhi v2 v1 v0
mul v3 v0 v1
eor v4 v0 v1
bsl v2 v3 v4
ret v2
~~~

严格 ASCII、单空格和 LF，最后一行也有 LF。首行输入列数为 1 到 6，符号为 1 到 63 字节的字母开头标识符。之后最多 64 条运算，以 ret 结束。v0 至 v7、v16 至 v31 可写，读前必须已定义。bsl 使用旧目的寄存器作掩码。add、sub、mul 逐 32 位通道回绕，cmhi 和 cmhs 无符号，cmeq 按位相等。另有 eor、and、orr、bic、shl.16、shl.31、sshr.31。该实验语法表达显式寄存器选择，未改变 HIA 的标准语法。

每个函数遵循 AAPCS64。x0 到 x5 传入六列的首地址，x6 为输出，x7 为无符号 64 位行数。有效输入和输出各包含 n 个 uint32，区域互不重叠且可寻址，尾后地址也须可表示。循环每次用 Q 寄存器处理四行，尾部用 S 寄存器装卸一行。比较和选择不更新饱和状态。调用方负责保证生命周期、权限、无数据竞争和上述容量。该接口不检查实际指针。

## 核对与计时

在 Runtime 根目录运行。仅最后三条需要 Linux ARM64、GNU binutils 和两个原生对照工具链。传入全新的私有工作目录。

~~~bash
D=experiments/hia_arm64_neon
node "$D/run.mjs"
python3 -IB "$D/prove.py"
W=$(mktemp -d)
mkdir "$W/obj"
node "$D/run.mjs" "$W/obj"
bash experiments/hia_simd_timing/bench.sh "$W/obj" "$D/bindings.json" "$W/timing"
~~~

[check.mjs](check.mjs) 以 HIA 解释执行产生对象，与独立布局模型逐字节比对。GNU as 的临时对象只用来核对 .text。计时输入来自 HIA。另见 [原生自举](../hia_flag_native)，其 --bootstrap 还检查原生 HIA 工具、Core 验收和同一组 ELF 的散列。

[prove.py](prove.py) 要求 z3-solver 4.15.4.0。它从绑定表解码两段循环，检查跳转目标、装卸宽度、寄存器、逐通道算术及选择，并分别检查索引不变量、边界和下降度量。只覆盖 [五个固定计划](plans.json)。信任手写的指令语义、对象和加载约定、调用者提供的有效内存、Z3 与运行环境。未给出完整 ISA 精化、系统安全或任意新计划等价的证明。改变任何输入都要重新验证。
