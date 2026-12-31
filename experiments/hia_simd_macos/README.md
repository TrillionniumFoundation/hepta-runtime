# Apple M5 的五项 NEON 实测

在 Apple M5、Darwin 25.6.0 上实测 [HIA 的三种循环](../hia_simd_unroll)、Apple clang 21.0.0、rustc 1.95.0（LLVM 22.1.2）。原始、两组、四组版本分别处理 4、8、16 行，保留较短循环及单行尾部。原有 Linux AArch64 ELF 目标与本次 macOS Mach-O 目标的 15 段函数体逐字相同。

## 结果

各格先取同一组内该方法在五个不同位置的耗时中位数，再将 HIA 除以此组 C++ 或 Rust 的较小值。每个场景取 7 个留出组的配对比中位数。表中按三轮共 270 个场景汇总，每个函数 54 个。低于 1 表示 HIA 用时更少。

| 函数 | 原始 | 两组 | 四组 |
|---|---:|---:|---:|
| mix | 1.0799 | 1.0931 | 1.0658 |
| exchange | 1.0827 | 1.0944 | 1.1475 |
| logic | 1.1633 | 1.1645 | 1.2154 |
| saturate | 1.0561 | 1.0746 | 1.0594 |
| z | 1.0683 | 1.0741 | 1.0979 |
| 全部中位数 | 1.0867 | 1.0905 | 1.0954 |
| 低于 1 的场景数 | 45 | 40 | 27 |
| 7 组均快且中位数不高于 0.98 | 0 | 0 | 0 |

与任一固定编译器单独比较，同样的 270 个场景下，三种 HIA 的总体比值中位数对 C++、对 Rust 均为 1.0000。每组事后取更快对照的规则会放大波动的影响。尤其在本机未固定核心、未控制其他负载和频率的条件下，不能把表中的差距解释为对任一语言的固有差距。三轮使用相同的调度和输入种子，实际只有 90 个不同场景。原始耗时包括调用和时钟开销，未作扣减。CLOCK_MONOTONIC_RAW 的报告分辨率为 42 ns，连续读时钟的中位差为 0 ns。当前证据不足以默认启用展开或宣称稳定胜过对照。

## 复算历史数据

从 Runtime 根目录使用 Node 22。脚本需要相邻实验内的分析程序。三个 gz.b64 文件按原计时顺序保存每次调用的纳秒数，解压为 31,500 个小端 uint32。其余 CSV 字段由[固定调度和独立输入模型](recover.mjs)重建，并核对原始完整 CSV 的字节数、SHA-256 和[汇总结果](results.json)。每个输出目录必须事先不存在。

~~~bash
set -eu
D=experiments/hia_simd_macos
W=$(mktemp -d)
node "$D/audit.mjs" history "$W/recovered"
~~~

first、second、third 三份 JSON 各含全部逐组配对值及前 7 组选型、后 7 组留出的结果。totals.json 给出三轮分场景汇总。历史实测时在独立 V8 中运行同一生成和复算逻辑，以输入摘要校验跨机传输。macOS 只负责本机编译、链接、检查、调用和计时。

## 采集新数据

H 指向 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 的检出目录。Mac 需要 ARM64、Python 3.9 或以上、Xcode 命令行工具和已安装本机工具链的 /opt/homebrew/opt/rustup/bin/rustc。stage 和 audit 可在另一台机器运行，只需传输生成目录。请仅在自己的私有目录使用受信源码和工具。

~~~bash
node "$D/stage.mjs" "$H" "$W/m5"
(cd "$W/m5" && /usr/bin/python3 -IB compile.py)
node "$D/audit.mjs" fresh "$W/checked" "$W/m5"
~~~

[HIA 包装函数](bridge.hepta.inc)只接收固定五项计划的三种版本，将 HIA 刚产生的非空正文从 64 处逆向搬到 320 处，再调用 Hepta 的 shift.hepta.inc 中的 Mach-O 写出函数。此处假设已绑定的对象布局和 4 KiB 输出区。宿主独立比较完整 Mach-O，并锁定整套输入摘要。链接后按照符号表和 __TEXT 映射逐字复查 15 段 HIA 机器码。25 个函数的反汇编都需出现向量操作并通过首个返回之前的调用检查。这些检查未证明所有路径。

C++ 使用 -O3 和 -mcpu=native，Rust 使用 opt-level=3 和 target-cpu=native，允许自动向量化。原始 Rust 的 exchange 条件表达式在该机仍为标量循环。仅把该表达式改为 a.wrapping_add(b.wrapping_sub(a).wrapping_mul(n & 1))，两列均有效，按奇偶在模 2^32 下分别得到 b、a。保留原源码和改写后的摘要。初次测试的计时命令错误指向原始条件版本，三轮初测全部排除。本目录只收录修正后三轮，检查、执行和执行后复核均指向 variant。本次可执行文件 SHA-256 为 db60d5b3f9b67493b142302d8acfc9517a654983d9e42a06114e8aebffb108f4，另在新目录重建一次后相同。

每轮有 35,100 次边界调用和 31,500 次计时。边界包括 0 至 257 行，512、4,096、131,072 上下各 15 行，四种地址组合。输入列互相独立，输出另占一列。逐行核对、输入及填充检查都在计时区外，不能排除无可见副作用的越界读取。完整分布、布局和预先固定的通过规则见[多组实验](../hia_simd_unroll)。
