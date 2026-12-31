# ARM64 整数批处理的三方对照

在原生 Linux AArch64 上比较五个固定的 HIA 批处理对象与允许自动向量化的 C++、Rust 循环。输入语义和前一版 [batch 与 batch_close](../hia_flag_timing) 相同。每次只调用一个完整循环，原样执行 HIA 对象的向量段及尾部。

## 复验

在 Runtime 根运行。需要 Node 22、g++、rustc、GNU binutils、util-linux 和 Python 3。O 包含上游验证的 hia_batch_mix、hia_batch_exchange、hia_batch_logic、hia_batch_saturate、hia_batch_z 五个同名 .o 文件。B 是对应的 bindings.json。W 必须是不存在的路径。

~~~bash
D=experiments/hia_simd_timing
bash "$D/bench.sh" "$O" "$B" "$W"
cd "$W"
sha256sum -c measurements.sha256
~~~

[准备程序](prepare.mjs)锁定 B 的完整摘要及[控制公式](../hia_flow_plans)摘要，核对五份完整 ELF 的独立布局、绑定的指令字、对象与正文 SHA-256。[链接后检查](verify.mjs)核对五段 HIA 指令原字，要求 15 个循环均含向量操作数且没有子调用。保留反汇编、C++ 向量化报告与工具链版本。这里只检查生成物，不重跑上游证明。向量操作数本身也不能证明向量循环在每个长度下都会运行。

## 语义与输入

统一外部 C 接口依次传六个独立只读 uint32_t 列指针、独立可写 uint32_t 输出列指针及 uint64_t 行数。所有列均对齐至元素、初始化且至少长 n 行，即使 n 为零也使用有效地址。mix、saturate、z 只读前两列，exchange 读前三列，logic 读全部六列。C++ 使用 restrict，Rust 使用等长切片和独占输出，两个控制都允许内联、自动向量化及本机指令选择。没有逐行函数调用。

[计时驱动](bench.cpp)预检长度 0 到 257，以及 512、4,096、131,072 各自上下三行，覆盖四种对齐组合和等值、最大值、进位等边界。共 5,580 组，16,740 次独立调用。每次调用前都将输出预置为所需结果的按位反码，调用后逐行核对整列，同时检查输入是否改变以及两侧各 16 个填充字。该检查无法排除无副作用的越界读取。

| 布局 | 行数 | 地址 |
|---|---:|---|
| base | 131,072 | 七列首址均对齐 64 字节 |
| tail1、tail2、tail3 | 131,073 至 131,075 | 同 base |
| offset | 131,072 | 输入依次增加 4、8、12、0、4、8 字节，输出增加 4 字节 |
| small | 2,051 | 同 base |

batch 使用全位宽伪随机字。batch_close 限制 a 小于 1,024，b=a+1，c 小于 32，d=c+1，e=0，f 保留全位宽。相同分组、函数和分布下，各种布局共享相同输入前缀。taken 记录 mix 的乘法、exchange 的奇数、logic 的 normal 分支及 saturate 的进位，z 记零。

## 计时和判读

固定到允许的最低编号 CPU。CLOCK_MONOTONIC_RAW 计时包含一次经函数指针的调用。数据生成、填充和复核均在计时区外。先完整预热一组，再用 7 组种子随机化场景和方法顺序。每组让每种实现轮流在三个位置各出现一次。合计 3,780 个原始计时，60 个函数与输入组合。原始时间保留调用与时钟开销，另报连续时钟读取中位数。

[分析程序](analyze.mjs)另用 JS 复算每组种子、结果签名、分支计数和输入长度，检查轮次与位置。raw.csv 保存原始样本，summary.json 逐组记录每方法三次观测的中位 ns/行，并计算 HIA 除以同组 C++、Rust 以及两者较快值的比值。各自列出 7 组的中位、最小和最大值。比值小于 1 表示 HIA 耗时更少。范围只反映本机观测。缓存、共享负载、频率、编译器版本和内存带宽都会影响结果。
