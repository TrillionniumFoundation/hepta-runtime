# U8LEAF01 的机器约定

Agent 显式提交一个形状和两个字节常量。原件是 [hia_u8_agent](../hia_u8_agent/) 的单块、无效果、单参数、单返回函数 calc(u8) → u8。新计划只覆盖以下两类运算，所有中间运算都按最终模 256 的值解释。

|shape|multiplier|offset|函数|
|---|---|---|---|
|affine|0 至 255|0 至 255|(multiplier × x + offset) mod 256|
|square|必须为 0|0 至 255|(x × x + offset) mod 256|

[leaf.hepta](leaf.hepta) 的 f0 读取恰好 16 个字节。前 8 个字节是 ASCII U8LEAF01。字节 8 为目标编号，0 对应 aarch64-unknown-linux-gnu，1 对应 arm64-apple-macos13，2 对应 arm64-apple-ios16.0。字节 9 为形状编号，0 对应 affine，1 对应 square。字节 10、11 分别为乘数和偏移。末 4 字节必须为零。输出缓冲区至少 512 字节。第三缓冲区未使用。拒绝时 f0 返回 4294967295，不写输出。成功时由 HIA 清零输出前 512 字节、选择指令、编码立即数、写入全部 ELF 或 Mach-O 字段并返回有效长度。

## 调用约定

- 使用平台的 C ABI，实参及返回值均为 uint8_t。调用方提供有效 LR、满足平台对齐且可返回的调用环境。入口不读写栈或内存，无外部调用，只可能改写 W0、W8。写入 W 寄存器会清零对应 X 寄存器高半部。RET 使用 X30。
- 在 Linux 上仅依赖输入 W0 的低 8 位。苹果平台的调用者应将 unsigned char 零扩展到 W0。苹果恒等式直接 RET，输入 W0 的第 8 至 31 位必须为零。所有结果在 W0 中为 0 至 255，X0 高 32 位在苹果恒等路径上不作保证。不能把任意未经归一化的 u32 或 u64 接口当作此 ABI。
- 返回前通常执行 AND W0,W8,#255。恒等式在 Linux 用 AND W0,W0,#255，常量直接 MOVZ W0,#offset。平方用 MUL W8,W0,W0。乘数为 1+2^k 且 k 在 0 至 7 时使用 ADD W8,W0,W0,LSL #k。其他非常量乘法使用 MOVZ W8 和 MUL W8,W8,W0。非零偏移用 ADD 立即数。完整正文为 1 至 5 个机器字。
- [check.py](check.py) 从字节独立解析，对照符号操作序列、全部立即数、寄存器、返回、填充、段和符号字段。逐个计算 256 个输入。Linux 另以 W0 高 24 位全 1 复核。任意高位不影响低字节可由加法、乘法和左移保模 256 直接推出。这里不声称完整 CPU 或任意 HIA 程序获得形式化证明。

## 请求及判定

[agent.py](agent.py) 的 compare_leaf(target, source, linux, apple_or_none, proposal, leaf, minimum_saving=1) 接收二进制对象。独立核对源、旧 Linux 对象所用 SSA 指令与结果表、对应 Apple 对象和新叶对象。选中条件为全部 256 项相等且正文节省至少 minimum_saving 字节。否则保留原版并给出首个反例或尺寸不足。已有源码与调用检查由 hia_u8_agent、hia_u8_machine、hia_u8_apple 提供。身份、候选和回执都是调用方显式传入和读回，没有隐藏优化或安装步骤。

命令行接收一个至多 16,384 字节的 JSON 对象，字段为 target、source、linux、apple、proposal、minimumSaving。linux 和 apple 是标准 Base64 编码的对象，Linux 目标的 apple 填 null。proposal 示例为 `{"shape":"affine","multiplier":3,"offset":0}`。仅固定摘要的 HIA 工具会运行。返回的 selected 只供取回或后续检查。此判定指标为 textBytes，同一函数是否更快需要独立实测。
