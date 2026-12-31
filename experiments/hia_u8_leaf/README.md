# Agent 明确提交无栈叶函数

[leaf.hepta](leaf.hepta) 自行从一个 16 字节提案写出完整 Linux AArch64 ELF、macOS 及 iOS Mach-O。生成的函数不使用栈或内存。支持任意字节乘数及偏移的仿射函数，也支持平方加任意字节偏移。见 [协议和 ABI](SPEC.md)。

**在 Apple M5 上，三份叶函数都通过了相对原 HIA 和前轮改写的速度门槛。与优化 Rust、C++ 的三份正文逐字节相同，没有稳定速度优势。** 此处的采纳判定是实验结果。Agent 的单次请求按正文尺寸和语义决定是否返回候选，不会自动替换项目代码。

## 已经实际复验的范围

- HIA 原文由 Hepta 既有的汇编、对象写出和平台转换模块构建。标准库 Python 只解释这三个固定 HIA 模块、检查和编排。另用可移植 JavaScript 解释器复算同一个生成器，得到相同 Linux 镜像、ELF 和 macOS 工具对象。独立运行这些工具不需要 Node。Linux 使用 QEMU 用户态，macOS 直接在 M5 上运行。
- [三份提案及九份完整对象](objects.json) 由 HIA 生成。两种宿主输出相同。独立检查器逐项核对指令、容器和完整结果表。[九份对象测试](tests.json) 含 3,600 个逐字节翻转测试。六个旧 HIA 程序分别与 Linux 和 macOS 对象配对。两台宿主对单请求命令各验证 12 个选中、12 个阈值不足、12 个语义不等。
- macOS 原生 HIA 工具遍历 65,536 组仿射参数和 256 组平方参数的三个目标，共生成 197,376 个完整对象。Python 独立解析并计算 50,528,256 个字节输入，含 9 个非法报文拒绝，见 [grid.json](grid.json)。每个目标按 m 从 0 至 255、最后为平方，内部按偏移 0 至 255 排序。摘要累积输入帧、四字节小端长度与完整返回对象。检查阶段不运行任何生成对象。
- 三份固定算例的 macOS 叶函数经过验收并实机执行。iOS 16 的三份对象用本地 iPhoneOS27.3 SDK 链接，并核对直接调用和完整正文，见 [ios.json](ios.json)。没有在 iPhone 上运行。Linux 路线实测生成和检查对象，本实验未在 Linux 上运行叶函数。

## 五方计时

[上轮实验](../hia_u8_timing/) 的基准函数、循环及判定逻辑经摘要锁定。[derive.py](derive.py) 仅在内存和新建输出目录扩展为第五个实现，保留旧文件。[plan.json](plan.json) 在取样前已经冻结，Git blob 为 `c30e62a702cd30fc3b1e0ee40f9a04b2ab325ed6`。与上轮一样，逐组取块耗时中位数，依同组对照计算节省率，再取八组节省率中位数。两批各自的独立和依赖模式都需要节省率中位数至少 5%，且至少七组同时节省 2% 及 1,000 纳秒或 16 个观测时钟步长中较大者。不丢弃慢样本。

主对照在取样前固定为上轮 HIA 已选实现。还对另一份 HIA、Rust 和 C++ 分别核验。下表列出留出批的中位节省率，三个程序相对两份旧 HIA 在四个模式与批次组合中均达到 8/8 组单组门槛。

|算例|上轮主对照|独立调用|依赖链|macOS 正文指令数，原版 → 上轮改写 → 叶函数|
|---|---|---:|---:|---|
|三倍|上轮改写|50.577%|28.097%|24 → 19 → 3|
|平方|上轮改写|36.889%|54.849%|34 → 14 → 3|
|恒等|原版|53.851%|82.211%|19 → 9 → 1|

三份叶函数分别以移位加、乘、直接返回实现。前两者显式按 255 掩码取低字节。恒等在 Apple 端依赖 W0 已按 ABI 零扩展至 32 位，在 Linux 端另加一条掩码指令。

以下为本轮留出样本对应的纳秒每调用。各列耗时单独取中位数，不能由两列之比重算逐组的配对节省率。

|程序及模式|原版|上轮改写|HIA 叶函数|Rust|C++|
|---|---:|---:|---:|---:|---:|
|三倍，独立|1.814|1.202|0.583|0.659|0.729|
|三倍，依赖|6.704|2.125|1.549|1.448|1.434|
|平方，独立|2.156|1.037|0.607|0.576|0.545|
|平方，依赖|7.093|3.903|1.817|1.783|1.855|
|恒等，独立|1.347|1.442|0.610|0.604|0.557|
|恒等，依赖|3.636|1.480|0.615|0.613|0.594|

同一时间批次中，叶函数相对 C++ 的三倍独立调用一度节省 14.790%，平方独立调用却多耗时 14.098%。三者正文相同，测得的差别不能归因于指令优势。未锁核和频率，进程内的排布、调度及噪声都可能影响结果。未跨进程比绝对值。结论限此设备和直接 C ABI 调用，未测跨函数内联、向量化、生成费用或真实应用。

[完整链接记录](links.json) 包含 15 个函数正文和 30 个直接调用循环。除了 BL 位移，同模式循环完全一致。五种实现使用相同的动态输入、单独的输出检查、每次 524,288 个直接调用。模式 0 为独立输入，模式 1 将下一输入与上次结果异或。每个实现每组轮转五次，组间正反顺序交替，平衡位置和相邻次序。预热和全部值检查均在计时外。总计 2,400 块，1,258,291,200 次计时调用。观测最小时钟步长为 41 纳秒，块耗时为 242,083 至 4,786,625 纳秒。

[原始时间序列](raw.csv) 延续上轮格式。首行依次是版本、块长、两枚种子、最短正间隔。每行随后记录批次、组、程序、模式、输入与期望校验和、25 个按顺序记录的“实现号:纳秒”字段。编号 0 至 4 对应原版、上轮改写、C++、Rust、叶函数。所有失败与分组范围均保留在 [results.json](results.json)。

## 仅复核已保存的证据

在 Runtime 根目录使用标准库 Python。此路径核对完整对象、测试回执、原始流和全部计时判定，不执行目标代码。Linux 与 macOS 均已通过。计时日志可复算，不能独立证明硬件时钟读数。

~~~sh
set -euo pipefail
D="$PWD/experiments/hia_u8_leaf"
python3 -ISB "$D/verify.py" | cmp - "$D/tests.json"
python3 -ISB "$D/review.py"
~~~

## 重建生成器与 Agent 请求

H 指向 Hepta 的 [bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 可信检出。也可用同一份种子和已经展开的四个文件 seed.py、assembler.inc、writer.inc、driver.inc，改用 `build.py MODULES NEW_DIR --split`。本次复验使用后者，摘要与 [hia_simd_context](../hia_simd_context/build.py) 相同。Linux x86-64 需要已安装的 /usr/bin/qemu-aarch64。macOS 的 C 批处理调用者只传递输入输出并检查边界，f0 的正文来自 HIA。生成器和基准都只允许执行已绑定的镜像。

~~~sh
umask 077
W=$(mktemp -d)
python3 -ISB "$D/build.py" "$H" "$W/out"
TOOL="$W/out/leaf-linux"
if [ "$(uname -s)" = Darwin ]; then
  (cd "$W/out" && /usr/bin/python3 -ISB "$D/apple.py")
  TOOL="$W/out/leaf-mac"
fi
python3 -ISB "$D/verify.py" "$TOOL" | cmp - "$D/tests.json"
python3 -ISB "$D/request.py" "$TOOL"
python3 -ISB "$D/request.py" triple_original arm64-apple-macos13 |
  python3 -ISB "$D/agent.py" "$TOOL"
~~~

macOS 可独立复核所有提案参数与 iOS 链接记录。后一项需同版 iPhoneOS SDK。

~~~sh
python3 -ISB "$D/grid.py" "$TOOL" | cmp - "$D/grid.json"
python3 -ISB "$D/ios.py" "$W/ios" | cmp - "$D/ios.json"
~~~

## 新采样

需要 Apple M5、Darwin 25.6.0、Apple clang 21.0.0、Rust 1.95.0。确切工具位置和选项见 [links.json](links.json)。两次独立输出目录重建产生相同记录。若构建不匹配，停止在运行前核验。

~~~sh
python3 -ISB "$D/derive.py" build "$W/build" > "$W/links.json"
cmp "$W/links.json" "$D/links.json"
python3 -ISB "$D/run.py" "$W/build" > "$W/raw.csv"
python3 -ISB "$D/derive.py" review "$W/raw.csv" > "$W/results.json"
~~~
