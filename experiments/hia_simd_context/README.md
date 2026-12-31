# 由 HIA 按上下文比较条件计划与 NEON 展开

[同一份 HIA 原文](select.hepta.inc)实现两种判断。标量计划可约束正文大小。NEON 计划使用同设备、同分布、同一长度和地址布局的配对时间。工具返回原计划或待复核的候选文本。没有自动采用、重写代码、运行待测业务或访问外部服务的权限。

**在 Apple M5 上重建并通过本地 stdio MCP 复验，810 个 NEON 请求全部保留原计划。** 标量的五项速度请求也都保留原计划。两份标量条件改写各节约 8 字节，只满足相应的正文大小目标。构建、执行、MCP 和复验均不依赖 Node。

## 使用

在 Runtime 根目录准备 H 为 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 的可信检出目录。需要 Python 标准库和允许执行的私有临时目录。首次构建使用 H 中的原始模块、补丁和参考解释器。安装脚本只创建指定的新私有目录，不接入生产服务。

~~~bash
set -eu
umask 077
D="$PWD/experiments/hia_simd_context"
W=$(mktemp -d)
python3 -ISB "$D/build.py" "$H" "$W/built"
~~~

在 macOS ARM64 上使用 Xcode 工具链。本次实测为 Darwin 25.6.0、Apple clang 21.0.0、Python 3.9.6。脚本固定可执行文件摘要，其他版本的系统链接器产生不同文件时安装将停止。

~~~bash
(cd "$W/built" && /usr/bin/python3 -ISB "$D/apple.py")
/usr/bin/python3 -ISB "$D/install.py" "$W/built/gate" "$W/kit"
~~~

在 Linux AArch64 上可直接使用静态程序。x86-64 的对应命令需要已安装的 /usr/bin/qemu-aarch64。Linux x86-64 上用 QEMU 运行了[单种子自举](../hia_native_roundtrip)生成的选择器，830 个请求及对照的复验摘要与 Apple Silicon 原生记录相同。

~~~bash
python3 -ISB "$D/install.py" "$W/built/gate-linux" "$W/kit"
~~~

任选以上一套安装命令后执行复验和启动。服务每行读取一个 UTF-8 JSON-RPC 消息。客户端完成 initialize 和 notifications/initialized 后，可用 tools/list 查看三个工具。

~~~bash
python3 -ISB "$D/replay.py" "$W/kit" > "$W/result.json"
cmp "$D/results.json" "$W/result.json"
python3 -ISB "$W/kit/server.py"
~~~

| 工具 | 调用 |
|---|---|
| hia_simd_guide | 传空对象，获取原计划、摘要、布局、计时分组和两个调用示例 |
| hia_condition_choice | 使用 conditionalExample，目标为 latency 或 textBytes |
| hia_simd_context_choice | 使用 example，指定候选 u2、u4 或 both，明确余量、代码预算及分摊费用 |

返回值包含 action、reason、plan、上下文、输入帧及回执摘要。KeepPrior 逐字返回原计划，ReviewCandidate 只表示可继续复核。任何错误、身份不匹配、进程失败都应保留原版，禁止使用失败响应中的产物。接入复用[现有 stdio 服务](../hia_arm64_standalone/server.py)的初始化、参数验证、限长和序列化逻辑，使用独立工具表，未修改原有 Rust 路由或其他 MCP 套件。

## 决策和实测边界

标量入口绑定[原方案](../hia_flow_plans)与[条件比较及饱和加法](../hia_arm64_flags)五对相同源码和 Core 的 HIAREG02。HIA 校验源码及 Core 摘要字段与两份完整计划，按 4 字节定长指令计算正文。对 logic 和 late（flow_saturate），门槛 1 或 8 字节时可提出改写，9 字节时保留原件。没有适用的标量计时，速度目标一律返回 noScalarTiming。标量调用和六输入列的 NEON 调用分别验收。

NEON 入口绑定[向量计划](../hia_arm64_neon)、[展开和独立指令检查](../hia_simd_unroll)、[三轮 Apple 计时](../hia_simd_macos)、[两轮成对计时](../hia_simd_blocks)。输入上限是两种展开。所有候选均保留同一算术逻辑、指针参数和尾部，导出符号会改变。返回的 HIAVEC01 可交给相应的向量或展开工具。linuxReference 是同正文 Linux 对象的参照摘要。实际计时和上下文始终是 macOS M5。用户不能向 MCP 提交自己的时间、证明布尔值、命令或机器码。

1. [导入器](evidence.py)校验原始身份与五列计时的摘要，重放固定种子和轮转顺序。每种方法取 5 个位置的中位纳秒数，不跨轮、跨长度或跨调用数汇总。legacy 是三轮相同种子的单次计时，single 和 block 分别是两轮相邻时间窗的单次和 64 次调用。两种相邻观察共享原始数据。
2. HIA 核对 CPU、系统与 ABI、函数、分布、布局和行数，检查完整原计划、校验位、样本序号和取值范围。未知输入或混合上下文返回失败。预算按正文相对原版增加的字节计算。对预算内的显式候选，只按每轮前 7 组的总用时固定一项，平局选两组。随后检查后 7 组。任一阶段未达标都返回原计划，不使用留出成绩改选。
3. 按组要求候选和对照计时均不少于 4,200 ns。取原版 HIA、Rust、C++ 三者中最短时间为参照。候选计时加 84 ns 和每块显式费用后，还须至少节省 marginBps 个基点，范围 200 至 2,500。所有轮次的训练组和留出组逐组均需通过。该保守规则会放大最快对照的影响。84 ns 是两个报告时钟刻度的固定余量，未校正调度噪声。费用参数由调用方给定，0 仅表示本次未计入额外开销。
4. 五函数乘两种分布乘九种布局得到 90 个场景。三个观察方式、三种候选请求共 810 次。门槛 2%、正文增量预算 512 字节、分摊费 0。60 次因训练时间太短保留原版，其余 750 次因逐组收益不足保留。**规则在看到历史数据后制定**，分组是对既有记录的离线重放，缺乏新设备或新种子的前瞻验证，不作显著性或通用性能承诺。

[复验程序](replay.py)通过真实 stdio 调用 810 次向量和 20 次标量请求，使用独立整数公式复算。另测 11 次 MCP 和 42 次二进制无效输入，直接以固定合成帧核对 10 次可选正控和 8 次门槛与退回条件，包括训练选中两组、留出最后一组失败、四组仍符合时拒绝改选。正控只测试规则。两次 macOS 构建复验得到相同[结果](results.json)。独立 V8 解释同一原文产生的 830 对输入及回执摘要与本机完全一致。

## 构建和信任边界

[引导脚本](build.py)从 Hepta 的十一模块重建流程取汇编器、对象写出器及平台选择器，固定源码摘要，复用小型解释器并补齐单个 buffer.fill_range 操作。三个 HIA 模块直接形成 Linux ELF 和 macOS Mach-O。也可将已核对的 seed.py、assembler.inc、writer.inc、driver.inc 放在一个目录，通过 build.py MODULE_DIR NEW_DIR --split 重建。两条路径均在本次实测中通过。没有为选择器生成 C 或 Rust 逻辑。

Linux 镜像中的正文与 ELF 对象逐字相同。macOS 版本的 701 处 Linux 失败序列替换为相应的 BRK，其他字节不变。[Apple 入口](apple.py)把这一份私有 Mach-O 的正文原样绑定至[三缓冲调用方](caller.c)，读回最终链接的 69,920 字节并核对。只支持固定无外部重定位的对象。计时身份、源程序与指令检查来自先前经过摘要核对的记录，本工具未重跑 Lean、Z3 或机器性能测试。原始帧的校验位是受信导入器传递的声明，独立二进制接口只用于验证规则，不能把自填的计时或标志当成采纳依据。

两种帧均为小端字，返回前 256 字节的结构化回执与计划正文，错误退出 75 且无输出。MCP 发送的二进制帧上限为 4 KiB，输出区至少 1 KiB。选择器子进程的墙钟上限为 8 秒。macOS CPU 上限为 5 秒。Linux 外层 CPU 限额为 20 秒，允许 HIA 启动入口设置自身限额。仅 x86-64 主机的 QEMU 需要 256 MiB 临时文件上限用于代码缓存，原生路径保留零文件上限。输出包含计划，调用者仍需核对实际目标发码和应用调用约定。所有证据都针对已绑定的五组固定整数函数。
