# 面向六种目标的 HIA Agent 提案验证

在[原有本地 MCP](../hia_live_mcp) 的基础上扩展现场验证接口。目标由调用方明确指定，支持 x86-64 Linux、ARM64 Linux、ARM64 Android、ARM64 macOS、ARM64 iOS 和 x64 Windows。服务仍在 Linux x86-64 进程中运行。模型给出显式寄存器方案，HIA 工具发码，独立验证进程给出返回值证明或反例。默认不执行候选，不安装应用，也不代替调用方部署。[使用与参数](USAGE.md)。

## 绑定到发码产物

普通 HIA 源码由 hia-cross 的 flow 通道为所选目标汇编。原有三目标的提案通道保留。新的三目标走 [mobile-reg](https://github.com/TrillionniumFoundation/Hepta/tree/891501727ef14ef58741f7405239f96f0f224c88/experiments/hia_mobile_register)，是用 HIA 写的独立可执行文件。

- 额外目标先用同一份提案得到 Linux AArch64 参考对象和所选平台的真实对象。保留两套发码器、输入、提案、产物及本地检查回执的摘要。读取实际代码段，核对长度与字节，并用 HIA 原生检查器核对参考 ELF。
- 在[验证进程](worker.patch)里解析参考 ELF，核查纯叶函数的寄存器、条件和返回序列。Android 必须与参考 ELF 完全相同。Apple 平台根据函数名、正文和目标版本独立重算带下划线符号的完整 Mach-O，对整个对象进行比较。通过后才用 AArch64 指令模型对照 Core、原始机器码和显式提案。
- 限定单个导出、无副作用、1 到 6 个 u32 参数、单个 u32 返回值。求解器不确定或不可用则保留原件。输入、结构、身份错误可整次拒绝。代码段变短且满足请求阈值才允许替换。上下文、ISA 和取舍由 Agent 决定。只认证本次证据范围内的返回值，不认证速度、所有机器状态或系统安全。

## 运行结果

[公开 stdio 接口测试](verify.py)中 33 组已有方案在六目标共 198 次，186 次选择更短的候选。新 `3a+b` 例在 x86-64 Linux 从 95 减至 9 字节，在三个额外 ARM64 目标从 68 减至 24 字节。每个目标都完成一次错误返回值反例、修正和重新验证。另有 48 次新常量提案。共 247 次选择更短代码、18 次未达到阈值、6 次按请求保留原件、6 次因返回值不同保留原件，共回读 554 页。另有 11 次输入拒绝和 3 次离线接口范围拒绝。[结果](results.json)的绑定摘要按固定顺序覆盖每次成功请求的源码、回执、求证输入、提案、选中对象和正文。

[无求解器测试](keep.py)使用独立的空 Python 环境。六目标均返回 `proof_unavailable` 并保留与原始对象相同的每一个字节，见[对照](kept.json)。服务和已固定的工具目录应处于同一可信本机环境。没有把 Z3、Python、CPU、系统、传输层或版本固定机制纳入机器检查证明。没有在手机上启动服务或执行这些提案。

## 构建与复验

准备含上面 mobile-reg 实验的 Hepta 源码树 H、含本目录的 Runtime 源码树 R、由 [hia_live_mcp](../hia_live_mcp) 的 kit.sh 构建并解包的目录 L、可信 HIA 种子 SEED 和带 z3-solver 4.15.4 的解释器 Z。使用 Linux x86-64、Python 3.12、Bash、GNU patch、tar、xz、libseccomp.so.2。下列目录使用绝对路径。

~~~bash
set -euo pipefail
umask 077
D="$R/experiments/hia_six_live"
A="$H/experiments/hia_mobile_register"
W=$(mktemp -d)
bash "$A/build.sh" "$SEED" "$W/mobile"
bash "$D/kit.sh" "$L" "$W/mobile/mobile-reg" "$A/mobile_check.py" "$W/dist"
tar -xJf "$W/dist/hia-six-live-linux-x86_64.tar.xz" -C "$W"
K="$W/hia-six-live-linux-x86_64"
"$Z" -IBS "$D/verify.py" "$H" "$K" | cmp - "$D/results.json"
python3.12 -IB -m venv --without-pip "$W/empty"
"$W/empty/bin/python" -IB "$D/keep.py" "$K" | cmp - "$D/kept.json"
~~~

本机两次独立目录构建得到同一个包，SHA-256 为 `c3b1a89ff762676aa32ffc43db55eec7080c4c5492ebe8f00c80f76fa94e97be`。第二次从解包结果复验两套报告，均与初次的文件逐字节相同。

## 同一组 Agent 提案如何按上下文选择

[选择客户端](choose.py)按请求接收一份原文、一个目标、一项最小节省值和一至八份由 Agent 明示的方案。它先从工具取得原件，逐一请求现场验证，只在基线字节一致且已验证的更短候选中择优。等长时保留 Agent 的输入顺序。每次装配都会作废上一代读票，因此它在下一次请求前就回读对象。语法或结构请求错误会终止整批，不输出部分结果。等价性反例记录在逐项回执中，证明不可用则保留原件。

[样例](choices.json)计算模 2³² 的 `3a+b`。第一个候选把加法换成减法，第二个用加法组合，第三个用立即数乘法再相加。第一个被六个目标的验证器排除。两个 x86-64 目标选择连续加法，95 字节降为 9 字节，立即数乘法需要 11 字节。四个 ARM64 目标选择立即数乘法，68 字节降为 20 字节，连续加法需要 24 字节。相同的源码和提案产生不同机器方案。选择只比较代码长度，不用长度预测延迟。

[顺序和回退测试](trials.py)还验证了把三个提案反序、高阈值保留原件，以及等长的两段不同指令按输入顺序选择。见[六目标结果](choices_report.json)。需使用可信工具包，不将模型输入当作安装路径。

~~~bash
"$Z" -IBS "$D/choose.py" "$K" < "$D/choices.json"
"$Z" -IBS "$D/choose.py" "$K" --object < "$D/choices.json" > "$W/chosen.o"
"$Z" -IBS "$D/trials.py" "$K" | cmp - "$D/choices_report.json"
~~~
