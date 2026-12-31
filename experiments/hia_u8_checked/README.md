# 由 Agent 提案，逐次验证机器码

在 Linux 上运行本地 MCP 服务。Agent 读取语法，自行决定如何写候选，再用同一工具链检查原文和提案。每次选择都要重新生成物件并经过 Lean 4.19.0 核验。MCP 只返回字节与证据，无法装载、运行或远程部署提案。

## 快速开始

在 Runtime 根目录先按[工具链构建说明](../hia_u8_agent/)生成 `$W/tools`。只需要其中从最后一代导出的八个文件。另由宿主准备可信的 Lean 4.19.0 与标准库，把可执行文件的绝对路径赋给 L。Lean 路径由启动命令固定，Agent 请求无法选择。

```sh
set -euo pipefail
umask 077
D=experiments/hia_u8_checked
python3 -ISB "$D/history.py" | cmp - "$D/timing.json"
python3 -ISB "$D/install.py" "$W/tools" "$W/checked" | cmp - "$D/kit.json"
python3 -ISB "$D/verify.py" "$W/checked" "$L" | cmp - "$D/results.json"
python3 -ISB "$W/checked/server.py" "$L"
```

用最后一条命令配置 MCP stdio。宿主可以是 Linux ARM64，或已安装 qemu-user 的 Linux x86-64。私有目录内的文件应保持只读。宿主需要给验证留出时间和内存，单次调用 Lean 的超时为 90 秒。临时目录需允许执行受信任的 HIA 工具。

## 改写 HIA 原文

1. `hia_u8_guide` 返回单块算术的语法、原文示例、候选示例、平台和限制。程序可以重新编写。只允许一个 u8 输入、一个 u8 输出、至多 32 条 SSA 定义、常量和回绕加减乘。
2. `hia_u8_assemble` 接受 `source` 与 `target`。用 HIA 转 Core、接纳、规范化、重读、发码，核对解出的槽、返回值与全部 256 项结果，返回 `context`。第一次可以直接提交 guide 的 `example`。
3. `hia_u8_compare` 另收上下文、`candidate`、`objective` 和以字节计的 `minimumSaving`。第一次可以使用 guide 的 `proposal`。返回节省字节数、首个差异、计时匹配和 `decision`。预览时只能读原件。
4. `hia_u8_select` 在相同参数上附加该 `decision`。重新汇编、复查上下文和选择条件。采用候选时 Lean 核对双方实际指令与替换定理。保留原件时只证明原件的语义。两种情况均需核验选择回执。若证明工具缺失、超时或检查不符，服务拒绝本次选择，并清空读回状态。调用方应始终保存旧版本。
5. `hia_u8_read` 接受最新代次、对象摘要、区域 `object` 或 `text` 和偏移。正式选择的回执位于 `verification`。预览和首次组装均未进行 Lean 核验。每次构建尝试都会使前次读回代次失效。

## 显式寄存器计划

针对 Linux、Android、Windows、macOS 和 iOS 的 ARM64 目标，可以把第三和第四步换为 `hia_u8_leaf_compare` 和 `hia_u8_leaf_select`。把 guide 的 `leaf.proposal` 与原件、目标和上下文一起提交。使用 `shape`、`multiplier` 和 `offset` 代替第二份源码。仿射模式计算 (multiplier × x + offset) mod 256。平方模式计算 (x² + offset) mod 256，乘数必须为零。目标限正文或整个对象的字节数。发码过程由 [HIA 自身](../hia_u8_leaf/leaf.hepta) 完成。

[无栈候选证明](../hia_u8_leaf_proofs/) 核对正常返回、栈及内存不受影响和计算结果。Apple 调用方应将 u8 实参零扩展到 W0，保证的是 W0 一致。Linux、[Android 和 Windows](../hia_u8_leaf_cross_proofs/) 可以接收 X0 的任意高位，恒等函数多用一条掩码指令，比较全部 X0。缺少该约定时不能直接借用 Apple 的单指令实现。

两种请求都由 [HIA 选择器](../hia_u8_policy/) 读取原件和候选的全部字节结果表、尺寸及适用的计时记录。独立对照不一致时终止本次请求。每次比较和选择均提供 `nativePolicy`，附 HIA 命令、请求摘要及结果。正式选择会用 [Lean](../hia_u8_policy_proofs/) 对这次请求的两个返回字做内核核验，并绑定到 `verification.policy`。证明拒绝决定符合规则不等于允许替换。尺寸缩小不能单独作为提速证据。

## x86-64 的直接发码

第八个工具 `hia_u8_x64_emit` 接收 guide 的 `x64.proposal`。允许修改原文、目标、形状、乘数和偏移。x86-64 Linux 与 Windows 共用 [HIA 发码器](../hia_u8_x64_leaf/) 和 [Lean 验证器](../hia_u8_x64_proofs/)。要求方案与原文在 256 个输入上完全一致并通过证明。用 `hia_u8_read` 取回正式对象或正文。此处的 ARM64 参考构建仅校验源文与 Core，未对两种架构比较尺寸。x86-64 函数自身分配零栈字节，RET 读取调用者的 8 字节返回槽。

## 实际回放

[独立客户端](verify.py) 通过实际进程核对 [246 条回复](results.json)，另有缺少 Lean 时的 10 条回复。共 29 次有效选择，23 次采用、6 次保留。其中 19 次为显式无栈方案，包括 17 次成功与两次保留。另有 6 次 x86-64 直接发码与读回。测试还包括新的 13x + 231 和 x² + 9 提案，不只重放示例。

## 按目标选择

| 目标 | 输入给证书的指令 | 三倍函数原件与候选的正文字节 |
|---|---|---:|
| aarch64-unknown-linux-gnu | [Linux ELF](../hia_u8_certify/) 中的实际正文 | 92 → 72 |
| aarch64-linux-android | [Android ELF](../hia_u8_portable/) 的实际正文，逐字等于用于帧证明的 Mach-O 正文 | 96 → 76 |
| aarch64-pc-windows-msvc | 核对 COFF 后提取的 [Windows 正文](../hia_u8_windows_proofs/) | 100 → 80 |
| arm64-apple-macos13 | [macOS Mach-O](../hia_u8_apple_proofs/) 中的实际正文 | 96 → 76 |
| arm64-apple-ios16.0 | iOS 设备 Mach-O 中的实际正文 | 96 → 76 |

普通源文改写路径中，Android 的 `verification.target` 对应请求的 ELF。内层 `proof.target` 标明用于证明相同指令序列的 macOS 对象。内层摘要对应证明材料，外层 `objects` 绑定实际交付文件。Windows 的内层 `digestArea` 是正文。选择 Android 或 Windows 叶函数时，内层直接核验目标基线和候选，包含完整对象摘要。平台差异还涉及 SDK、链接、加载方式、签名和系统调用，均超出本单函数模型。

`textBytes` 和 `objectBytes` 分别按正文与容器大小选优。`textBytesWithM5` 另要求匹配[已有的 Apple M5 数据](../hia_u8_timing/)，并在两阶段、两种调用方式下相对原 HIA 全部过线。绑定原文、Core、规范化原文、Linux 与 macOS 对象双方的摘要。即使只改注释而机器码相同，旧计时也不沿用。未知设备或缺测候选保留原件。三倍函数和平方在原文改写中通过该规则，恒等函数未通过。这三项均未通过同时快于优化 Rust 和 C++ 的门槛。

## 信任边界

[指令模型](../hia_u8_proofs/)针对这几组机器字与独立、对齐且有效的栈。ARM64 的栈版基线在 Windows 需要 4112 字节，其余目标需要 4096 字节。证明覆盖正常返回和帧相关条件，依赖给定的字节提取、源码到计划映射、调用约定、指令语义和可信验证器。操作系统、加载器、异常、并发、真实硬件、运行时间和源程序是否表达了使用者意图仍需独立验证。所有摘要用于绑定内容，不能代替发行签名。
