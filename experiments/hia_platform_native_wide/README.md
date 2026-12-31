# Linux ARM64 五代原生回放

[基准检出](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)中有 113 路原文列在 [deferred](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_deferred/matrix.jsonl)，另加入三缓冲区的 120 和 223。编号来自 [Hepta 五目标清单](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_runtime_targets/hepta.jsonl)，从零开始。[旧五代回放](../hia_portable_platform/NATIVE.md)每代覆盖其中 16 路，另测过清单外的整数变化。[V8 前端](../hia_portable_platform_frontend/README.md)则有 115 路全量逐项记录。此处对这 115 路做跨代的原生命令复验，并为汇编器的 11 个实际模块分别发码。

## 运行

在 Runtime 根使用 Node 22。H 为上述 Hepta 原文树，W 为私有且允许执行的临时目录。运行镜像需要 Linux ARM64 和系统 /usr/bin/prlimit。只有正式原生调用需要 ARM 主机。输入输出文件名不得复用。

~~~bash
set -euo pipefail
umask 077
D=experiments/hia_platform_native_wide
W=$(mktemp -d)
node "$D/run.mjs" "$H" --controls wide | cmp - "$D/controls.json"
node "$D/run.mjs" "$H" --plan wide | cmp - "$D/wide-expected.json"
node experiments/hia_portable_platform/run.mjs "$H" image >"$W/g0"
mode=wide
TMPDIR="$W" node "$D/run.mjs" "$H" "$W/g0" "$mode" "$W/$mode.jsonl" >"$W/actual.json"
cmp "$W/actual.json" "$D/$mode-expected.json"
node "$D/run.mjs" "$H" --verify "$mode" "$W/$mode.jsonl" | cmp - "$W/actual.json"
sha256sum "$W/g0" "$W/actual.json" "$W/$mode.jsonl"
~~~

选 all 时将 mode 改为 all，单次运行同时包含 wide 全部路径、其余 455 份固定 Hepta 原文以及 11 个模块。两种模式共享相同的编译器身份和检查方式。额外复验 55 份模块对象的 V8 收据可执行以下命令，耗时较长。

~~~bash
node "$D/run.mjs" "$H" --modules wide | cmp - "$D/modules.json"
~~~

## 验收量

下表是由[输入清单](plan.mjs)和已固定摘要推导的**预期**。原生结果需要保留实际运行的 JSONL 和 CI 状态。

| 每代 | wide | all |
|---|---:|---:|
| 清单路径 | 115 | 570 |
| 清单对象 | 575 | 2,850 |
| 另外独立发码的引导模块 | 11 | 11 |
| 两组合计不同源码摘要 | 123 | 576 |
| 两组合计不同对象摘要 | 600 | 2,820 |
| 含重复路径的对象 | 630 | 2,905 |

| 五代合计 | wide | all |
|---|---:|---:|
| 生成及检查对象 | 3,150 | 14,525 |
| 与 g0 输出逐字节比较 | 2,520 | 11,620 |
| Linux 模块正文与运行镜像比较 | 55 | 55 |
| 含 4 次自编、5 次列目标和 10 次拒绝的进程总数 | 3,169 | 14,544 |

- [原生命令](native.mjs)只接受 3,145,728 字节且完整 SHA-256 为 `7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584` 的 Linux ARM64 汇编器。每代把 2,531,633 字节十一段原文交给上一代，自编成功时把标准输出验证后装为下一代。每次启动前重读镜像。包括目标清单和缺末尾换行、未知操作的拒绝检查。只启动已核对的编译器，应用和模块的可重定位对象均作为数据。
- 同一份原文加一个目标名与 LF 构成一次请求。每个请求轮流交给五代，内存里只需保留当前请求的 g0 对象做逐字节比较。五个目标分别为 Linux、Android、macOS、iOS 设备和 Windows 的 ARM64 配置。115 路清单的对象摘要次序与 V8 报告一致。
- [独立回读](object.mjs)在核对整件长度和 SHA-256 后再解析 ELF、Mach-O 或 COFF 的正文、符号数量、名字、可见性与函数偏移。各目标的函数名与可见性集合必须一致。115 路和 570 路都只有 53 路含公开符号，共 79 个，其他函数保持局部。测试不为私有函数增加 ABI。跨系统字节按各自的目标参考核对，不要求不同平台的机器码相同。
- [模块参考](modules.json)由 V8 逐个运行原 HIA 路由、汇编器、写出器、目标选择器和转换器得到。新路径把这些模块的同一份实际输入单独交给每一代的原生命令。对 Linux 额外提取 .text，逐段与该代实际 ELF 的文件区间 [9056,3138788) 比较，合计 3,129,732 字节。启动区、864 字节衔接区及末尾填充由完整镜像比较覆盖。这里未尝试从五种对象链接出新的启动区。

## 范围和预算

旧回放脚本只读不超过 65,536 字节的固定测试源。真实汇编器的应用请求上限为 1 MiB，含目标行。wide 清单最大原文 143,935 字节，最长报文 143,961 字节。十一模块里最大原文 523,316 字节，最长报文 523,342 字节。自编大包另有 4 MiB 协议。每次原生子进程的 CPU 上限为 20 秒、墙钟 12 秒、地址空间 2 GiB、栈 8 MiB，常规文件与 core 写出上限为零，标准输出不超过 4 MiB。信任本机系统、运行账户及私有工作目录。

V8 中 22 和 150 两项曾需额外解释步预算，这个计数不约束原生 CPU。原生桥对 Core 在版本转换前准入一次。V8 版本后附加复核单独计数。V8 曾为版本工具做可逆命名适配，这里将真实模块文字直接送入原生工具。目标程序在不同操作系统上的调用约定、生命周期和实际行为仍需独立执行验证。

--plan 只校验输入及预期。--controls 使用 V8 运行四份原文，检查 20 件实际对象，另做 60 个内存拒绝，覆盖截断、重算摘要后仍非法的符号位型和错误的公开名。[日志核对](audit.mjs)会重读固定原文，重建各个报文、摘要及统计。日志没有签名，不能单凭 --verify 证明执行曾经发生。要独立核对原始对象字节，请在可信机器重新运行完整命令。
