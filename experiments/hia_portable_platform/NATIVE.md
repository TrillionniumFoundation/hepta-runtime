# Linux ARM64 自编与跨代输入核对

从本目录 [V8 构建流程](README.md) 得到 g0。运行 [native.mjs](native.mjs) 需要 Linux ARM64 主机、Node 22、系统 /usr/bin/prlimit 和可执行的私有临时目录。H 指向 [Hepta bd83e57e](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)，当前目录为 Runtime 根。

~~~bash
set -euo pipefail
umask 077
D=experiments/hia_portable_platform
W=$(mktemp -d)
node "$D/native.mjs" "$H" --prepare | cmp - "$D/native-inputs.json"
node "$D/run.mjs" "$H" image >"$W/g0"
TMPDIR="$W" node "$D/native.mjs" "$H" "$W/g0" >"$W/actual.json"
cmp "$W/actual.json" "$D/native-expected.json"
~~~

[预期记录](native-expected.json)来自已知完整摘要与[固定的调度顺序](schedule.mjs)，不能当作本机验收收据。单独保留 actual.json 和运行日志。每代 transcript 均将每次成功发码的请求 SHA-256、对象 SHA-256 的小写十六进制文本交替拼接后再取 SHA-256。工具清单、拒绝和自编另作检查。

## 两组交叉对照

- 从固定的 Hepta 570 项清单选取 16 份原始输入，含任务、枚举、记录、Core、跨函数算术、v1 与 v2 文本等原件。对照清单每个对象的长度与完整摘要。编号从零开始，见 [probes.mjs](probes.mjs)。
- 新增七份三缓冲区函数，只计算输入字节数乘 k 加 17 后的低 32 位。七份源码摘要均不在上述清单中。--prepare 用 V8 分阶段解释原始 HIA 路由、汇编器、写出和平台模块，重新得到 [35 项预期](native-inputs.json)。HIA 中间正文必须为 160 字节，偏移 64 处必须是指定 MOVZ X9。逐个检查对象中只有一条对应指令，按同一目标清零其立即数字段后，七件对象的完整字节应当一致。这个约束检查受控变动的编码位置，尚未核对算术程序的执行结果。

每代在五个目标上重复上述 16 份原件与 k 为 29、67 的新输入。另在 g0 至 g4 各自加入 k 为 101、103、107、109、113 中的一份，共 23 种原文、115 个原文与目标组合、475 份对象，预计有 103 个不同的对象摘要。第 1 至 4 代分别对 90 份共同对象与第一代 g0 的输出做逐字节比较。每代还核对 targets 列表和两个自编拒绝，缺末尾换行和未知操作必须以 75 退出且没有输出。五代之间传递四次自编产物，合计 494 次调用。

## 边界

编译器的完整输入固定为 2,531,633 字节。g0 及接续四次自编的输出必须均为 3,145,728 字节，SHA-256 为 `7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584`。每次自编将上一代的标准输出逐字节核对后作为下一代文件，未替换成 g0。目录权限为 0700，镜像权限为 0500，每次启动前重读文件并验证完整摘要。程序信任本机系统、运行用户和私有临时目录。

每次工具进程的 CPU 上限为 20 秒，墙钟超时为 12 秒，地址空间 2 GiB，栈 8 MiB，常规文件写出和 core 文件上限为零，输入和标准输出各限制在 4 MiB 以内。限制仅针对子进程。不会启动改写过的镜像或任何生成的应用对象。跨代字节一致性不能证明所有输入语义或各目标的真机行为。
