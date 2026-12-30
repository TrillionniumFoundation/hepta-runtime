# 由 Agent 指定上下文的跨目标 HIA 发码

该独立 stdio 实验把 [HIA 跨目标程序](https://github.com/TrillionniumFoundation/Hepta/tree/deb6b0491cc2222bce280642362653c926cd33bd/experiments/hia_cross_native) 接入 Runtime 的 [本地桥](../hia_local_bridge)。[操作说明](USAGE.md) 含可执行示例。Agent 输入源码、目标、语义模式与最低收益。确定性汇编器生成对象，服务端核对离线证明与在线回执，客户端回读整件对象及代码区域。没有连接模型服务或生产 Runtime，不发起网络请求，不加载对象。

## 可以验证的范围

[计算记录](book.json) 包含 33 个函数和三个目标的 99 组比较。14 个来自已有 flow 样本，其中 4 个来自单独的 .hepta 文件。其余 19 个源自计划的 SSA 表达。v1 和 v2 精确字节都已登记。支持 Linux x86-64 SysV、Linux AArch64、Windows x64 三种寄存器后端。普通汇编还接受 Android ARM64、macOS ARM64 和 iOS ARM64。

| 目标 | flow 总代码字节 | 采用节省至少 1 字节的候选后 | 采用 / 保留 |
| --- | ---: | ---: | ---: |
| Linux x86-64 | 9,804 | 942 | 31 / 2 |
| Linux AArch64 | 6,552 | 1,484 | 31 / 2 |
| Windows x64 | 9,946 | 1,130 | 31 / 2 |

每个函数仅计一次。两种写法的复验不会重复计入收益。两个长计划含大量后续被覆盖的赋值，用于检查边界。即使验证等价，方案也会因代码更大而落选。该表没有速度结论。

- [proofbook.py](proofbook.py) 先取得规范 Core，要求无效果、明确参数和 u32 结果。对所有参数位向量比较 Core、独立寄存器计划语义、普通和寄存器机器码的返回值。每个目标的原始对象须吻合 Hepta 既有样本记录。两种拼写的实际发码逐字节对照。Linux 另校验原生 HIA 检查记录及对象副本。Windows 寄存器对象的展开、节和符号信息由独立的离线检查复核。
- [x86_model.py](x86_model.py) 和 [arm_model.py](arm_model.py) 模拟实际入口参数、指令、栈槽和控制流。flow_exchange 原程序按 n 的低五位循环交换，提案只比较奇偶性。模型在第 33 次访问前证明继续条件不可满足，超时或不能证明即失败。检查返回路径覆盖全部输入。对 Core 和三种普通机器码逐一把预期结果加一，132 个对照均能产生差异。首版 flow_difference 的错误提案也保留为拒绝对照。
- 在线阶段只匹配已经核验的精确来源和对象，不加载求解器。自动选码必须明确指定 text_bytes。未登记的 HIAREG01 方案保留能成功发码的原件，不能自行提供证明结论。失配的已知对象、缺失检查结果或调用错误直接拒绝，不发布候选。Replace 仅表示本次返回候选，不修改用户文件。运行中始终使用固定 HIA 命令。
- 证明范围是指令模型和调用约定假设下的特定返回值，依赖受信 Core 前端、对象读取器、求解器和模型。未证明所有汇编器、栈映射、调用环境、程序意图或无条件安全。普通缓冲区程序不享有以上 u32 计划的证明。

## 复建与重放

从 Runtime 的本目录执行。H 是对应的 Hepta 可信根目录，CROSS 为静态 hia-cross，Z 指安装 Z3 的可信 Python。常规安装只需要 GNU/Linux、Bash、Python 3.12、libseccomp.so.2、GNU patch、coreutils、tar 和 xz。宿主为 Linux x86-64，实测 4 KiB 页。离线实验还需要受信的 Hepta 工具和 Z3。

~~~bash
set -euo pipefail
umask 077
W=$(mktemp -d)
"$Z" -IB proofbook.py "$H" "$CROSS" | cmp - book.json
bash kit.sh "$H" ../hia_local_bridge "$CROSS" "$W/package"
tar xf "$W/package/hia-cross-mcp-linux-x86_64.tar.xz" -C "$W"
python3.12 -IBS verify.py "$H" "$W/hia-cross-mcp-linux-x86_64" | cmp - results.json
~~~

Z3 4.13.3、4.15.4 在两台 Linux x86-64 主机生成相同 [账本](book.json)。[MCP 回放](results.json) 读取 325 份对象和完整代码区域，共 650 页。原文与提案经 99 组自动选择、99 次显式输入计划和 99 次明确保留原件验收。另有 24 次六目标直接发码、4 次例子及选择边界、58 次教学查询和 18 次拒绝。

| 资料 | SHA-256 |
| --- | --- |
| hia-cross-mcp-linux-x86_64.tar.xz，247,272 字节 | 7bb6f857f28684d8394ae2cb4ae1f4ad4cd500ed98d7537c4830132ea6cd78a6 |
| SHA256SUMS | c100ebdc95acb372307da4b47e736e6cf00eae76cd9e91f166e31c6e1e4bb3ae |
| book.json | 625d218810ba852fd3f85c40a84252253ca7c5dbbe574333f1004452fe92eaf3 |
| results.json | e222ccb1731f20e8c05bc6e26d82b14203083fc4443db8d788e71cd13bed2336 |
