# 把 Agent 的新方案直接交给 HIA 验证

这是 [离线跨目标 MCP](../hia_cross_mcp) 的可选扩展。原有五个工具保留，新增 **hia_cross_verify_proposal**。它接受用户当前的 HIA 原文和 Agent 刚提出的 HIAREG01 文本。无需把函数加入预先批准的 33 份账本。用法和示例见 [USAGE.md](USAGE.md) 与 [example.json](example.json)。不改变生产 Runtime 或设备的安装。

## 决策方法

1. Agent 依据调用方约定、目标 ISA 和优化目标提交单个候选。它可查询指令、生成方案、读取源码与机器码的对应身份。只从普通 HIA 发码器中获取基线，绝不执行生成的应用对象。
2. [服务器扩展](server.patch)在固定命令上请求 flow 和 reg 两种发码，并用独立调用的 HIA 前端取得 Core。核对唯一导出函数、名称、参数个数和无效果 u32 签名。Linux x86-64、Linux AArch64 和 Windows x64 都要求目标专用 HIA 检查器返回完整回执和一致的对象副本。Windows 使用 [原生 COFF 检查器](https://github.com/TrillionniumFoundation/Hepta/tree/91abfa71d5a5046958fc09f796f351652b27d77e/experiments/hia_win64_checked_register)。
3. [单次证明](worker.py)在子进程中核对寄存器语义和候选机器码。使用符号参数比较 Core 与提案，以及普通机器码与提案。必须排除未覆盖的参数和每条返回路径上的差异。循环继续条件需要在超出访问限制前不可满足。接口、求证范围和资源上限见使用说明。版本号、原文、方案、Core、机器码、结构回执与提交给验证器的数据分别可追溯。最终决定只对本次请求有效。
4. 返回值不等时给出具体 u32 输入和两种结果。求解器不能确认时保留成功组装的基线。身份、语法或独立结构检查失败时可以整次拒绝。即使求证成功，也必须由调用方明确指定缩短代码且达到节省阈值才会采用。没有从代码长度推断速度。用户可以检查目标、决策、完整对象和代码段，并再次提案。

## 双主机复验

H 为 [Hepta 91abfa71](https://github.com/TrillionniumFoundation/Hepta/tree/91abfa71d5a5046958fc09f796f351652b27d77e)。B 为其中 [双重建包](https://github.com/TrillionniumFoundation/Hepta/tree/91abfa71d5a5046958fc09f796f351652b27d77e/experiments/hia_dual_rebuild) 的解压目录。R 是含本实验的 Runtime 根目录，Z 是含 Z3 的可信 Python 解释器。构建需要 Python 3.12、GNU/Linux、Bash、patch、coreutils、tar、xz、libseccomp.so.2。Z3 和测试源码不进入安装包。下列复验通过 stdio 接口执行。

~~~bash
set -euo pipefail
umask 077
W=$(mktemp -d)
D="$R/experiments/hia_live_mcp"
bash "$D/kit.sh" "$H" "$R" "$B" "$W/dist"
tar xf "$W/dist/hia-live-mcp-linux-x86_64.tar.xz" -C "$W"
"$Z" -IBS "$D/verify.py" "$H" "$W/hia-live-mcp-linux-x86_64" | cmp - "$D/results.json"
~~~

[测试](verify.py)使用了 Z3 4.13.3 和 4.15.4。[结果](results.json)在两台 Linux x86-64 主机一致。按请求计数，139 次成功产生对象，逐页回读对象和代码共 278 页，另 11 次拒绝。成功返回中 124 次采用、9 次低于阈值、3 次明确保留、3 次收到差异反例后保留。验证器的可满足模型可能不同，逐例按原表达式独立复核反例，摘要仅包含确定的输入和输出身份。

- 同一批 33 个函数、三个目标共 99 组。交替使用 v1 和 v2。所有现场验证与既有记录的原件、候选、代码长度及 Linux 回执吻合，93 组缩短代码。
- 对账本外 3a+b，用三个目标分别测显式保留、缩短阈值、初次采用、错误提案和修正重提。错误提案将最后一步改成减法。另将系数改为八个不同的 u32 值，在三个目标均得到缩短且通过验证的输出。这里的返回次数包含复测，不代表 124 个独立函数。
- 无效目标、非法参数、越界源码、不同签名、未定义寄存器和额外字段等场景须拒绝，另核对旧票据失效。在独立无 Z3 环境下用 example.json 实测得到 KeepBaseline 与 proof_unavailable。

| 文件 | SHA-256 |
| --- | --- |
| 归档 hia-live-mcp-linux-x86_64.tar.xz，266,404 字节 | aa1dfdd1c56e31b85242ba2b30b0e693a0658ab7e5d15a03d4a8eafb4ff2e629 |
| SHA256SUMS | a6993eef4a76654dd5a54860ffe32250ee1711ba86c25338d68b70e27d4ae100 |

这套验证依赖受信任的前端、两个机器码模型、对象读取器、求解器及 ABI 假设。逻辑条件限于模型下的返回值，尚未证明栈布局的实际可用性、所有指令语义、源程序意图、性能或并发安全。Z3 负责判定等价，当前没有对每个请求导出独立核对的内核证明项。
