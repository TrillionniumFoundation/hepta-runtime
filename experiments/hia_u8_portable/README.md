# Android 和 Windows 的单字节算术核对

同一份 [HIA v2 样本](../hia_u8_machine/examples.py) 经最后一代平台汇编器生成 Android 的 ELF 与 Windows 的 ARM64 COFF。[存档](fixtures.json) 含每个目标的 45 个输出。[核验脚本](test.py) 从源计划重新计算全部输入，与 Linux ELF 解码结果逐一比较，再把两种目标的算术正文和各自的容器绑定到同一份 Linux 输出。[Apple 的检查](../hia_u8_apple/)单列。

| 每个目标 | 通过 | 不符合该规格 |
|---|---:|---:|
| 单个字节参数、字节结果、0 到 32 条定义 | 41 个程序，10,496 个结果 | 4 个相邻程序 |
| 平台、原程序与内容的对应关系 | 41 份目标对象 | 41 次平台不符、1,640 次对象配错、205 次单字节改动 |

[检查器](formats.py) 只对比数据。Android 使用 4096 字节帧，成对保存 FP 与 LR，核对 ELF 的节、符号大小和对齐。Windows 先保存 FP 和 LR，再分配并触及 4096 字节局部帧，一共需要 4112 字节。检查包括三个节、两条重定位、符号和展开记录的精确字节。展开记录的实际异常语义未验证。

## 复验

在 Runtime 根目录运行。第二条要求已经按 [本地 Agent](../hia_u8_agent/) 的方式安装好 KIT，重新生成两个目标的全部 90 个对象并与原档逐字节比较。两条均不执行对象。

```sh
set -eo pipefail
D=experiments/hia_u8_portable
python3 -ISB "$D/test.py" | cmp - "$D/report.json"
python3 -ISB "$D/test.py" --kit "$KIT" | cmp - "$D/report.json"
```

[calls.py](calls.py) 仅接受固定目标标识。Linux ARM64 上用 `aarch64-unknown-linux-gnu`，Windows ARM64 开发环境用 `aarch64-pc-windows-msvc`。在各自的本机，它逐一链接 41 个程序，核对最终正文并调用每个函数的全部 256 个输入。Linux 上另可用 `aarch64-linux-android` 与 NDK r28c 交叉链接并读回指令。Android 链接模式不在手机上运行。调用器独立于 MCP，不能用于执行 Agent 上传的对象。

[Android API 35 的独立记录](../hia_android_probe/api35-observed.json)来自[固定 CI 运行](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/52891594665/job/163744662631)。该次使用 x86-64 模拟器，实际调用 327,680 次，校验值为 c6a18805。测试使用另一组五个标量例程，与本目录的 AArch64 字节算术对象分开计数。
