# Apple 三种目标的函数体与本机调用

本轮用 HIA 工具产生 36 个 Mach-O 可重定位对象。用 SDK 27.3 将它们链接到 8 份测试程序，从每个可执行文件的符号地址回读全部函数正文，再在 macOS ARM64 上运行其中四个程序。具体宿主和摘要见 [observations.jsonl](observations.jsonl)。

| 目标 | 计划 | 比对正文 | 实际调用 |
| --- | --- | ---: | ---: |
| macOS 13+ ARM64 | 三个函数的显式和共享计划 | 6 | 393,216 |
| macOS 13+ ARM64 | 五个函数的两种路径 | 10 | 655,360 |
| iOS 16+ ARM64 | 五个函数的两种路径 | 10 | 0 |
| iOS 16+ 模拟器 ARM64 | 五个函数的两种路径 | 10 | 0 |

手机和模拟器仅做链接检查。没有启动应用、安装模拟器或触发设备签名流程。操作系统与 SDK 版本可能改变最终可执行文件的整体散列，核对依据为平台、符号位置、HIA 函数体和返回值。调用使用本地编译器生成的固定 C++ 测试入口。编译器不参与 HIA 函数体生成。

## 复验

需要 Node 22、Apple Silicon、完整 Xcode 和 Python 3.9 或更新版本。H 指向 [Hepta 固定提交](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。在 Runtime 工作树执行。

~~~bash
set -euo pipefail
D=experiments/hia_apple_linkage
node "$D/inputs.mjs" "$H" | python3 -IB "$D/check.py"
~~~

首次运行用独立 V8 环境产生测试输入，送给 Mac 测试程序。随后用独立 Linux Node 脚本按原件再次生成同一 34,855 字节输入，SHA-256 为 `b8abdd26a19d67a249cd73728ad1d04bb1e1773067f2302f503a70c5c726539e`。脚本只对这批精确匹配的输入开放链接与执行。没有在 Git 中存储对象、链接程序或 SDK。
