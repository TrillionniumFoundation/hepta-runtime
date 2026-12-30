# 单次把前端的完整 Core 还原成 HIA

[分组基线](../hia_portable_bootstrap)的 HIA 前端 h201 输出 565,947 字节 Core。该版本 h202 逐个函数组进行回译。本实验把全部真实字节一次交给原始 h202，继续使用原有 HIA 汇编器、对象写入器和目标模块。只处理前端自身这个固定样例，使用离线测试预算。

## 内存与解释边界

[专用解释器](renderer.mjs)依赖[共享解释器](../hia_arm64_portable/portable.mjs)对已核对的 assembly_renderer.hepta 原文做语法、操作、类型与控制流检查。然后用[结构模型](../hia_portable_bootstrap/core.mjs)和连续的块内变量槽解释这 40 个函数。其他工具仍由共享解释器执行。

- 只处理这份工具实际使用的 23 种操作。整数用 BigInt，算术按 64 位截断，窄化按目标位宽，检查移位量与字节读写范围。块参数在两组槽之间搬移，调用最多 64 层，每个基本块最多 64 个槽。不生成 JavaScript 源码。
- 按进入基本块和每条操作各一步计数。专用版本在块入口预扣整块开销，余额不足会直接抛错，无中途结果返回。旧版解释器的逐步扣费规则未改。这里不比较耗尽时的部分副作用或同时出错时的优先级。
- 仅专用解释器把离线预算上限定为 600,000,000 步。1 亿步不足以回译整份 Core，提交 600,000,001 也会拒绝。正式入口和共享引擎的限额均未改。输出与工作区各 8 MiB，JSON 节点上限 131,072，深度上限 128。

## 对照

[复验程序](verify.mjs)先用 h201 从自身真实原文取得完整 Core，和独立构造的紧凑表示逐字节核对。没有将 u64 经 JavaScript Number 重新编码。单次 h202 直接接收真实输出，耗费 514,038,834 步。返回值为 225,810，输出逐字节等于原文件。此处不分组、不拼接，也不改 h202 原文。

| 小型对照 | 状态或长度 | 步数 |
|---|---:|---:|
| 入口函数 | 9,393 | 21,180,584 |
| 最后一个函数 | 15,231 | 37,236,771 |
| 截断 JSON | 0xffffffff | 6,584,390 |
| 错误根类型 | 0xfffffffb | 5,063 |
| 重复键 | 0xfffffffc | 6,574 |

以上五次测试逐项比较专用解释器与原共享解释器的状态、步数、整个 2 MiB 输出和 2 MiB 工作区，同时核对输入及初始状态没有改变。完整 Core 在旧单次限额内无法完成，采用原文逐字节相等和此前分组结果作独立参照。整件工作区未与旧版逐字节对照。没有对所有 HIA 指令作等价性证明。

随后将完整回译输出交给[原有发码路径](../hia_portable_bootstrap/targets.mjs)，检查 Linux、Android、macOS、iOS、Windows 的 AArch64 对象摘要及格式。对象未执行。各目标仍需独立的链接和设备运行验收。宿主 JavaScript 负责解释工具、装载数据、转交缓冲区和验证结果。

## 复跑

在 Runtime 根目录运行。H 是 [Hepta 固定检出](https://github.com/TrillionniumFoundation/Hepta/tree/dce6ad09d80f1770a1151fac375a0557c23afaac)，依赖 hia_portable_bootstrap 清单与脚本，无需安装第三方包。完整测试含多次较长的解释执行。

```sh
set -eo pipefail
D=experiments/hia_portable_full_core
node "$D/run.mjs" "$H" | cmp - "$D/results.json"
```

[结果](results.json)来自 V8 中的内存测试。尚未启动 Node 的文件读取入口。
