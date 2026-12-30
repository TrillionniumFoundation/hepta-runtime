# 用同一份 HIA v1 或 v2 源码生成四种 ARM64 对象

这是一个离线实验。只解释两份固定的 HIA 工具，用户原文作为数据送入前端。
选择目标和符号后，标准输出仅含一个可重定位对象。失败返回 2 并在标准错误中给出阶段，
不会自动换平台或另找后端。未注册 MCP 路由，也不链接、加载或运行输出。

## 复验

在 hepta-runtime 根目录运行。将 H 设为 Hepta 检出目录，固定版本为
`dce6ad09d80f1770a1151fac375a0557c23afaac`。使用带 BigInt 的 Node.js 22 或更新版本，
无需 npm 安装。两个清单按文件长度、Git blob ID 和 SHA-256 核对实际输入。
所有工具脚本和两个检出目录都属于受信输入。

```sh
set -eu
H=/path/to/Hepta
D=experiments/hia_portable_multitarget
W=$(mktemp -d)
node "$D/run.mjs" "$H" test > "$W/replay.json"
cmp "$W/replay.json" "$D/results.json"
for target in aarch64-unknown-linux-gnu aarch64-linux-android arm64-apple-macos13 arm64-apple-ios16.0
do
  node "$D/run.mjs" "$H" assemble "$target" combine < "$D/combine.hia" > "$W/$target.o"
done
cmp "$W/aarch64-unknown-linux-gnu.o" "$W/aarch64-linux-android.o"
```

示例对应 `uint32_t combine(uint32_t left, uint32_t right)`，返回
`(left * 65537 + right) mod 2^32`。改变乘数即可重新生成，不依赖预置对象。
Linux 与 Android 在这个无外调的叶函数子集内生成相同 ELF，单靠文件内容无法区分
二者的请求。macOS 13 与 iOS 16 真机目标生成带不同平台字段的 Mach-O，
外部符号为 `_combine`。没有模拟器目标。

## 发码路径

1. `hia_arm64_portable/portable.mjs` 解释 Hepta 的 `assembly_core_frontend.hepta`。
   参数是原始 ASCII 源码，输出是原始 Core。完整保留无符号 64 位常量的十进制拼写。
2. `profile.mjs` 复用 `hia_portable_scalars` 的接口检查，要求指定符号与单函数
   名及其可选显式导出一致。检查完成后不重写 Core。
3. `join.mjs` 在内存中对四个固定 HIA 模块应用 Hepta 的 `scalar.patch`，
   并按 `join.awk` 规则与 `entry.hepta.inc` 合并。逐段核对摘要。
   144 个函数的 HIA 命令为 601417 字节，SHA-256 为
   `24c48bdc35e8ce45f2cb523876dc2e693ed800171a27ee44a46b2c12c0239523`。
4. 前置八字节显式目标行后，由这个原始 HIA 命令完成 Core 接纳、标量降低、
   指令编码和对象封装。`command.mjs` 为固定工具补充布尔返回和受限的即时只读借用。
   仅入口中连续的借用、一次调用及结束可用，调用参数在运行时检查缓冲区重叠。
   `derive.mjs` 复建并逐字符比对解释器和接口检查源码。运行中不求值动态 JS 源码。
5. `assemble.mjs` 回读对象头、平台、代码范围和单个导出符号。
   测试专用的独立对象模型仅在 `test` 入口使用，不参与 `assemble`。

仅支持 Core v8 的无效果单块纯标量函数，0 至 6 个参数，单一 u8、u32 或 u64 返回，
常量与回绕加、减、乘，最多 64 个操作。禁止保留入口名。源码最多 8192 字节，
Core 最多 16384 字节，前端限 300 万解释步，命令限 2400 万步，输出和工作区各
1 MiB，最终对象限 4096 字节。还须通过真实 HIA 的类型、命名与指令限制。
这些是上界，不能据此推断任意组合都可接受。无分支循环、指针、借用参数或外部调用。
该解释器仅适用于这里审阅并固定的工具，不作为任意程序的验证器。

## 证据范围

- `results.json` 由 V8 中的纯 JS 核心和上述 HIA 源码产生。20 个函数各用 v1、v2
  两种原文，四目标共 160 个对象。每组两种拼写的 Core 逐字节相等，正文与相邻
  `model.mjs` 的独立 A64 指令模型逐字节相等，完整对象与独立 ELF 或 Mach-O 构造比较。
  另有 14 项拒绝检查，其中 2 项用固定样例的真实对象检查平台或符号绑定。
  独立的边界检查额外验证单字符符号 `z`、64 操作的 v2 macOS 对象，并确认第 65 个操作被拒绝。
- 其中 11 个函数复用 Hepta 的标量验收工作负载，88 次输出还逐项匹配
  `hia_arm64_scalar_command/result.json` 记录的原生 Linux x86-64 命令对象 SHA-256。
  这对应 44 项历史目标记录。历史输入是 Core，当前输入是等价的 HIA 原文。
  另 9 个函数沿用 `hia_portable_scalars/replay.mjs` 的样本与两种拼写。
- 结果只描述对象生成与读回。没有测量设备运行、SDK 链接、签名或吞吐，
  也不证明任意新函数的语义、完整 ABI 兼容性、端到端安全性或跨设备调度。
