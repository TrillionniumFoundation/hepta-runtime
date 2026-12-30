# 受限 HIA 控制流的双后端对象复建

同一份普通 HIA v1 或 v2 原文可生成 Windows x64、Windows ARM64、Linux x64、
Linux ARM64、Android ARM64、macOS ARM64 和 iOS ARM64 目标对象。
这是一个离线实验。前端、Core 接纳、机器码发射、重定位信息及对象容器都来自
Hepta 已有的 HIA 模块。JS 解释固定工具、传递缓冲区、限制接口和读回对象。
不运行用户函数，不更改 MCP 服务。

## 使用

在 hepta-runtime 根目录运行。示例用 Node.js 22 和只读 Hepta 源树
`dce6ad09d80f1770a1151fac375a0557c23afaac`。无需系统汇编器或旧的 HIA 编译器镜像。
用 `inputs.json` 和 `runtime.json` 逐文件核对 Git blob、字节数和 SHA-256。
解释器取自本仓 `hia_arm64_portable/portable.mjs`，Git blob 为
`7ef5c33f18ac5202ac8a770e1720b1464163bba3`。脚本和检出目录必须可信。

```sh
set -eu
H=/path/to/Hepta
D=experiments/hia_portable_flow_targets
W=$(mktemp -d)
S="$H/experiments/hia_portable_flow/loop.hepta"
node "$D/run.mjs" "$H" test >"$W/report.json"
cmp "$W/report.json" "$D/results.json"
node "$D/run.mjs" "$H" assemble flow x86_64-pc-windows-msvc flow_exchange <"$S" >"$W/x64.obj"
for t in aarch64-unknown-linux-gnu aarch64-linux-android arm64-apple-macos13 arm64-apple-ios16.0 aarch64-pc-windows-msvc
do
  node "$D/run.mjs" "$H" assemble typed "$t" flow_exchange <"$S" >"$W/$t.o"
done
```

示例函数的 C 接口为
`uint32_t flow_exchange(uint32_t a, uint32_t b, uint32_t n)`。
它循环交换前两个参数 `n & 31` 次并返回第一项。可改写函数或替换源码。
符号名、目标和后端均须显式给出。仅使用成功退出的二进制标准输出。
拒绝时返回 2，向标准错误写出阶段，不尝试其他目标或后端。

| 目标 | flow | typed | 对象格式 |
| --- | --- | --- | --- |
| x86_64-unknown-linux-gnu | 支持 | 拒绝 | ELF |
| x86_64-pc-windows-msvc | 支持 | 拒绝 | COFF |
| aarch64-unknown-linux-gnu | 支持 | 支持 | ELF |
| aarch64-linux-android | 支持 | 支持 | ELF |
| arm64-apple-macos13 | 支持 | 支持 | Mach-O |
| arm64-apple-ios16.0 | 支持 | 支持 | Mach-O 设备平台 |
| aarch64-pc-windows-msvc | 拒绝 | 支持 | COFF |

## 两种实现

- `flow` 复建六目标验收的原路径。在内存中应用已有的单字符名和入口偏移补丁，
  合并后的 portable flow 源码 SHA-256 为
  `867d778742a7520bd953ad5bcb62009aee3d7ede31e1595dee223aba777d1e90`。
  Windows x64 直接使用 `hia_win64_source/assemble.hepta`。其余五路使用合并的 HIA。
  两个入口内含 Core 接纳检查。这组样本的 Linux ARM64 和 Android 对象相同。
- `typed` 复建另一条五目标路径。HIA 的 `hia_arm64_targets/driver.hepta.inc`
  先读取完整目标行及原文，并返回选择器和字节偏移。前端产生的 Core 送入原
  `core_admission.hepta`，通过后由 `hia_arm64_typed_text/emit.hepta.inc`
  直接产生 Linux ARM64 ELF。Windows ARM64 由 `hia_windows_objects/windows.hepta.inc`
  转出 COFF，Android 和 Apple 使用同一个 HIA driver 的第二阶段。解释器将已核对的
  选择器写入私有工作区首字，其他位清零。拒绝由用户注入工作区、对象或工具。
  此路径改变了入口栈帧和返回序列。两种实现的机器码及栈需求可以不同。

## 范围与证据

仅接收单一显式导出、无效果、0 到 6 个 u32 参数和一个 u32 结果的基础 Core v8/v9
函数。支持布尔及整数选择、比较、按位运算、回绕加减乘、跳转和分支。
最多 16 个块、每块 12 个参数、128 个定义和 40 个边实参。源码上限 8192 字节，
Core 上限 32768 字节。前端限 600 万步，后端每阶段限 3600 万步，输出和工作区各
4 MiB。另有 HIA 自身结构和资源限制。只校验当前单函数布局，特别是 Windows
ARM64 的单页序言。不支持任意 Core、外调或缓冲区。允许循环，不保证终止。

- 五份源码各以两种拼写进入六路 flow 和五路 typed，共检查 110 次完整对象。
  每个函数均检查 Core 相同及每种后端和目标的两种拼写对象逐字节相同。
  固定的分支、循环、六参数、入口非首样例共 88 次还比对历史原生对象摘要，
  来自 Hepta 的 `hia_win64_source/results.json` 和 `hia_arm64_targets/cases.jsonl`。
  单字符名的新增算例没有借用历史结果。
- 读回单个导出、架构、代码区、Apple 平台和两种 COFF 的展开元数据与重定位。
  同一函数的 flow 四种 ARM64 正文逐字节相同。typed 消除已知单页序言和尾声差异
  后逐条比较其余指令。15 项拒绝检查包括错误选择、未绑定 SSA、不同 COFF
  架构及截断对象。可复验结果保存在 `results.json`。
- 这些检查在 V8 上运行。没有在本轮重链 PE、调用平台 SDK、运行目标程序或连接
  手机，没有重建整个操作系统命令镜像。结果只覆盖列出的函数与边界，不能据此推断
  新程序语义、任意 Windows 调用者或所有设备的兼容性。
