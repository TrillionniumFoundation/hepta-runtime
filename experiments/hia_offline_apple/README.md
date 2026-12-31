# 用 Apple 工具链验收离线 HIA 对象

从 [七目标离线包](../hia_flag_package/) 生成 [多设备清单](../hia_offline_targets/) 中的 macOS 与 iOS 链接输入。再用同一份条件计划、单独扩展的 HIA 汇编器生成 iOS Simulator 对象。只接收已绑定的五个纯 u32 函数，运行时没有指定外来计划、对象、可执行文件或设备的参数。

## 重放

在本版 hepta-runtime 根目录运行，`H` 指向保持 LF 的 [Hepta 源码](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。使用 Node.js 22 或更新版本。已有固定包时可省略构建步骤。

```sh
set -eu
W=$(mktemp -d)
D=experiments/hia_offline_apple
node experiments/hia_flag_package/build.mjs "$H" "$W/pkg" > "$W/build.json"
cmp experiments/hia_flag_package/receipt.json "$W/build.json"
node "$D/run.mjs" "$W/pkg" objects > "$W/objects.json"
cmp "$D/objects.json" "$W/objects.json"
node "$D/run.mjs" "$W/pkg" host > "$W/host.json"
cat "$W/host.json"
```

- `objects` 只需本地源码和离线包。确认 HIA 工具原文、工具 Core、原始计划、两个版本的接收清单和完整对象摘要。还会核对 [iOS 布局检查器](../hia_ios_simulator/mach.mjs) 的读回。复验时逐字节比较 [objects.json](objects.json)。
- `link` 与 `host` 需要 Apple Silicon、原生 arm64 Node、当前选定的完整 Xcode，以及 macOS、iPhoneOS、iPhoneSimulator 三个 SDK。两者都先执行 `objects` 再链接。只想验证链接时用 `link` 替代最后一个命令中的 `host`。临时目录在结束时清除。
- `host` 仅执行已验证的 macOS 调用者，预期输出 `cases=65536 calls=327680 checksum=c6a18805`。示例 [host.json](host.json) 记录一次实测。不同 Xcode、SDK 或链接器可以生成不同的可执行文件摘要，判断依据是各个符号处完整机器码、平台、最低系统版本、SDK 字段及调用结果。

## 原文、计划与对象

[发码入口](emit.mjs) 先校验离线包，再从包内本地 Agent 获取已检查的条件计划和对象。对每个函数分别以 v1、v2 请求 macOS、iOS 两个目标，序列化后重新按原始请求接收。20 份包件中每对拼写都必须有不同的源码摘要、同一个 Core 和完全相同的对象字节。链接使用 v2 包件及其 C 声明。

[模拟器补丁](sim.patch) 施加于已合并 [flags 扩展](../hia_arm64_flags/) 的 HIA 原文。新增目标串为 `arm64-apple-ios16.0-simulator` 后跟 LF。入口已有 36 字节总长度下限，四次八字节读取覆盖 30 字节目标串。内部选择值 5 和长度 30 共同编码为 1310。HIA 的 Mach-O 写出函数收到平台 7 和最低版本 16。每份模拟器对象与 iOS 设备对象只有零基偏移 192 的字节不同，设备平台值为 2。没有事后修改机器码或替换对象头。独立测试要求原五个 ARM64 目标的 25 份对象仍匹配原摘要、四个错误平台名称全部拒绝。扩展只存在于这个验收程序，原离线设备合同仍拒绝把模拟器作为 iPhone。

[链接脚本](link.mjs) 用 SDK 编译带平台断言和原始头声明的[固定调用者](../hia_platform_probe/probe.cpp)，函数正文来自 HIA。对每个 SDK，另两次尝试各换入另一 Apple 平台的一个已知对象，检查系统链接器的跨平台拒绝诊断，绝不执行混合输入。共六次错误链接。脚本依赖英文诊断 `building for ... but linking`，若链接器更换措辞，须核对实际原因。

[读回](inspect.mjs) 仅处理这里的薄 ARM64 Mach-O。要求 LC_BUILD_VERSION 唯一、最低系统版本匹配，机器正文所在的 __text 节无重定位，并逐个查找外部定义后比较完整指令。另有 30 次错误平台对照。保留链接器默认签名行为，存在签名时用系统 codesign 验证。没有使用开发者证书或描述文件。

## 已测范围

在 Apple Silicon、Node 25.9.0、Xcode 27.3 和三个 27.3 SDK 上，三份链接输出的 15 处正文全部一致，macOS 上五个函数各 65,536 次调用与 C++ 参考值相等。另在同一环境通过真实 Node 文件与标准输入输出重放 [hia_offline_targets](../hia_offline_targets/) 的四条命令。[stdio.json](stdio.json) 记录其 `result.json`、`batch.json`、`check.json` 和 `ios.json` 摘要。

iOS 设备目标为未签名的链接输出。模拟器 SDK 可链接，环境查询没有提供可用的 iOS 模拟器运行时。本次没有启动模拟器、安装应用、连接手机或执行 iOS 目标，两项执行记录均为 null。此处也没有证明任意新函数、启用外部调用的代码或通用程序可部署。
