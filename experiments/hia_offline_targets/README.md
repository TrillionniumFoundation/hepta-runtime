# 七目标离线对象分发验收

本实验让编写者从一份 HIA 源码生成一批按接收方区分的链接输入。接收方用独立保管的设备清单和同版离线包检查整批内容，并取出自己的对象和 C 声明。清单中的设备是本地示例。流程仅使用本地文件与标准输入输出，不发现设备，不建立连接，不运行生成物。

## 重放

使用 Node.js 22 或更新版本。在本版 hepta-runtime 根目录运行，`H` 指向保留 LF 的 [Hepta 源码](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。也可以直接复用已核对的 [hia_flag_package](../hia_flag_package/) 输出目录。运行本目录的程序时无需其他工作树。

```sh
set -eu
D="$PWD/experiments/hia_offline_targets"
W=$(mktemp -d)
node experiments/hia_flag_package/build.mjs "$H" "$W/pkg" > "$W/build.json"
cmp experiments/hia_flag_package/receipt.json "$W/build.json"
node "$D/run.mjs" "$W/pkg" test > "$W/result.json"
cmp "$D/results.json" "$W/result.json"
node "$D/run.mjs" "$W/pkg" prepare < "$D/devices.json" > "$W/batch.json"
node "$D/run.mjs" "$W/pkg" verify "$D/devices.json" < "$W/batch.json" > "$W/check.json"
cmp "$D/verified.json" "$W/check.json"
node "$D/run.mjs" "$W/pkg" pick "$D/devices.json" phoneB < "$W/batch.json" > "$W/ios.json"
```

`prepare` 先核对离线包的固定摘要和清单内各文件，再通过进程内 JSON-RPC 初始化 Agent、发现工具，依次调用 guide、suggest、select 和 emit。目标顺序按 [policy.mjs](policy.mjs) 确定，同目标仅请求一份对象。每个合格接收方有独立清单，含源码、Core、计划、声明、正文和完整对象的 SHA-256。返回的 `header` 是 C 头文本，`hex` 是小写十六进制对象。流程没有联网、安装、签名或链接步骤。

`verify` 与 `pick` 只读取包内固定数据，不导入包内程序。二者都根据本地提供的原始请求重新计算适配结论和期望清单，检查所有包件的接收方、顺序、声明、字节数、正文及整个文件的摘要。另读 ELF 和 COFF 的机器类型，或 Mach-O 的 CPU、对象类型、平台及最低版本。校验布局限定于这里的固定发码器。`pick` 接收设备 ID，拒绝不存在或未获选的 ID。示例中 phoneB 得到 368 字节的 iOS ARM64 对象，函数为 `flow_saturate`，正文为 12 字节。

## 输入与选择

修改 [devices.json](devices.json) 中的 `symbol`、`spelling`、`policy` 和 `devices`。符号限定为 `flow_mix`、`flow_exchange`、`flow_logic`、`flow_saturate` 或 `z`，拼写选择 `v1` 或 `v2`。Agent 从绑定的样本中取原文，按 `textBytes` 目标要求至少节约一字节。这里不接收外部机器码、程序路径、自定义计划或任意新函数。

| 目标 | 系统与架构 | ABI | 对象 | 环境 | 链接流程 | release |
|---|---|---|---|---|---|---|
| aarch64-unknown-linux-gnu | linux arm64 | aapcs64-gnu | ELF | native | gnu-link | null |
| aarch64-linux-android | android arm64 | arm64-v8a | ELF | device | ndk-api35-link | API ≥ 35 |
| arm64-apple-macos13 | macos arm64 | darwin-arm64 | Mach-O | native | macos-sdk-link | ≥ 13 |
| arm64-apple-ios16.0 | ios arm64 | darwin-arm64 | Mach-O | device | iphoneos-sdk-link | ≥ 16 |
| aarch64-pc-windows-msvc | windows arm64 | msvc-arm64 | COFF | native | msvc-link | null |
| x86_64-unknown-linux-gnu | linux x86_64 | sysv-gnu | ELF | native | gnu-link | null |
| x86_64-pc-windows-msvc | windows x86_64 | msvc-x64 | COFF | native | msvc-link | null |

- 所有字段都必填，值区分大小写。每批 1 到 32 个不同 ID，首字符为英文字母，后续可含字母、数字、下划线和连字符，全长最多 32。请求和整批输出的读入上限分别为 64 KiB 和 512 KiB。
- `intent` 仅接受 `relocatable-object`。每项 `maxObjectBytes` 为 0 至 1048576 的整数，按原始文件长度判断，不含 JSON 封装。
- `release` 表示 Apple 系统主版本或 Android API 级别。Apple 下限对应 LC_BUILD_VERSION。Android API 35 是这里选择的 NDK 构建配置。ELF 本身不携带这个判断依据。标为 null 的目标没有系统版本适配模型，只接受 null。
- `eligible-only` 保留合格项并列出拒绝原因。`all-or-none` 遇到不适配设备时整批不发码。正常的拒绝决策也可以通过回读，应查看 `rows[].reason` 和 `verified`。输入结构错误或验证不符时命令失败，不自动换平台或转由主机执行。

## 验收与限制

[results.json](results.json) 中 12 次发码请求对应 84 个合格包件。五份 Core 各以两种拼写向八个 ID 发出 80 份，另有混合设备清单三份和刚好满足字节配额的一份。每组拼写都要满足源码摘要不同、Core 相同、对应目标上的对象逐字节相同。还检查了 18 种设备不适配原因和 20 个拒绝对照，包括将 Android 与 Linux 的同字节对象调包、更换手机、替换源码摘要并重新计算清单摘要、误标模拟器、正文变更和丢失包件。[verified.json](verified.json) 只对应七项默认请求。

本记录通过本地 V8 中的固定 HIA 发码程序、Agent 条件计划工具和内存回读生成。文件和标准输入输出在本次记录中用内存适配，以上命令用于 Node 文件系统重放。设备描述由调用者声明，无实机证明。对象的支持级别仅为 `link-input-only`，需要对应 SDK、应用工程及平台规定的签名和部署流程。没有证明所有系统版本、设备或网络均可用。摘要校验依赖可信发布包和独立的原始请求，不能确认发送方身份。运行授权、故障恢复与请求去重由 [本地设备合同](../hia_local_device_contract/)、[恢复实验](../hia_device_recovery/) 和 [重启实验](../hia_device_restart/) 分别处理。
