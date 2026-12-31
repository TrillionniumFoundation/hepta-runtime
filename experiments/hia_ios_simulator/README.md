# 在临时 iOS 模拟器上核对 HIA 的 ARM64 调用

本实验沿用 [宿主 ABI 探针](../hia_platform_probe) 的五份 HIA v2 纯函数和 C++ 调用者。它有三个独立的验收层次。仓内的 `objects.json` 只记录生成物，`executed` 固定为 false。只有第三条命令在合适的 Mac 成功结束并返回两个调用记录后，才有模拟器运行证据。这里没有 iPhone 真机试验。

## 重放

从 hepta-runtime 根目录执行，`H` 指向 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 检出。使用 Node.js 22 或更新版本，无 npm 依赖，源文件使用 LF。只接受可信代码树，无法传入其他程序、对象、调用向量或设备标识。

```sh
set -eu
D=experiments/hia_ios_simulator
node "$D/probe.mjs" "$H" objects
node "$D/probe.mjs" "$H" link
node "$D/probe.mjs" "$H" simulate
```

- `objects` 可跨宿主执行。核对 `dependencies.json` 和相邻 `hia_portable_flow_targets/inputs.json` 的字节、Git blob、SHA-256。重新生成两条路线的十个设备对象和十个模拟器对象，要求整个报告匹配。
- `link` 需要 Apple Silicon、原生 arm64 Node、完整 Xcode 和 iPhoneSimulator SDK。Apple Clang 只编译固定调用者。系统链接器在专用临时目录各生成一份 arm64 模拟器命令行程序，使用本地临时签名并核验。回读可执行文件的目标、最低系统版本，以及每个导出符号对应的完整机器码。此模式不启动模拟器。
- `simulate` 先执行相同的生成和链接检查。仅查询本机已安装的模拟器运行时和设备模板，选择 iOS 16 或更新的 arm64 运行时，创建一台新的临时模拟器，等其启动完成后通过 `simctl spawn` 分别调用两份程序。每份必须退出成功且输出 `cases=65536 calls=327680 checksum=c6a18805`。成功总计 655,360 次函数调用。仅对这次创建所返回的 UUID 执行关机和删除。没有现成运行时或无法启动时命令失败，不下载镜像，也不在 macOS 上代算。外部强制终止整个作业时无法保证清理回调执行。

CI 可用 `macos-15`。参考 [原生验收](../../.github/workflows/hia-native-abi.yml) 的两个检出步骤，在 runtime 一侧加 `/experiments/hia_ios_simulator/`。保留 `hia_platform_probe`、`hia_portable_flow_targets`、`hia_arm64_portable/portable.mjs` 以及 Hepta 的 `inputs.json` 所列源文件。建议给作业 15 分钟。若希望区分 SDK 链接成功与启动失败，可先单独保留 `link` 回执。

## 对象和 ABI

两份补丁修改的是解释前的 HIA 工具原文。加载前后均核对 SHA-256，按确切行号和旧内容应用。V8 运行相邻的 `threeBufferProgram`，检查工具各块的类型、调用签名、作用域、跳转参数、返回和解释预算。五个程序分别通过原 HIA 前端、Core 接纳和单导出 ABI 检查。参数为最多六个 u32，返回一个 u32，无外调。未扩展主命令的接受范围。

- `flow.patch` 作用于已合并短名修复和接纳器的源码。新八字节标记为 `sim16.0` 后跟 LF，保留原 `ios16.0` 标记和 macOS 路线。
- `driver.patch` 作用于原 ARM64 驱动，逐字节匹配 `arm64-apple-ios16.0-simulator` 后跟 LF。选择值 7 传给 HIA 的 Mach-O 写入函数。原设备路径仍选择 4 并写平台 2。这里不扩充旧驱动的目标枚举响应。
- 两条路线均由 HIA 写出 `LC_BUILD_VERSION`，最低版本为 iOS 16.0，模拟器平台号为 7。生成后不改写二进制。核对每份设备对象与已发布摘要相同，模拟器对象与对应设备对象只有第 192 字节（从零计）不同。校验器还要求 20 个错误平台对照、30 个错误文件类型或符号或正文对照和 4 个无效目标均被拒绝。

这里只主张受限解释器检查过发码器变体。额外试验中，修改后的驱动源码可由 HIA 前端生成 Core，但对发码工具本身运行完整 Core 接纳超过解释器单次一亿步预算。没有提高预算或将其计作工具自举证明。对象回读和固定样本调用也不覆盖任意程序、系统 API、异常展开、安装包或真机分发。
