# 同一份 HIA 纯函数的 Android ABI 对照

本实验只处理 [原生验收](../hia_platform_probe) 的五个固定 v2 函数和 C++ 调用者。用 HIA 生成对象，调用 Android NDK 构建三个 API 35 动态 PIE，再选择其中的 x86-64 程序放进本次新建的临时 Android 模拟器。每个阶段分别产生证据。

| 组别 | HIA 请求目标 | NDK 链接目标 | 此处拟验收 |
| --- | --- | --- | --- |
| arm64-flow | aarch64-linux-android | aarch64-linux-android35 | 对象、链接与 ELF 回读 |
| arm64-typed | aarch64-linux-android | aarch64-linux-android35 | 对象、链接与 ELF 回读 |
| x64-sysv | x86_64-unknown-linux-gnu | x86_64-linux-android35 | 限定 ABI 兼容、链接、模拟器调用 |

HIA 目前没有在这个实验里提供独立 Android x86-64 发码器。所选 Linux ELF 仅含无外调、无操作系统调用的整数叶函数。它不包含 glibc 启动代码，也没有未解析符号或有效重定位。参数最多六个 u32，依次使用 EDI、ESI、EDX、ECX、R8D、R9D，返回 EAX。函数为栈槽显式分配 576 字节，无红区访问，恢复 RSP 并保留非易失寄存器。两套 ARM64 代码只用限定寄存器和对齐栈帧，不用 x18。这里没有验证变参、向量、浮点、栈传参、线程局部存储或异常展开。

## 复验

使用可信的 hepta-runtime 工作树和固定 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)，H 指向 Hepta 根目录。使用 Node 22 或更新版本，LF 源文件，无 npm 依赖。Node 入口只接受源树路径和固定模式。

```sh
set -eu
D=experiments/hia_android_probe
node "$D/run.mjs" "$H" objects
node "$D/run.mjs" "$H" link
node "$D/run.mjs" "$H" simulate
```

- `objects` 与宿主系统无关。从固定的 HIA 原文、工具和 v2 样例重建 15 个对象。核对源码、Core、对象和正文摘要，再用相邻的[指令模型](../hia_portable_flow_semantics)核对 39 个基本块、51 条出口路径及并行传参。30 个架构或正文错误的对照都要被拒绝。随包的 `objects.json` 只记录这一阶段。
- `link` 使用 Linux x86-64 和 `ANDROID_HOME/ndk/28.2.13676358`。要求 Bionic API 35、非可执行栈、RELRO、无文本重定位、无可写且可执行映射，所有加载段满足 16 KiB 对齐。解析 Android 版本说明、`/system/bin/linker64`、动态依赖及符号位置，把每段已链接函数体与原始 HIA 机器码逐字节比较。另用 NDK 的 llvm-readelf 核对头部。Android 入口、动态链接器和系统库依赖由 NDK 提供。对齐检查不代表在 16 KiB 页设备上执行过。
- `simulate` 重新完成对象和链接检查，再为单次 CI 作业创建临时 AVD。要求新 AVD 的名称、模拟器标识、x86_64 ABI 和 API 35 都匹配。只复制经过检查的 x86-64 文件，取回同一文件校验 SHA-256 后才调用。每个导出函数调用 65,536 次，逐个比较 C++ 结果，标准输出须为 `cases=65536 calls=327680 checksum=c6a18805`。回执包含模拟器与平台工具版本、系统镜像摘要、实际系统指纹和页大小。ARM64 程序只链接，不在 x86-64 模拟器上执行。

## CI 前提与范围

建议用一次性 Linux x86-64 运行器，预留 30 分钟。参考 [原生验收的检出步骤](../../.github/workflows/hia-native-abi.yml)，在 runtime 一侧另加 `/experiments/hia_android_probe/` 和 `/experiments/hia_portable_flow_semantics/`。保留 `hia_platform_probe`、`hia_portable_flow_targets`、`hia_arm64_portable/portable.mjs` 及原 Hepta 输入。可先运行独立的 `link` 作业保留交叉链接回执。

模拟模式还需已配置的 Java、Android command-line tools、近期 platform-tools（支持 `adb --one-device`）、Android Emulator 和 API 35 AOSP x86-64 镜像。仅在 CI 缺少相应正式组件时由 CI 按既有许可准备。脚本没有安装、下载或接受许可证的逻辑。

```sh
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" \
  'ndk;28.2.13676358' 'system-images;android-35;default;x86_64'
```

AVD、用户目录、ADB 端口和构建目录独立。工具在本机回环地址预留一个临时端口和一对模拟器端口，端口冲突时退出。只使用新启动的 ADB 和显式的模拟器序列号，不列设备、不使用已有 AVD、始终以普通用户运行。工作流沿用运行器的普通用户权限，无需 sudo。加速不可用时按 Emulator 37.3 的启动提示为本次进程设置 `ANDROID_I_WANT_MY_TCG=yes`，使用软件 CPU、软件图形并关闭 Vulkan。最多等待 10 分钟连接，随后最多等待 20 分钟完成启动。记录可用空间和有限的模拟器错误消息。模拟器无法启动或证据不全会让命令失败，不会改用 Linux 代算。正常退出时结束专用子进程并移除临时目录，作业被外部强制终止时依赖一次性运行器回收。

这里不包含真机测试、应用安装、JNI、网络分发或生产服务改动。必须以成功的对应命令和实际 CI 记录判断已经通过的阶段。
