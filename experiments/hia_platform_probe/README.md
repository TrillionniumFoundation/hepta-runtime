# 在宿主系统上调用固定的 HIA 对象

[运行器](probe.mjs)从[七目标实验](../hia_portable_flow_targets)的五份固定 HIA v2 算术程序重新组装本机格式，先核对输入、完整目标记录、对象长度和 SHA-256，再用宿主工具链链接[调用者](probe.cpp)。只允许预先列出的五个函数。没有读取外部计划、输入向量或待运行二进制的接口。使用可信仓库检出和一次性测试环境。

## 复现方式

使用 Node.js 22 或更新版本，H 指向 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 的绝对路径。检出时须保留 LF。需要本机 C++17 驱动和链接器。在 Windows 上先开启匹配 CPU 的 Visual Studio 开发者环境。Linux 和 macOS 使用 c++。由 HIA 单独选择指令和生成目标对象，C++ 仅编译测试调用者并链接。

```sh
node experiments/hia_platform_probe/probe.mjs "$H" linux-arm64
```

可用的参数为 linux-x64、linux-arm64、darwin-arm64、win32-x64 或 win32-arm64。系统与 CPU 必须匹配。Linux ARM64 和 macOS ARM64 分别使用 flow、typed 两套实现。Windows ARM64 只用 typed，两种 x64 只用 flow。Android 和 iOS 没有包含在本轮宿主测试里。

每套实现都对五个函数各调用 65,536 次。每个返回值使用 C++ 独立表达式对比。覆盖边界值、交换次数 0 至 31、相等输入、进位、条件和六参数调用。另按源程序的块跳转和循环在 JS 中预先算出累计值 c6a18805。验收以进程成功且有匹配的 HIA-ABI 记录为准。此处不比较不同宿主的速度。Windows 普通调用通过也不能推导异常展开通过。

在 Linux ARM64 主机上另从 HIA cli 原文生成首代独立静态 ELF，逐字节匹配既有摘要后才调用。连续四代用同一份 cli.hepta 重建，要求子进程返回完整相同的 327,680 字节。首代使用 V8，后四次编译使用刚刚验证的 HIA 程序。每代启动和比较依然由 Node 驱动。

[独立 CI](../../.github/workflows/hia-native-abi.yml)只请求仓库内容读取权限。提交的测试代码不代表运行结果，须对照五个任务各自的实测记录。未通过、排队或未运行的任务不计为兼容。
