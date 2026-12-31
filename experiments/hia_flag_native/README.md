# 从自编命令重建 HIA 寄存器后端

固定 Hepta [bd83e57e](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。[输入恢复](prepare.mjs)取出十一模块中实际使用的独立汇编器、文本前端与 Core 接纳器。再加入 HIA 入口绑定器和[更新后的诊断与发码器](../hia_arm64_flags)。V8 运行 HIA 汇编器为每件工具写出独立可执行文件，另由 HIA 写出 Linux ARM64 ELF 对象。每件对象偏移 64 的正文须与独立镜像偏移 8192 的正文相等。[六份记录](images.json)固定源、指令正文、对象和镜像的摘要。

## 已查到的两个边界

1. 寄存器诊断和编码的初稿有两处临时变量编号超出独立汇编器的 3520 槽位。HIA 前端可以成功翻译该稿。最终补丁使用空闲编号 2493、2494，V8 中的 HIA 汇编器已为两份新工具生成完整镜像。诊断器与发码器各为 131072 字节，正文分别为 78964、95312 字节。
2. 两份 Core 分别长 139380、199326 字节。直接以 1 MiB 输出区及 1 MiB 工作区调用 HIA 接纳器均返回 4294967293。用 4 MiB 加 4 MiB 时第一份通过，第二份仍返回相同状态。改用 8 MiB 输出区及 4 MiB 工作区后，第二份经 338290104 步解释返回零。这是固定工具和输入的实测容量。没有证明该配置是最小值或通用上界。

## 独立命令与平台命令的交叉验证

从 Runtime 根目录使用 Node 22。H 指向上述 Hepta 根目录。第一条复验只运行受信 HIA 工具的解释器，后两条需要 Linux ARM64、Python 3、util-linux、系统 C 编译器与链接器。

```sh
set -euo pipefail
umask 077
D=experiments/hia_flag_native
W=$(mktemp -d)
node "$D/run.mjs" "$H" --prepare | cmp - "$D/images.json"
node experiments/hia_portable_platform/run.mjs "$H" image >"$W/g0"
TMPDIR="$W" node "$D/run.mjs" "$H" "$W/g0"
```

- [原生复验](run.mjs)限定为已登记的镜像、固定工具原文和实验计划。十一模块命令重建自身一次，独立汇编命令直接编译自己的原文三轮。最后用两种新命令分别生成六个对象和六个独立程序，逐件和先前记录核对。
- 用独立汇编器产生的原生前端翻译两件工具。平台命令输出的接纳器对象通过 [HIA 绑定器](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_entry_binding) 公开一个 f0 别名。[检查脚本](proposal.py)核对源和对象、调用约定与栈预算，独立重建全部目标字节。[C 入口](host.c)只提供所需的三个缓冲区及状态读回。每份 Core 都检查原文和破坏首字节的拒绝对照。
- 运行新生成的两个独立命令，核对 165 个诊断包、25 件五目标对象、116 个编码正例和 44 个拒绝。原生步骤只在命令本身通过时计入。测试不执行生成的应用对象。返回值与寄存器证明、ABI 调用和性能数据分别验收。
- 此处首代引导和测试编排使用 JavaScript。C 和 Python 用于接纳器宿主与独立核验，系统链接器只参与该宿主。六个工具镜像直接由 HIA 写出。本实验没有证明整个自举链或生产服务正确。
