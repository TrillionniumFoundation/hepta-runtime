# HIA 叶函数发射器直出 Android 和 Windows ARM64 对象

[leaf.hepta](leaf.hepta) 保留 [三目标版本](../hia_u8_leaf/) 的输入协议和编号，新增 Android ELF 和 Windows ARM64 COFF。HIA 选择指令、编码字节、写出头、节、符号和字符串表。外部编译器只编译调用方，LLD 只链接。原三目标的九份固定对象复验逐字节不变。

## 能力和边界

|编号|目标|格式和符号|三倍、平方、恒等的正文|
|---|---|---|---|
|3|aarch64-linux-android|ELF64 AArch64 ET_REL，calc|12、12、8 字节|
|4|aarch64-pc-windows-msvc|ARM64 COFF，calc|12、12、8 字节|

Android 的纯算术对象与 Linux 原件完全一致。ELF 本身不标识 Android API 版本。Windows 只有一个只读可执行 .text 和一个短名外部函数，无导入、重定位、栈或叶函数展开记录。两个新增目标的 .text 都与相应的 Linux 叶函数逐字节相同。[六个完整对象](objects.json) 保存为 Base64。

函数类型为 `unsigned char calc(unsigned char)`。只依赖 X0 低八位，允许实参其他位为任意值。写 W0、必要时写 W8，保留 LR、SP 及其他寄存器。加法、乘法和逻辑左移在低八位上的结果仅由输入低八位决定。最后一条写 W0 的指令为按 255 掩码或装入 0 至 255 的 MOVZ。写 W0 同时将 X0 的高 32 位清零。恒等路径也执行掩码，无需 Apple 平台的实参零扩展前提。调用者需提供有效的返回地址和本机 ABI 环境。

[check.py](check.py) 的 inspect_cross(target, data, proposal, linux) 检查 ARM64 COFF 每个字段或整个 Android ELF，核对 Linux 参考、原始字序、规范化写回和逐值语义。对每个字节输入还复核实参高位全 1 及另外三种高位图样。模型范围是所列无栈指令，未验证系统装载器或整台 CPU。

[review.py](review.py) 的 proof_inputs(target, source, baseline, proposal, cross_object, linux_leaf) 在绑定原文、基线 ELF、提案和两个目标正文后，返回原 Linux 叶函数证明所需的六个位置参数和一份单独的跨目标布局回执。原 Linux 证明可使用这些完全相同的机器字。这里复验了 12 组输入绑定，未调用 Lean，也没有把外部容器、操作系统 ABI 或链接过程计为已形式化证明。

## 实测

- M5 原生执行 HIA 发射器对两个新目标各遍历全部 65,536 个仿射计划和 256 个平方加偏移计划，共生成 131,584 个对象。独立模型复核 33,685,504 个参数与输入组合。同期重建的 Linux 全域对象流摘要与原实验一致。10 个非法报文被拒绝。参见 [grid.json](grid.json)。
- macOS 原生工具和 Linux QEMU 工具对全部十五份固定实物复验一致。六份新对象逐字节各翻转一位的 1,746 个测试和 30 个尺寸、对象绑定、目标或计划不符测试都被拒绝，见 [tests.json](tests.json)。两台宿主各核对 12 个成功请求、12 个阈值不足和 12 个语义错误，另各经标准输入命令验收 6 份对象。
- 在 Linux x86-64 上用 Ubuntu clang、LLD 21.1.8 对两种目标各做三次独立调用方链接，再换新目录全部重建。两次结果一致。[links.json](links.json) 记录镜像、导出、调用方和机码摘要。复核六个最终镜像中唯一的直接 BL 都指向导出 calc，正文与 HIA 对象逐字节相同。
- Android 调用方使用 aarch64-linux-android24。共享库有 16 KiB 对齐 LOAD 段、不可执行栈、无 DT_NEEDED。Windows DLL 使用 ARM64 PE32+、无入口、无隐式库依赖。仅非叶调用者 u8_call 带有一条打包展开记录，其范围终止于 calc 的入口。两种链接均为无系统库的最小 C ABI 试样。未使用 Android NDK 应用启动文件或 Windows SDK，未在 Android、Windows 上加载或运行生成物。此结论不覆盖系统 API、设备发现、联网或安装部署。

## 复验

从 Runtime 根目录使用标准库 Python。第一组仅检验归档及其绑定，不启动本机生成器，也不执行生成对象。

~~~sh
set -euo pipefail
umask 077
D="$PWD/experiments/hia_u8_leaf_cross"
W=$(mktemp -d)
python3 -ISB "$D/verify.py" | cmp - "$D/tests.json"
python3 -ISB "$D/review.py"
~~~

H 指向 Hepta 的 [bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa) 可信检出。build.py 用已锁定的旧版冷构建脚本，仅替换新源和新调用者的绑定。也可使用含 seed.py、assembler.inc、writer.inc、driver.inc 的预展开目录，通过 `build.py MODULES NEW_DIRECTORY --split` 重建。本次使用后者在 M5 上生成两份工具，Linux 宿主另以 QEMU 核验同一固定 Linux 镜像。

~~~sh
python3 -ISB "$D/build.py" "$H" "$W/out"
TOOL="$W/out/leaf-linux"
if [ "$(uname -s)" = Darwin ]; then
  (cd "$W/out" && /usr/bin/python3 -ISB "$D/build.py" apple)
  TOOL="$W/out/leaf-mac"
  python3 -ISB "$D/grid.py" "$TOOL" | cmp - "$D/grid.json"
fi
python3 -ISB "$D/verify.py" "$TOOL" | cmp - "$D/tests.json"
python3 -ISB "$D/verify.py" requests "$TOOL"
~~~

Linux 上的重链接步骤要求 /usr/bin/clang、/usr/bin/ld.lld 和 /usr/bin/lld-link。工具版本差异可能改变链接摘要、调用者或段布局。验收使用本次固定布局。

~~~sh
python3 -ISB "$D/link.py" "$W/links" > "$W/new.json"
cmp "$W/new.json" "$D/links.json"
python3 -ISB "$D/review.py" "$W/links"
~~~

可选运行 `node "$D/portable.mjs"` 在内存中解释同一份 HIA 原文。使用 1,028 个计划检验三路输出、独立 COFF 布局模型和 7 个报文或容量负控。此处在 V8 中核验了测试主体，未在宿主安装 Node。

## Agent 的显式入口

可沿用原 [U8LEAF01 计划格式](../hia_u8_leaf/SPEC.md)，字节 8 允许从 0 到 4，输出容量仍至少 512 字节。独立单请求入口是 `python3 -ISB "$D/emit.py" "$TOOL"`。标准输入提供不超过 16,384 字节的 JSON，字段为 target、source、linux、proposal、minimumSaving。linux 是原 HIA 的 ELF 编码。proposal 指明 shape、multiplier、offset。示例从既有三倍程序请求 Windows ARM64 对象。

~~~sh
python3 -ISB experiments/hia_u8_leaf/request.py triple_original aarch64-unknown-linux-gnu |
  python3 -c 'import json,sys
p=json.load(sys.stdin)
del p["apple"]
p["target"]="aarch64-pc-windows-msvc"
print(json.dumps(p))' |
  python3 -ISB "$D/emit.py" "$TOOL"
~~~

工具分别从 HIA 生成 Linux 叶对象与新目标对象。compare_leaf 比较原 Linux 程序的正文大小与全部输入语义。其后只接受严格绑定到相同机器字的跨目标输出。成功时 selected 是目标文件的 Base64，选择失败时 selected 为 null，避免把 Linux 对象误作 Windows 文件。无自动部署或执行步骤。
