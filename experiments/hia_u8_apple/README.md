# Apple ARM64 上的 calc(u8) 对象与调用复核

**macOS 的 41 个固定程序在 Apple M5 上各调用了 256 次，10,496 个结果全部吻合。iOS 的同一批程序已与调用方交叉链接，未在设备上执行。** 两种 Apple 正文一致。Linux 与 Apple 的计算指令逐字相同，Apple 的栈帧记录多占一条指令。

## 标准库接口

从 Runtime 根目录导入[检查器](check.py)。运行时只需保留本文件与相邻的 [Linux 检查器](../hia_u8_machine/check.py) 及其包路径。此 API 只处理内存中的字节，不读样本、调用编译器、链接或执行机器码。

~~~python
from experiments.hia_u8_apple.check import compare_apple

info = compare_apple("arm64-apple-macos13", mac_bytes, elf_bytes)
if (info["values"], info["decoded"], info["result_slot"]) != (table, operations, result):
    raise ValueError("source and object disagree")
~~~

目标必须为精确的 arm64-apple-macos13 或 arm64-apple-ios16.0 字符串，两个对象必须为 bytes。失败抛出 ValueError。检查逻辑没有样例清单或摘要白名单。它接受与 Linux 检查器相同的单输入 u8 算术范围，包括 0 至 32 项常量、回绕加减乘、引用已定义槽和返回旧值。源码身份、语义与平台请求仍由调用方核实。

| 返回键 | 含义 |
|---|---|
| values、decoded、result_slot、operations | Linux 机器指令解出的全部 256 个结果、操作序列、实际返回槽及操作数 |
| elf_sha256、text_sha256、text_bytes、instructions | Linux 对象及正文的原检查结果 |
| apple_sha256、apple_bytes、apple_text_sha256、apple_text_bytes、apple_instructions | Apple 对象及正文的摘要、长度和指令数 |
| target、platform、minimum_os、symbol、text_offset | 目标名、平台编号 1 或 2、最低系统主版本 13 或 16、_calc 和 320 |
| body_equal、text_equal、frame | 计算部分完全一致，整段正文不同，固定帧类型 aapcs64-fp-lr |

## 精确允许的差异

Linux 原件先通过完整 ELF 布局和指令检查。对于 n 个操作，Linux 正文为 32 + 20n 字节，Apple 为 36 + 20n 字节。两者先将 SP 减 4,096。Linux 在 SP 保存 X30，Apple 使用 STP X29,X30,[SP] 和 MOV X29,SP 建立帧记录。Apple 的两个字为 0xa9007bfd、0x910003fd。最后 Apple 使用 0xa9407bfd 恢复这两个寄存器，替代 Linux 的单寄存器恢复。SP 回增和 RET 完全相同。

明确比较 Apple 正文的 [12, 末尾减 12) 与 Linux 正文的 [8, 末尾减 12)，覆盖输入截断、所有中间操作、存取槽和结果读取。该序列只访问已检查的 SP 槽位，最小偏移 1,024，帧记录使用最低的 16 字节。假定入参和调用约定正确、4 KiB 栈可用且独立对齐，两个版本的算术返回相同，原有 X29、X30 与 SP 恢复。本检查没有证明整个操作系统、浮点、并发、任意 ABI 或任意指令。

Mach-O 只接受固定 64 位小端 arm64 MH_OBJECT，无重定位。[代码](check.py)从已核对的 ELF 长度推导每个偏移，验证全部文件头、四条加载命令、唯一 __TEXT,__text、平台和最低版本、所有填充、单个全局 _calc、字符串表与文件终点。计算区从 320 起，结束向上对齐至 8 后为一个 16 字节符号和 8 字节字符串表。其他合法布局也可能因不在约定范围内被拒绝。

## 证据与失败用例

[macOS](macos.json) 与 [iOS](ios.json) 各含 45 个原件的 Base64，键与 [Linux 夹具](../hia_u8_machine/fixtures.json) 相同。使用同一组 45 份源码及三个实际目标首行生成 135 份对象，Linux 的 45 份全部逐字匹配原档。另在 V8 单独解释平台 HIA driver，输入已有 Linux 对象，两种 Apple 目标共 90 份也全部匹配。两次生成使用同一份 HIA 平台逻辑，布局与指令由独立 Python 模型核对。

[离线报告](report.json)中，每个目标覆盖 41 个正例和 10,496 个输入值。每个目标另拒绝 4 个相邻格式、41 个错误平台、1,640 个正例之间的错误配对、21 种错误类型或长度。零常量与 x−x 虽然输出和长度相同，交叉配对仍拒绝。对最短及最长正例的 Mach-O 每个位置各反转一个比特，每目标 11,264 个变化均拒绝。

[固定 C 调用方](caller.c)对 x 从 0 到 255 调用 calc，返回 256 字节。macOS 以 Apple clang 21 在两份独立目录构建，41 份最终程序的[摘要](links.json)均可复现。核对最终 arm64 可执行文件、LC_BUILD_VERSION、_main 到 _calc 的直接 BL 及符号处完整正文，全部通过后才运行已固定摘要的程序。两轮[实际结果](native.json)相同。iOS 使用本机 iPhoneOS 27.3 SDK，arm64、最低版本 16.0，与相同调用方[完整链接](ios-links.json)，验证相同的正文与调用关系。未执行 iOS 文件，没有进行签名部署、模拟器、设备、商店包或系统服务测试。

## 复验

历史对象检查只需 Python 标准库。本次在 Python 3.14.4 和 Apple 系统 Python 3.9.6 上运行。以下命令从 Runtime 根目录执行。

~~~bash
set -eu
umask 077
D="$PWD/experiments/hia_u8_apple"
W=$(mktemp -d)
python3 -ISB "$D/test.py" > "$W/check.json"
cmp "$W/check.json" "$D/report.json"
~~~

如需重新发码，G 指向[十一模块汇编器](../hia_portable_platform/)的固定 Linux ARM64 镜像，SHA-256 为 7dc84ddb59c9c7461956937b71e79f6bffb9fe70d35cadc9da452d49a1af2584。脚本核对原件，在私有临时目录创建执行副本，不修改原件权限。仅通过 /usr/bin/qemu-aarch64 运行该固定工具，每份限 CPU 45 秒、墙钟 60 秒、文件上限 256 MiB、core 为 0。另可在有 Node 22 的位置把 H 指向 Hepta bd83e57，单独重放[HIA 平台写出器](driver.mjs)。本次该重放使用 V8 的内存文件接口。

~~~bash
python3 -ISB "$D/emit.py" "$G" "$W/rebuilt"
python3 -ISB "$D/test.py" --objects "$W/rebuilt" > "$W/new.json"
cmp "$D/report.json" "$W/new.json"
node "$D/driver.mjs" "$H"
~~~

以下另需相同的 Apple Silicon 工具链。原生回归严格绑定已有摘要，换系统或编译器可能生成不同链接文件，此时停止。iOS 步骤额外需要已安装的 iPhoneOS SDK。没有安装或下载工具。

~~~bash
/usr/bin/python3 -ISB "$D/native.py" build "$W/mac" > "$W/links.json"
cmp "$D/links.json" "$W/links.json"
/usr/bin/python3 -ISB "$D/native.py" run "$W/mac" > "$W/live.json"
cmp "$D/native.json" "$W/live.json"
/usr/bin/python3 -ISB "$D/link_ios.py" "$W/ios" > "$W/ios-links.json"
cmp "$D/ios-links.json" "$W/ios-links.json"
~~~
