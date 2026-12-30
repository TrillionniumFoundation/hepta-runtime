# Agent 选择 ARM64 目标并回读对象

在[八工具包](../hia_arm64_contracts)的独立副本中新增 `hia_arm64_target_object`。服务器为 1.4.0。服务运行在 Linux x86-64，使用系统 QEMU AArch64 运行一个固定的 [HIA 汇编器](https://github.com/TrillionniumFoundation/Hepta/tree/ea8ba02fb1cffbf939173c35bcaf869648fc8123/experiments/hia_arm64_targets)。Python 负责协议、格式独立回读和比较。选择目标、解析 HIA、编码和形成对象由同一个 HIA 映像完成。

## 用法

1. 调用 `hia_cross_describe` 读取 `arm64_platforms` 中的三元组、格式、示例与逐目标源码字节上限。目标名加一个 LF 和 UTF-8 源码合计不得超过 1,048,576 字节。
2. 向 `hia_arm64_target_object` 提交 `target` 和 `source`。同一份源码可逐次请求不同目标，须显式选择。返回的 `public` 最多显示 16 个公开符号，查看 `public_list_complete` 确认是否截断。未导出时不能当作库入口调用。
3. 在下一次组装前用 `hia_cross_read` 读取当前产物的 `artifact` 或 `text` 全部分页。客户端应当确认目标、源码身份、页偏移、区域长度和最终摘要。失败的组装也会撤销旧的读取凭据。
4. 需要在 Linux 使用扩展接口、分配或研究浮点指令时，单独选择 `hia_arm64_object`。新工具的目标选择不会触发隐式优化或兜底切换。Agent 如需比较原程序和改写提案，可在既有验证工具支持的子集内另外提交，不能将其他目标的证明或耗时转用到本目标。

## 本轮实测

| 目标 | 格式 | 对象字节 | 正文和对象回读页数 |
| --- | --- | ---: | ---: |
| [aarch64-unknown-linux-gnu](linux.json) | ELF | 75,143,320 | 37,143 |
| [aarch64-linux-android](android.json) | ELF | 75,144,824 | 37,144 |
| [arm64-apple-macos13](macos.json) | Mach-O | 74,977,064 | 37,104 |
| [arm64-apple-ios16.0](ios.json) | Mach-O | 74,977,064 | 37,104 |
| [aarch64-pc-windows-msvc](windows.json) | COFF | 76,799,306 | 37,754 |

每个目标通过标准输入输出 MCP 实际组装 570 份原文，回读 14,209 个函数，其中 79 个公开。清单按路径计数。每个会话另验一份改名的新程序和四个错误请求，包括无效目标、旧读票、未完成源码、超过实际输入上限一字节。回读匹配既有对象只说明该样本的字节身份。这里没有执行返回的程序，也没有验证任意程序的行为、端侧性能、设备安装或局域网连接。

## 复验

按上面两项构建准备原八工具包 S 和 `hia-target` 映像 A。H 为上述 Hepta 树，R 为含本目录的 Runtime 树，Z 为装有 z3-solver 4.15.4 的 Python 3.14 绝对路径。保留旧目录以便回切。

~~~bash
set -euo pipefail
umask 077
export Z
W=$(mktemp -d)
D="$R/experiments/hia_five_targets"
T="$H/experiments/hia_arm64_targets/cases.jsonl"
V="$H/experiments/hia_windows_objects/cases.jsonl"
P="$R/experiments/hia_arm64_live"
K="$W/kit"
"$Z" -IBS "$D/install.py" "$S" "$A" "$T" "$K"
(cd "$K" && sha256sum -c --strict --quiet SHA256SUMS)
platform=(linux android macos ios windows)
for i in 0 1 2 3 4; do
  "$Z" -IBS "$D/replay.py" "$K" "$H" "$T" "$V" "$i" | cmp - "$D/${platform[i]}.json"
done
"$Z" -IB "$P/proposals.py" "$K" > "$W/new.json"
sed 's/"tools": 8/"tools": 9/' "$R/experiments/hia_arm64_contracts/proposals.json" | cmp - "$W/new.json"
sed 's/len(c.catalog)==8/len(c.catalog)==9/' "$P/regression.sh" > "$W/legacy.sh"
bash "$W/legacy.sh" "$H" "$R" "$K" "$W/legacy"
~~~

工具包 SHA256SUMS 的 SHA-256 为 `a1c931416f5b7d6ef465a067c5ac2d149cc5178e31dbcf7846f47daa28f02e66`。本地 MCP 客户端使用 Z 作为命令，参数为 `-IBS` 和 K 内 server.py 的绝对路径。
