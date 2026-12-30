# 给 Linux ARM64 的私有三缓冲入口提供单独的链接对象

在[九工具包](../hia_five_targets)的独立副本中增加 `hia_arm64_bind_entry`。原文、原对象、汇编器和 [HIA 绑定器](https://github.com/TrillionniumFoundation/Hepta/tree/0a00225694ccad40828a885c1a3a258b6ea41169/experiments/hia_arm64_entry_binding)都有固定身份。用户只能指定一个已登记的三缓冲 f0、一个新名称和调用条件。服务不提供路径参数、批量公开或远程执行。

## Agent 使用顺序

1. 从 `hia_cross_describe` 的 `arm64_entry.example` 取一份可运行的请求示例。先向 `hia_arm64_object` 提交其中的 `source`、`target`，读回原对象并审阅接口。保留原件和 sha256。服务器会重新汇编并核对登记的字节对，不要求维持之前的会话。
2. 确认 Linux AArch64 小端 LP64，按上游 hia_f0.h 提供三个可用、互不重叠的字节区间。将原 sha256 填入 `original_sha256`，显式指定 `entry` 为 f0，并给出符合 `hia_[a-z0-9_]{1,59}` 的 `alias`。调用者要另外处理跨对象重名。只有确定调用点剩余栈至少 8 MiB 时才提交 `available_stack`。默认线程栈总量不能代表剩余空间。
3. 通过 `hia_cross_read` 分别回读新对象和正文，验证局部符号不变、只有指定名称为公开符号、正文摘要相同。后一次组装或绑定尝试会撤销前一次读取。这里的栈上界来自固定程序的指令与调用约定检查，未测量实际剩余栈。链接时必须保留内部直接调用和 x16 深度计费。仍须验证消息格式、返回值语义、实际资源和部署平台。

## 经标准输入输出重放的结果

| 清单 | 尝试 | 新对象 | 已有公开接口 | 其他名称或 ABI | 正文及对象分页 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Hepta](hepta.json) | 570 | 451 | 53 | 66 | 36,771 |
| [Runtime](runtime.json) | 794 | 767 | 9 | 18 | 66,026 |

用同一测试别名分别生成单件，两个集合的有序对象摘要均与独立调用结果相同。包括 4 个带分配入口。合计 146 次不符合接口的请求都被拒绝。每个会话另测算术示例及 12 个反向对照。固定清单中的同源副本按路径统计。验证过程没有执行派生应用或证明整个程序的正确性。

## 复验

H 指上述 Hepta 树，R 指 Runtime 源码，S 为上一版九工具包，B 为 HIA 绑定器，F 为 FP64 冷启动验收中的完整 Runtime 清单，L 与 X 是对应原件的两个来源目录。Z 是带 z3-solver 4.15.4 的 Python 3.14 绝对路径，沿用原包的 Linux x86-64 和 QEMU 环境。

~~~bash
set -euo pipefail
umask 077
export Z
W=$(mktemp -d)
D="$R/experiments/hia_arm64_entry_mcp"
P="$R/experiments/hia_arm64_live"
K="$W/kit"
"$Z" -IBS "$D/install.py" "$S" "$H/experiments/hia_arm64_entry_binding" "$B" "$K"
(cd "$K" && sha256sum --strict --quiet -c SHA256SUMS)
for c in hepta runtime; do
  "$Z" -IBS "$D/replay.py" "$K" "$H" "$L" "$X" "$F" "$c" | cmp - "$D/$c.json"
done
"$Z" -IB "$P/proposals.py" "$K" > "$W/replies"
sed 's/"tools": 8/"tools": 10/' "$R/experiments/hia_arm64_contracts/proposals.json" | cmp - "$W/replies"
sed 's/len(c.catalog)==8/len(c.catalog)==10/' "$P/regression.sh" > "$W/legacy.sh"
bash "$W/legacy.sh" "$H" "$R" "$K" "$W/legacy"
~~~

安装后清单摘要为 `051ce8ca87bac794cb06f869aa6036bb7fa8c8884306ca403b6c24cae85948f3`。用 Z 加 `-IBS` 和 K 内 server.py 启动。五目标重放的全部 2,850 份对象与旧包一致。
