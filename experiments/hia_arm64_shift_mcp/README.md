# 相同大小的寄存器计划能否改善实测性能

用[七工具版](../hia_arm64_leaf_mcp)同一个 `hia_arm64_compare_leaf` 接口，显式提交[新增的移位与组合位运算](https://github.com/TrillionniumFoundation/Hepta/tree/76a03c23d98117191a4d32d884cfb1cd5ffa4dae/experiments/hia_arm64_leaf_shift)。仅为乘 255、乘 7 的两组模运算和六组低位条件改写更换计划。其余八组的计划和对象逐字节不变。16 例仍为 272 字节，选中的函数在模型内不动栈。

## 语义先行

使用 Linux x86-64 的 /usr/bin/qemu-aarch64 和 patch。H 指向上述 Hepta 源码，R 是本仓根目录。K 是新工具目录。Z 为有 z3-solver 4.15.4 的受信 Python。

```bash
set -euo pipefail
umask 077
D="$R/experiments/hia_arm64_shift_mcp"
python3.12 -ISB "$D/install.py" "$H" "$K"
"$Z" -ISB "$K/client.py" describe
for i in 0 1 2 3 4; do
  "$Z" -IB "$D/shifts.py" "$K" "$i" | cmp - "$D/leaf$i.json"
done
```

[安装器](install.py)可选第三个参数为旧七工具目录。两种构建方法得到相同的 SHA256SUMS 文件，摘要 `446a6dfc2a36f38ec5e434b971a1b4cf275ca0ff63a77bf92d2b56c6cc5053c6`。发现、提交和读取协议保持不变。[显式计划与对照](shifts.py)沿用先前的 560 项比较和 40 项其他控制，检查原对象不变、新旧对象长度相同、计划改动集合精确。实测结果见 [Linux](leaf0.json)、[Android](leaf1.json)、[macOS](leaf2.json)、[iOS](leaf3.json)、[Windows](leaf4.json)。证明范围仍仅为已建模的纯函数返回值。

低位条件的计划中，x 增加指定步长，y 为偶数则结果翻倍。用 BIC 和 LSLV 改写，在步长为 31 的例子里得到以下正文。

```text
HIAREG02 2 bitcase0_31
add.i w8 w0 31
lit w9 1
bic w9 w9 w1
lslv w0 w8 w9
ret
```

比较接口仅按明确指定的字节目标择优。两组计划都可相对原 HIA 获选。要在它们之间择优，还需要对照目标平台测量。这些计划由作者明确提供，没有自动推导或隐含代码重排。

## M5 同进程交错测量

Apple M5，macOS 26.6.2，Apple Clang 21、Rust 1.99.0，目标 apple-m5，优化等级 3，无跨单元 LTO。仅运行已审核的固定算例。[本机构建](darwin.py)由 hia_darwin_cross_source 的 hia-maker 从 HIA 文本直接生成未签名的汇编器，与[独立重建](reference.py)摘要一致。两次本地临时签名结果相同。MAKER 是该受信工具，W 为全新的私有目录。最后一条也能在 Linux 重算原始记录。

```bash
python3 -ISB "$D/reference.py" "$H"
python3 -ISB "$D/darwin.py" "$H/experiments/hia_arm64_leaf_shift/shift.hepta.inc" "$MAKER" "$W/hia-shift"
python3 -ISB "$D/quad.py" "$W/hia-shift" "$W/test"
python3 -ISB "$D/paired.py" "$W/test" loops
python3 -ISB "$D/paired.py" "$W/test"
python3 -ISB "$D/paired.py" "$D" | cmp - "$D/summary.json"
```

[脚本](quad.py)先按两批 MCP 记录核验 32 个对象，旧版为同进程链接增加 old_ 前缀，仅允许改变符号表名称和字符串表长度。每个随机种子包含 4 种循环移位的链接次序，各配齐 24 种调用次序。两组使用新种子，共 192 轮。每轮先做边界、序列和预热检查，每次计时为 262144 步依赖调用，并核对整链最终值。各路径共用[同构调用循环](quad.c)。[反汇编检查](loops.json)显示 256 个循环保留了直接调用，Rust 会合并语义相同的两个版本。

每轮计算新版与同轮各对照耗时比的跨算例几何平均，再取跨轮中位数，越低越快。方括号为整轮重采样 10000 次的 2.5% 和 97.5% 分位数。

| 相对谁 | 第一组 96 轮 | 第二组 96 轮 |
|---|---:|---:|
| 原寄存器版 | 0.879 [0.859, 0.913] | 0.863 [0.844, 0.914] |
| Rust | 1.006 [0.997, 1.024] | 1.002 [0.996, 1.030] |
| C++ | 1.002 [0.976, 1.019] | 0.998 [0.979, 1.004] |

第二组相对原寄存器版，8 个不变对照为 1.000，两个移位减法为 0.801，六个条件算例为 0.709。指令序列和寄存器分配同步改变，不能把全部差异归于某条指令。参见[构建](quad.json)、[原始数据](paired.jsonl)、[统计](summary.json)。每行按种子、轮号、链接次序、调用排列起点、初值、16 个结果元组排列。每个结果元组按新 HIA、C++、Rust、旧 HIA 的纳秒数及最终 u32 排列。

这些结果支持在固定输入族上显式调度有用。对 Rust 和 C++ 的两组区间都覆盖 1，不能据此判定胜出或严格等价。未锁定核心、频率和系统负载，重采样也没有覆盖硬件代际、工作负载变化或长期相关性。其他平台未计时。
