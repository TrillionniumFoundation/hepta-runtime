# ARM64 有条件比较和饱和加法

这个实验扩展 [HIAREG02](../hia_flow_plans/plans.json) 的汇编、诊断和指令模型，保留现有 v2 源程序和 Core。实验入口显式选择扩展。生产语言、默认路由和其他 ISA 均保持原样。

| 指令 | 语义 |
| --- | --- |
| `adds wD wN wM` | 32 位回绕加法，记录零和无符号进位 |
| `sat.hs wD wN` | 有进位时取 0xffffffff，否则复制 wN。编码为 CSINV Wd,Wn,WZR,LO |
| `ccmp.cond wN wM n` | 条件成立时比较两寄存器，否则使用十进制 NZCV 常数 0 至 15 |

cond 取 eq、ne、hs、lo、hi 或 ls。后两种新操作要求此前有完整的 Z 和 C，只有 tst.1 时一律拒绝。仅使用 W0 至 W9。用于饱和加法的两条指令必须约定用回绕和作为源，sat.hs 本身不会重新计算加法。两份补丁精确匹配 Hepta 原始行并用 HIA 前端复核工具 Core。诊断器与写出器分别解析文本，独立布局器复核完整对象。宿主负责装载和检查，编码逻辑在 HIA 补丁里。

[候选](plans.json) 中 logic 的选择条件化简为 `c < d && (e <= f || f < a)`。比较 e 和 f 后，第一次条件比较失败时令 C 为零，第二次失败时令 C 为一。最终 LO 只选中满足上述条件的路径。late 原来的比较和全一常量改为进位选择。两个函数分别从 17 和 5 条降至 15 和 3 条。五项共 116 字节，原来 132 字节，含返回，未计对象头。指令数相同仍须单独测量执行时间。

## 复验

从 Runtime 根目录使用 [前一组工具版本和 Hepta 基线](../hia_flow_plans/README.md)，先执行其前端和证明。H 指向固定 Hepta 源码，W 指向新建的空目录。

```sh
D=experiments/hia_arm64_flags
node experiments/hia_flow_plans/run.mjs "$H"
node "$D/run.mjs" "$H"
python3 -IB "$D/check_flags.py" "$D/Frame.lean" "$W/Flags.lean"
lean "$W/Flags.lean"
```

116 项接受和 44 项拒绝须在两个 HIA 工具上同时符合预期。五份原 Core 和候选正文、25 份对象的哈希及偏移绑定在 [bindings.json](bindings.json)。位向量检查限制在这五个函数和有界路径上，要求每个输入均返回且返回值相等，每项指令变体均有可重放的反例。另用 [Lean 模型](FRAME.md) 验证帧性质。两者的对应关系、前端、外部求解器、操作系统和硬件仍有信任假设。此处没有证明通用内存程序、竞争、外部调用或任意 Agent 提案安全。

通过上述检查后，在原生 Linux ARM64 主机运行 [配对计时](../hia_flag_timing/README.md)。

```sh
mkdir "$W/o"
node "$D/run.mjs" "$H" "$W/o"
bash experiments/hia_flag_timing/bench.sh "$W/o" "$D/bindings.json" "$W/timing"
```

[上次观测](baseline/README.md) 保存改动前的数据。两轮计时方法不同，不能跨轮相除来计算提速。
