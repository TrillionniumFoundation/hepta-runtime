# ARM64 直线指令的标志依赖与寄存器保持

[Frame.lean](Frame.lean) 是 [Hepta bd83e57e 的 RegFrame](https://github.com/TrillionniumFoundation/Hepta/blob/bd83e57e522d5717e22e8b2bd2aded9208f0caaa/experiments/hia_arm64_leaf_frame/Frame.lean) 的独立扩展。两者均使用命名空间 RegFrame，请在独立目录中编译。解码器先检查原有模式，保留原来的 32 位字上界。新增三种位型。

| 指令 | 掩码与固定值 | 允许读取的标志 | 操作和结果 |
|---|---|---|---|
| ADDS Wd,Wn,Wm | `ffe0fc00 → 2b000000` | 不读取 | 用旧源寄存器计算，写入和的低 32 位，更新 Z、C，级别变成 2 |
| SAT.HS Wd,Wn | `fffffc00 → 5a9f3000` | 必须为 2 | CSINV Wd,Wn,WZR,LO。进位时写入全 1，否则复制 Wn。标志保持不变 |
| CCMP.k Wn,Wm,nzcv | `ffe00c10 → 7a400000` | 必须为 2 | 条件成立时比较两个旧的 W 值，否则使用立即数中的 Z、C。级别变成 2 |

ADDS 的 Z 表示截断后的和为零，C 表示两项无符号自然数之和至少为 2³²。CCMP 的条件只允许 0、1、2、3、8、9，依次为 EQ、NE、HS、LO、HI、LS。比较时 Z 表示相等，C 表示无符号大于等于。四位立即数 0 到 15 的第 2 位为 Z，第 1 位为 C。N、V 对允许的条件不可见。CCMP 的两项源即使在条件不成立时也必须已定义。TST.1 只给出级别 1，不能使 SAT.HS 或 CCMP 通过检查，包括 CCMP.EQ。

## 命题

`RegFrame.sound` 仍然证明 `accept n words = true → contract n words`。起始时只假定前 n 个 W 参数一致，n 在 1 到 6 之间。WZR 始终可读，写入仅限 W0 到 W9。至多 257 个指令字，最后一条必须恰为 RET X30。模型的两次运行都到达返回点，各自使用初始 X30，保持各自 X10 及以上寄存器、栈指针与存储，且 W0 相同。不会强制 X0 高 32 位相同。

新指令在 preserve 中证明单步保持，在 transfer 中证明已定义寄存器和可见标志的一致性。ADDS 合并同值写入与标志替换，SAT.HS 和 CCMP 从级别 2 得到旧标志一致。原有 walk 对整段归纳，具体测试没有作为 sound 的前提。

## 验收

使用 Lean 4.19.0 和标准库，在 Runtime 根目录运行。

~~~bash
set -eu
cd experiments/hia_arm64_flags
lean --version
lean Frame.lean
~~~

要求 Lean 成功完成，检查最后的 `#print axioms RegFrame.sound`。原模型的预期依赖为 `[propext, Quot.sound]`。saturatingPair 和 chainedCompare 分别把具体指令字的内核判定交给 sound。另有六种条件串接的接受例，16 个拒绝例，以及 12 个数值和标志检查。指令示例覆盖了先写后读、缺少完整标志、未定义寄存器、带移位的 ADDS、其他 CSINV 形式、条件与保留位。可以在独立文件中导入编译好的 Frame 后继续用最终指令字检验特定函数。

这份证明以所写的解码和操作模型为前提。它不认证输入计划的业务语义、指令字从对象中提取的过程、真实 CPU 解码、链接、加载、异常、时序或整机。它也没有证明所有输入上的饱和加法数学规格。旧版 Hepta certify.py 绑定旧模型的摘要，不能直接用于本文件。
