# 组合证明第一轮：七条引理通过，模环引理超时

## 实际结果

本轮没有得到最终 Core-to-ELF refinement 证明。六条具体字等式和一条通用严格无符号比较等式均返回 UNSAT。第一条模环引理在预先固定的 2 秒 timeout 内返回 UNKNOWN，程序立即停止；该引理未被应用，三个最终查询均未运行。

| 新求解义务 | 结果 | CPU 秒 |
|---|---|---:|
| upper hinge | UNSAT | 0.107749024 |
| lower hinge | UNSAT | 0.109420932 |
| middle hinge | UNSAT | 0.034644931 |
| absolute word | UNSAT | 0.019396334 |
| trade direction | UNSAT | 0.003539845 |
| admitted mask | UNSAT | 0.004038690 |
| generic strict unsigned | UNSAT | 0.013282623 |
| first modular equality, positive a!36 | UNKNOWN | 1.968068370 |

外层实测子进程总 CPU **2.899465 秒**、墙钟 **3.098468962 秒**，包含导入、输入核验、求解和持久化。`run/RESULT.json` 中的 CPU 2.495038846 秒、wall 2.634117289 秒仅为 DurableRound 创建之后的窗口，不包含前面的导入与 `checked_inputs`。90 秒进程 CPU 硬限覆盖整个子进程。

实际 8 次 solver check 全部返回，最后一个为 timeout UNKNOWN；没有悬而未决的 solver call。完成的六条字级等式已对正例 goal 做同余替换，随后模环引理失败，因此没有宣称该中间 goal 已获证明。

## 精确的剩余问题

保存的 `ring_00_positive_a_36.smt2` 表达式为 `NOT[(L=A)=(A=L)]`。这里 L 已是一个任意字变量，但 A 仍是若干任意字的常数乘法和加法。其逻辑上只是相等关系对称性；当前抽象粒度使求解器仍可能展开 A 内的位向量运算。本轮不再增加 timeout，不在原身份下重试。

后继若另行批准，应把整个 A 和 L 都抽为任意字，证明通用 equality symmetry，再精确实例化；STOP 变形也应使用局部加法/消去等式的显式证明链。它属于新的后处理算法修订，不能回填本轮 UNKNOWN。

## 证据与范围

源和原查询在执行前已封存，压缩包 76,930 B，SHA256 `f67f78c6630d0be70f7c443b753d6f5a40bdda3a0224df3ab1716a767ed8d8d1`；ROG 原任务 `1a2adb2528f-d253-274e1` 已确认文件 durable，执行前完成回读。协议 SHA256 `81811b3eb2da57e3d3b04924158231cc49e841bb728f74392d39f8bfdc0f3d58`。

全部旧查询、旧三个回执、Core、对象和 ELF 原字节未改变。四个历史已完成义务只按原始 query/subject/source/solver pin 复用，没有新增求解。Z3 完整 Python binding 和 libz3 身份与旧回执逐字相同。当前 live admission 不变；本轮没有 native execution、模型前向、DP、梯度、抽样或策略编辑。
