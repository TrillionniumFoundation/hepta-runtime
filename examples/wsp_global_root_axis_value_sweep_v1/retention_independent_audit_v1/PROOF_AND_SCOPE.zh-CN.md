# 已完成三轴扫描：原件留存与独立汇总审计的证明范围

状态：源级准备，尚未执行本包的归档或算术审计。原科学任务是 ROG `1a27abc5651-10ced-1e172`，本包不得重放该任务。

## 1. 原件与控制链

冻结科学源为 Runtime commit `e04a5f1b1db837b22a876fe6c40819f231ebd97b` 的 `examples/wsp_global_root_axis_value_sweep_v1`，原 GO 为 `6ed996b1bf9a03b621b18705609100b6997b6562`。实际请求明确指定：

`/home/qian-qi/wsp_global_axis_root_value_20261215_5177_v1/value_sweep_attempt_v1/evidence`

使用上述已观察路径；不使用早期消息简写的 `sweep_attempt_v1`。原 H 状态已只读回收为 succeeded、exit 0、output_complete、output_durable、terminal_publication_confirmed；原 owner 记载 child 已回收。这里的已完成状态属于原科学任务，不是本次新审计的执行结论。

归档对象固定为 178 个文件、4,718,494 原始字节：79 个运行文件（74 个 evidence 和 5 个 owner/log）、22 个冻结源码、1 个原请求以及 76 个原输入角色。65 个文件进入公开 ZIP，113 个文件进入私有 ZIP。两个新容器使用 ZIP_STORED，原成员逐字不变；固定 ZIP 元数据不声称恢复原 filesystem metadata。所有原 gzip 成员按原压缩字节保留。归档步骤不解码图或数值数组。

公开 manifest/COMPLETE、原 owner、原 H 状态及实际请求构成控制链。输出归档完成后必须对新 ZIP 全成员读回核 CRC、size、SHA；随后还须根节点取回并核对新 H 终态。仅有 COMPLETE 文件不足以宣布本包成功。

## 2. 有限 binary64 word 的覆盖证明

令 M=0x7fefffffffffffff。只考虑有限 binary64 的 64-bit words，排除 NaN 和 infinity。负 word 的 rank 为 M−magnitude，非负 word 的 rank 为 M+1+bits。其逆映射分别恢复 sign bit 与 magnitude。两端覆盖负最大有限数到正最大有限数；−0 和 +0 是相邻而不同的两个 word。

该 rank 上的实数值非递减。对父 bias 的精确有理值 b，固定原盒子 [b−1/16,b+1/16]。检查闭区间两端 word 的值属于盒子，且存在时前一 rank 的值严格小于下界、后一 rank 的值严格大于上界，即可证明该 rank 闭区间包含且仅包含全部合法有限 word。不能把大 rank 先经 JavaScript Number 再恢复；本包原 JSON 字节保持不变，执行时只由 Python int 解析。

原事件 key k 定义为该状态切换到新动作的第一个 word rank。因此在 key 本身使用新区域；`bisect_right(keys,k)` 的约定与原 first-index tie 证书一致。本包不重新证明每个动作阈值，而是绑定原事件证书及其 SHA。

合并后的区域依次是 [lo,k1−1]、[k1,k2−1]、……、[km,hi]。本包独立检查每个区间非空、相邻端点恰差 1、首尾相等、区域长度之和等于完整盒子长度，并检查全局 keys 恰为所有世界局部 keys 的并集。这样不会漏掉 tied boundary，也不会重复计入某个 word。

## 3. 原局部根轨迹到全局目标

本包读取 32 个原 local_roots gzip，校验世界、原 prepared/events 角色 SHA 和两 law 对齐。每个 world × axis × law 是一条固定局部轨迹，共 192 条，包含 6,062 个保留根值。每条轨迹的父 rank 所在区域须与原 Stage A 的精确根值相等。

对一个全局区域，所有世界的局部事件 rank 在区域内部均不发生变化。对区域左端与右端计算的局部区域 index 必须相同；因此每条保留轨迹只需取相应常值。随后独立用 Fraction 汇总 64 个根值，按 16 个世界求四组平均，再取四组等权平均，等价于 64 个根值的算术平均。

本包逐项比对三个轴的全部 1,750 / 858 / 330 个区域，合计 2,938 个区域、188,032 次保留根值代入和 11,752 个组平均比较。所代入的是已保留的根值；不重新计算任何 Bellman 递推，也不重新生成图、策略风险或 H。因此：

- 证明的是保留局部轨迹在完整 word 区域上的覆盖、聚合、最优值和选序。
- 原局部轨迹本身是否由正确 DP 得到，仍依赖已冻结并审阅的原科学源码、原回执及原证书。
- 原 first-index 阈值几何同样作为有明确 SHA 的先验依据；本包不解码原 prepared/events 图做第二次扫描。

这个边界避免将独立聚合审计误称为独立的模型收益实验。

## 4. 代表点、两个零与 top 2

每个区域的代表按原合同定义为 parent_rank 在该闭区间内的 clamp。rank 顺序对数值非递减；若父 rank 在区间内，父 word 的距离为零；若在左侧或右侧，相邻一端实现最小绝对数值距离。因此 clamp 是合法的最近父参数代表。

须区分最小数值距离与所有 word 上的完整次序。−0 和 +0 的数值相同而 rank 不同。若把合同擅自改成对每个 word 都最小化完整的 (-J,|delta|,axis,rank)，clamp 未必选择并列时较小 rank 的 −0。本包采用并验证的是已冻结的合同：每区域先取一个 clamp 代表，再对这些代表按 (-J,|delta|,axis,rank) 排序。它不宣称解决另一个未冻结的全 word tie-break 问题。

独立审计收集全部正增益区域代表，统一排序，然后按三个 bias 的精确原始 word tuple 去重，最多选两个。−0/+0 不用 float equality 合并。它不直接信任 producer 每轴保存的 top 2。

对本合同，producer 仅保留每轴 top 2 足以给全局 top 2：严格正增益代表不可能是全父 word；来自两个不同轴的非父单轴 tuple 不可能完全相同；同轴不同区域的代表 rank 不同。因而被某轴前两位压在后面的点不可能进入全局前两位。新审计仍以所有区域独立排序来实际核对这一结论。

## 5. 原 12 点锚定

原 Stage A 已保存 12 点各 64 个精确根值。审计使用每点原 proposed_word_hex 所确定的 exact rank，从当前局部根轨迹查对应值，并逐条比较 12×64=768 个原根值。同时核对这 12 个点均在冻结闭盒子内。该检查不重新求策略或风险，是两个已经存在的结果集合之间的精确一致性审计。

## 6. 不扩大原科学结论

原科学报告的 A 目标约 0.150849844167147，三轴并集参考最大值约 0.191423864855176，差约 0.040574020688029，两个代表均为 READ 轴。这些是根节点提供的原报告摘要，不是本包尚未执行的审计输出。新审计不以这些十进制值作通过阈值，而是逐项比较原 Fraction 文本。

即使新审计通过，它也不证明实际 NumPy Actor 选择一致、风险门通过、三个 bias 联合最优、fresh holdout 改善或生产采用。原完整 forward/risk 的后续阶段须另有冻结合同。尤其不要把参考轴最优直接当作服务模型或 pocket4 ACT 修复。

## 7. 执行预算与失败

本包提供两个独立 create-only 请求：retain 为 1 CPU、256 MiB AS、15 CPU 秒、20 秒验收、25 秒 alarm、35 秒 H；audit 为 1 CPU、512 MiB AS、45 CPU 秒、60 秒验收、70 秒 alarm、80 秒 H。输出分别最多 16 MiB 和 4 MiB，文件原始读取总量每次最多 48 MiB，gzip 解压总量最多 64 MiB。程序只读取固定路径，任何原 SHA、版本、源码文件集、元数据或固定计数不匹配都失败。

验收时刻在结果/manifest/COMPLETE 的 fsync 前；收尾仍受 alarm 和 H 窗口约束，不能把验收时间宣传为全部落盘时间。需同时取得权威 H 成功终态、输出完整/持久以及原文件读回。未知状态仅观察原 job 和固定输出目录，不重复执行，也不改 key 试到通过。

目前新包的 AST、测试、算术审计、归档进程、DP、forward、native、solver 和训练执行均为 0。源级检查与原件只读读取不属于这些科学执行。
