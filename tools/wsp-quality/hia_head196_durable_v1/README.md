# head196：真实九臂质量拒绝与 HIA 逆写持久循环

本组件已把新的 head196 HIA 内存核接入原封不动的 failure_recovery_v1 宿主持久事务层。**实际 joint-QP 候选经原生正写并发布到隔离 ACTIVE 文件，真实九臂统计的两组同向下界分别返回 mask 30，随后真实 HIA 逆写恢复全部 2,208 字节父工件。** 十个场景、19 次实际 HIA 调用全部通过。

本阶段不改变任何九臂终点或统计结果。质量失败保持失败；该持久循环没有采用或生产发布 API。

## 精确模型和两核身份

| 对象 | SHA-256 |
| --- | --- |
| E6 父 gzip | da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d |
| 固定 joint-QP gzip | 73e26f82a2739699d8bd87c51cf694fe56d3e5c55ed19c606454c73cd7b916c1 |
| 新父 typed 工件，2,208 B | 00ffd72514932ca02b96c48659daffc8b7928cf3838e4f53b958309a1cd86901 |
| 新候选 typed 工件，2,208 B | 1f8aac0c95384273fdfabbfbdd1c0e0cb6351c1b6d7f46bdb93ed877cb2b69f5 |
| 参数 ELF，17,760 B | 32e0facb37a3ac76e8da2c5c09e98cdf618d2a78a6e378419c9c4aec4eba0dfd |
| 质量 ELF，13,720 B | 0ec33c255385152f08616d2304df9da89e7ce7ba9aae1aecccd69554ddcfee8c |
| 未修改的宿主 RecoveryStore | 22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e |

head196 包括 147 个 Q 参数和 49 个 Belief 参数，实际改变 164 个词、1,152 字节。640 字节共同头之后是 1,568 字节 F64 payload。该布局已在前一组件中与完整原始 checkpoint 逐字段及 canonical JSON 绑定。本轮正常恢复核对全部 196 词和完整 typed 文件 SHA；没有把旧 1,656 字节 head147 工件当作新的候选。

## 使用已登记方向，保留两种模型律

质量输入来自九臂实验已登记的 (joint_b17_q, e6) 比较、pooled cohort。learned 和 independent 两个 law 都保留，并实际分别调用同一 HIA 质量核。不是从另一比较方向的单向界取负数。

| 输入 | 改善方向 |
| --- | --- |
| mean | candidate − parent |
| risk | parent loss CVaR95 − candidate loss CVaR95 |
| calls | parent expected task decisions − candidate |
| J | candidate − parent |

统计族为 **109,080 个坐标、512 个 IID/OOD 配对样本、familywise alpha=1/1000**。方法源码 SHA 为 410e0078dba6f6f7cb64954e00410b89c84cca1669eaee1dac65ddb0dcb02a8f。完整报告 SHA 为 3db41c81437f315226a2c7692ca66ce13d50fbff3f0852d24debc95fefcc800e；数学代理原向导出包 SHA 为 8a346a03e718133702dca6643351a3d488d9ef66cdeb9e3668e09bf8c9406c76。

适配器核对导出行与完整原始报告相等，核对绑定文件、方法源、模型、freeze/start/result 身份及真实整数纳秒。模型冻结时间为 1798348196770163772，新留出开始时间为 1798348291136963895。canonical binding SHA 与实际带换行的 binding 文件 SHA 分别核对。

两组四个下界均为负。既有 v3 codec 将下界向负无穷舍入到 F64，J 最低改善取零，scope=2；实际 HIA 返回 **30=mean 2 + risk 4 + calls 8 + J 16**。负置信下界本身不证明相应真实差值为负；它表示本次共同非退化门没有被证明通过。

本阶段创建的是对已完成冻结实验的传输 contract，没有声称这些新 JSON 文件在旧实验之前已经存在。external_statistical_validity_verified=false、deployment_authorized=false 始终保持；输入绑定和正确舍入不能自行证明采样独立性或环境模型正确性。

## 正常循环和五类失败路径

正常循环依次执行原生 forward、宿主 prepare/publish、learned 质量调用、independent 质量调用、原生 inverse、宿主发布和完整父字节回读。每次原生调用先保存独立、fsync 的收据；binding 将 forward 收据、两核身份和同一个 journal transaction ID 关联起来。

| 场景 | 参数 HIA | 质量 HIA | 最终恢复/拒绝 |
| --- | ---: | ---: | --- |
| 正常实际质量拒绝 | 2 | 2 | 原生 inverse 字节由宿主持久发布 |
| 候选发布后受控异常 | 1 | 0 | host snapshot |
| 实际 HIA inverse expected 校验失败 | 2 | 2 | inverse 返回 Core 2；host snapshot |
| inverse 完成、父文件发布前异常 | 2 | 2 | host snapshot |
| 自建进程在 ACTIVE=candidate、journal=prepared 时 SIGKILL；新进程恢复 | 1 | 0 | 只使用持久 journal/snapshot |
| 坐标 195 的 expected mismatch | 1 | 0 | Core 2，发布前拒绝 |
| 坐标 195 的 replacement NaN | 1 | 0 | Core 3，发布前拒绝 |
| 旧 head147 artifact 长度 1,656 | 1 | 0 | Core 1，发布前拒绝 |
| 旧 expected 长度 1,176 | 1 | 0 | Core 1，发布前拒绝 |
| 旧 replacement 长度 1,176 | 1 | 0 | Core 1，发布前拒绝 |
| 合计 | 13 | 6 | 十个场景全部通过 |

五个候选曾实际发布，全部恢复；五个输入拒绝路径均没有建立 journal/snapshot，ACTIVE 的 inode、mtime、大小和完整内容保持。SIGKILL 对象是测试自身创建的子进程，实际退出信号为 −9；新恢复进程只接收事务目录，没有接收 fixture 或 ELF 路径。

正常循环先有一次 provided_exact_parent 真正发布 native inverse 字节，context 退出时随后执行 already_parent 幂等核对。因此最后 journal 的 backend 字段是 already_parent；真实 native 恢复依据前一条事件及对应 HIA inverse 收据，不以最后一个标记替代整条证据链。

## 成本、复核和复现

外层完整新 Python 子进程，包括导入、全部 fsync/回读及被等待的 crash/recovery 子进程，使用 **0.465724 CPU 秒、0.481114586 wall 秒，峰值 RSS 15,616 KiB**。退出码 0、无 stderr、没有外层强制超时。内部 0.207849864 CPU 秒是完整进程总量的子集，不能相加。此前 708 次内存资格、13 个旧宿主故障场景、模型求解及九臂实验均未重跑，也不计入本轮成本。

事后只读复核再次核对全部源/输入身份、19 个原生收据、6 次同向下界和保守舍入、5 组 journal/binding/snapshot 及所有最终父文件。该复核不调用新 native，不重新估计统计量。源码和 READONLY_SCOPE_REVIEW.public.json 一并保留。

复现依次执行 prepare_quality_packets.py、run_with_cost.py 和 review_cycle.py。参数分别为：

- prepare_quality_packets.py：--origins 指向冻结统计源，--inputs 指向新的输入目录。
- run_with_cost.py：--inputs 指向固定输入目录，--out 指向新的隔离运行目录，--receipt 指向新成本文件。
- review_cycle.py：--root 指向组件根，--output 指向新复核收据。

当前 reviewer 针对组件根下的 run_v1 进行只读核对；复现时将新 run 置于新的组件根 run_v1，避免覆盖本轮证据。所有代码和失败路径使用独立研究目录，无生产模型或服务更新。

## 已审查的证明与恢复范围

参数写入与逆写由 HIA 机器码执行；锁、snapshot、journal、fsync 和文件替换由未修改的宿主 RecoveryStore 执行。新目录里的异常资格闭合了 head196 原生接口接入这些持久恢复路径的具体缺口。

当前独立 Safe Core profile 不覆盖本参数核的循环和三个借用区间，708 次有限测试不能替代全输入 ISA refinement；调用方仍需提供活跃且尺寸正确的分配并避免并发修改。恢复实证覆盖指定的进程异常窗口，不是任意断电、硬件故障或所有文件系统的耐久性证明。宿主层对未知 ACTIVE 或损坏 snapshot 保守拒绝，不承诺覆盖敌对写者。恢复对象是 head196 typed 文件，完整 gzip/JSON checkpoint 的生产发布没有在这里执行。

