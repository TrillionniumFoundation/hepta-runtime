# Pocket4 实际模型与训练状态审计

观察时间：2026-12-21 11:47，America/New_York。依据本次认证只读主机访问、控制器状态、行情 readiness、实际 safetensors 文件与训练记录；不能将该时间点的观察自动延伸为后续状态。本公开摘要不包含主机地址、账户路径、凭据、原始模型参数或行情原件。

## 当前状态与有效验证缺口

训练控制器报告 `ADMITTED=0, RUNNING=0, COMPLETED=114, FAILED=2`，状态为 `HOLD_NEW_TRAINING_FORWARD_WINDOW`。发现 trainer/evaluator 的资源守护进程，但该时点没有正在执行梯度更新的训练 worker。阻塞原因为 `HOST_FULL_MEMORY_PSI_PRESSURE` 和 `TRAINING_AND_FORWARD_WINDOW_DO_NOT_FIT`。

114 个已完成任务不代表顺序累积了 114 轮更新：原记录表明每个 job 从同一个 configured parent 开始，并重置优化器。旧 MLP 训练开关为 false。

行情 readiness 报告 24 个窗口均不可用、0 个可用，最近原始报价为 2026-11-03 23:59:12.990（纽约）。最新候选的状态是 `REQUIRES_INDEPENDENT_FUTURE_EVALUATION`，未来评估记录为 `NO_FORWARD_TRIAL`，未来观察数为 0。因此，目前的输入链路和独立未来验证缺口不能靠编辑权重关闭。

## 实际基础模型与 adapter

基础模型 revision 为 `e4e9ddf21a7b1903b7acffd8814ad4307bf63a67`；safetensors 文件大小 643,835,514 字节。header 中有 170 张 tensor：169 张 F16、1 张包含 3 个元素的 F32 temperature。全部存储元素为 321,908,998，F16 元素为 321,908,995。此次核验了完整 header 的结构与独立摘要；没有把 header 摘要冒充完整基础模型文件摘要。

| 工件 | 大小 | Tensor 数 | F32 参数数 | 完整文件 SHA-256 |
| --- | ---: | ---: | ---: | --- |
| 配置父 adapter | 9,572 B | 4 | 2,313 | `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73` |
| 最新候选 adapter | 9,988 B | 6 | 2,379 | `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |

最新候选 ID 为 `8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a`。候选 adapter 最后修改时间为 2026-11-04 17:17:07（纽约），与本次 controller 指向一致。父、子完整 adapter 已分别复制、核对摘要；没有改动线上权重。

| 候选 tensor | Shape | 存储参数数 | 训练记录中的变化数 |
| --- | --- | ---: | ---: |
| `model.act_head.2.A` | 1×64 | 64 | 35 |
| `model.act_head.2.B` | 2×1 | 2 | 2 |
| `model.scorer.1.A` | 2×768 | 1,536 | 1,536 |
| `model.scorer.1.B` | 4×2 | 8 | 8 |
| `model.scorer.3.A` | 1×768 | 768 | 669 |
| `model.scorer.3.B` | 1×1 | 1 | 1 |

必须区分三个口径：父子共有的 4 张 tensor 有 **2,214 个实际存储词发生变化**；ACT 的两张 tensor 为新增张量，共 **66 个存储参数**，父 adapter 没有对应存储词；训练报告的 **2,251 个变化参数 = 2,214 + ACT 35 + ACT 2**。不能把新增的 66 个存储参数全部计作训练过程中发生变化的 66 个参数。训练记录另报告展开后的 3,968 个有效坐标变化，含义也不同于 factor 参数计数。

六张候选 tensor 均为有限 F32。以实际 F32 值精确扩展到 F64 后计算未缩放的 `B@A`，ACT 子矩阵数值 rank 为 1；scorer.1 子矩阵 rank 为 2，但**子矩阵减父矩阵的差 rank 为 4**；scorer.3 差矩阵 rank 为 1。这里使用相对阈值 `1e-10`，未假设实际 runtime 的 LoRA scale。这些是存储因子的结构诊断，不是电路理解、预测提升或交易收益证明。

可编辑 tensor 目前集中于 scorer.1、scorer.3 和 act_head.2。不能仅凭名称就断言主模型已有分别对应状态表示、First-Passage/Reset、Call/Put、Belief、Continuation Q、NDU 六个数学组件的独立可编辑电路；必须补齐源码依赖和实际激活的对应关系。

## 最近训练指标的边界

最近候选记录 64 个 PRICE 优化器步，32 个唯一训练样本，4 个 epoch，每 batch 2 行；ACT 阶段 80 次更新，40 个唯一 action 标签。总墙钟约 100.904 秒。

| 同一训练集指标 | Parent | Candidate |
| --- | ---: | ---: |
| Multiclass Brier | 0.9836789630 | 0.9829791058 |
| Cross entropy | 2.3527059890 | 2.3504293710 |

这些数值来自训练行，不是独立验证集。解析 Brier 校准产生的 `model_weight=0.0397510467570488`，上限为 `0.09029649466914888`；这说明有实际闭式校准输出，不能据此判定端到端收益已改善。

## 新增实验可用的真实数据

已取出历史 `features-targets.npz`，2,676,944 字节，完整 SHA-256 为 `3fb0a0bf21bd6c17e78bbc6125a2a505b7e645d950983f00db18d4591b2b6038`。数据为 70,612 行、24 维有限 F32 特征、7 类标签。类别数为 `[92,4128,12486,37605,12107,4067,127]`；anchor 严格递增，覆盖 2025-10-16 01:05 UTC 至 2026-10-16 20:55 UTC。标签为后续五分钟 close 变化，边界为 `[-10,-3,-1,1,3,10]` bps，成熟时间为 anchor 加 300 秒。原契约标记为修订后的历史数据，不能作为当时的前瞻记录。

原脚本的小模型为 `Linear(24,32) → Tanh → Linear(32,7)`，共 1,031 参数，body 800、head 231。本次可用资料中没有恢复可核验的历史 fold checkpoint；检索存在部分权限错误，因此不宣称它在所有位置绝对不存在。之后对这份数据的训练与直接编辑实验必须标记为**新建基线**，与 Pocket4 当前的主模型和既有历史 fold 模型分别报告。

原始权重、原始数据、服务配置和活动训练进程均未修改。完整只读原件保存在私有证据包，本摘要供源码仓库审阅。
