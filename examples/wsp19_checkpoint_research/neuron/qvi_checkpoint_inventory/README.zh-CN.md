# 最新主线可审计 checkpoint 清单：QVI 补充

本清单更新前面“尚未确证比 fit53 更晚的完整 Neuron checkpoint”的有限结论：**现已找到并实际核验两个完整、可追溯至原训练的小型 QVI 导出**。它们是 2026-12-08 的 PenDigits 分类模型，任务不同于 fit53；不会改写前面冻结的交易控制式 fixture 实验。

## 实际查到的证据路径

1. 当前已观察主线 [b49ecb2b7b88c95a855572b815bc514ac8413ca2](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/b49ecb2b7b88c95a855572b815bc514ac8413ca2) 包含 `codex-rs/hepta-neuron/src/hcsn_qvi.rs` 及 [hcsn_qvi fixtures](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi)。fixture README 明确将其称作 immutable research regression inputs，未启用生产模型。
2. 主线集成提交 [affef734b2d0dff55b3081ffa9f992d43de6926c](https://github.com/TrillionniumFoundation/hepta-private-ci/commit/affef734b2d0dff55b3081ffa9f992d43de6926c) 指向保留的实际研究 [c3a090dc05ece8a6c821cd9fc39fd489ec33d38b](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary)，集成的是 pure math/fixtures，不含独立 Agentd consumer 或生产授权。
3. 其中 `experiments/primary_training/ARCHIVE_MANIFEST.json` 给原始 training NPZ、数据、split、Torch 预测与恢复档案的逐文件身份。`audit/native_continuation/hcsn_qvi_native/{model_format.py,export_trained.py,fixtures/numpy_oracle.py}` 给完整格式、折叠和独立 NumPy evaluator 契约。主线 `TRAINED_EXPORT.json` 将两边绑定起来。

## 完整对象与未扩大的范围

| 对象 | 本轮实际检查 | 结论 |
|---|---|---|
| `trained_raw.hcsnq` | 1526 bytes、166 F64、原 seed271 selected NPZ 的166 FP32转F64及完整 header | 完整可重放；SHA 143327a7…b39299 |
| `trained_anchored_folded.hcsnq` | 1526 bytes、166 F64、恢复后 selected core、anchor/scale、折叠 readout | 完整可重放；SHA 0ceae27c…3f26 |
| initial seed271 中断时的 anchored NPZ | 全文件 bytes/SHA 随42个归档项核验；未当作最终母本 | 与恢复后 selected NPZ 身份不同，不能混用 |
| seed577/911 两份 raw、两份 anchored NPZ | 原 manifest 中的 archive/member 路径、长度、SHA | 仅列为可追溯候选；本轮未下载这两个归档或检查四个 NPZ schema，未新增实验臂 |
| PEN phase family | 由独立 `pen_export_audit` 工作审计 | 属另一模型和 evaluator，不能与 HCSNQ001 混成同一 checkpoint |

`INVENTORY.json` 给完整 SHA、每一候选的 archive/member 路径、实际检查层级与参数布局。`ARCHIVE_MANIFEST.source.json` 保留被读取的原始53,065-byte manifest，SHA cd04d9c9…88c6e。本次共实际核对两个归档的 78 个 regular members；未检查的候选不会借该计数被“批量认证”。

raw 与 anchored 的 166 个参数全部不同，头以外的 76 词也全部不同。这是两个训练结果加 anchored 的代数折叠，不是本轮无梯度修复的成效。两者均沿用原5999 fit/1495 development，原开发集做过 epoch selection；原 QVI 训练未包 official test。官方3498 test 曾用于另一 PEN 家族，须保持暴露说明。

## 为什么没有替换 fit53 实验

HCSNQ001 的八 boundary cell 与解析 law 产生八维 features，90-word readout 输出十类 logits。其网格/边界契约处理 local QVI field、delay FIFO、new-frame reset 和质量守恒，但 evaluator 的目标是手写数字 CE/准确率，没有市场 Belief、Continuation Q、Call/Put 控制或 NDU 全局交易价值。它能为“解析结构上的固定特征直接解”提供实际 checkpoint，不能替代 fit53 对状态、动作和两个生成 law 的验证。

新增固定实验在 [qvi_readout_audit](../qvi_readout_audit/README.zh-CN.md)：先原1495 fixture 复算，再两个母本的固定90/10/80-word支持对照。初稿写入时最近读取的provider观察为RUNNING，尚未获得completion。现已收集完整十臂并通过两个原1495 fixture；实际结果见 [完整报告](../qvi_readout_results/README.zh-CN.md)，八个编辑臂均未提高分类质量。原协议及source冻结不变，inventory只增加完成状态与结果身份。

这是一份沿实际 source/README 链接的有界 inventory。它不声称扫尽仓库、设备，或证明没有其它更晚的完整 checkpoint；也不将最新代码 ref 与实时训练权重身份混同。
