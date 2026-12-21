# Pocket PRICE 原32行 NOOP＋循环置序：原资源门拒绝的实际终态

## 结论

本次唯一事件在原 heavy-lease 准入检查中被拒绝，模型 worker 尚未派发。实际 NOOP、CYCLE、encoder/model forward 均为 **0**；没有产生选项位置效应、数值兼容性或模型质量结果。拒绝不是数值失败，更不能据此判定模型对选项位置不敏感。原事件永久保留为 `REFUSED_BEFORE_MODEL_WORKER_DISPATCH`，没有自动重试，没有放宽 PSI、内存或优先级门。

实际事件键为 `wsp4e1f-price-fixed32-noop-cycle64-20261221-v1`，原持久任务 `1a296fc9f28-d253-25a1`，明确 `exit_code=1`。原持久输出已完成、未截断；stdout 为 0 B，stderr 为 1,868 B。终态目录只有 9 份 owner/control 文件，全部完整读回并逐字哈希验证；没有 worker 输出目录。

## 观察时点与准入原因

原设备准入记录时间是 **2026-12-21 05:04:29.010 UTC / 2026-12-21 00:04:29.010 America/New_York**。内存、PSI 与队列来自顺序读取，不能当作同一原子瞬间，更不是报告阅读时的实时状态。

| 原始观察 | 数值 / 状态 |
|---|---:|
| 唯一拒绝原因 | `HOST_FULL_MEMORY_PSI_PRESSURE` |
| full-memory PSI avg10 | 0.98 |
| full-memory PSI avg60 | 1.09 |
| `MemAvailable` | 13,935,087,616 B |
| 原最低可用内存 | 8,589,934,592 B |
| 待评估 / 当前可行待评估任务 | 0 / 0 |
| automatic trading | false |
| 中断其他已存在 worker | false |
| heavy lease 实际取得 | 未到达该步骤 |

可用内存超过原 8 GiB 门，不代表整体准入通过；本次明确由原 full-memory PSI 门拒绝。报告不推断压力来自哪个进程，也没有暂停、清理或终止其他用户进程。原源及门的身份保留在私有 `owner/GUARD_SOURCES.json`，统计规则未修改。

## 预先冻结的研究问题仍未获得新结果

准备方案固定原先已曝光的 32 条 PRICE 训练行，先做 32 个原序 NOOP 并逐字段验证原保存的 F32 激活、logits、概率和原 slot argmax，再做同一 32 行的固定循环置序。指令与行情 state token 保持原字节，七个完整选项片段循环移动；不是重新分词、重新造标签或训练权重。

预定 CYCLE 的 slot→canonical 映射为 `[1,2,3,4,5,6,0]`。分类先按实际 slot 的 first-index argmax，再映回 canonical；概率、CE 和 Brier 才使用 canonical 重排。R2 在执行前修正了并列最大值处理，其他 7 份科学源未变。冻结人工例中一个历史名称涉及 canonical 0/1，但其 NOOP 实际并列集合是 0/6；保存的数组和实际判定正确，原资格记录没有事后改写。

本次拒绝发生在这两组前向之前，因此 NOOP 容差门没有被实际验证。数据仍是原训练行，不能称新 holdout；ACT 真值、准确率和成本保持 null，不能复用原 ACT 标签。即使将来完成，该单一固定置序也只能提供描述性位置/上下文敏感性对照，不能自动区分选项文字、位置和上下文机制。

## 实际执行与费用边界

| 项目 | 实际次数 / 成本 |
|---|---:|
| 科学 owner 启动 | 1 |
| 模型 worker 派发 | 0 |
| 模型加载路径进入 | 0 |
| NOOP / CYCLE forward | 0 / 0 |
| 梯度步 / 新权重候选 | 0 / 0 |
| 自动科学重试 | 0 |
| outer-owner self CPU | 0.044283718 s |
| outer-owner wall（through systemd-run return） | 0.581943428 s |
| 成功纯 I/O staging self CPU | 0.089965800 s |
| 成功纯 I/O staging wall | 0.347334582 s |
| 原 controller 总 CPU / 整个科学事件总 CPU | 未记录，null |

原失败分支只保存 outer-owner 的自身 CPU；它没有提供 controller 的总 CPU。不能把 0.044283718 s 当作整个事件 CPU，也不能把未记录的成本填成 0。两次未提交的大块上传超时成本同样未知，与模型执行次数分别保留。成功 staging 的上述计时结束于其回执序列化之前，不冒称完整端到端开销。

## 源、输入和失败链保持完整

冻结科学源在 runtime 固定 commit `3f06cf505ca72871456eae88dddcbc92e185acd1`，16 个公开准备文件已经固定 commit 全文读回。最终请求 SHA256 为 `fdf2b1c497409478386dc3e70b478d5299bdddfcadd24385911237a08108b96e`；root release 为 `e82a0fac10f5c98cdecb3de8213aeb220c447c6038a2d1378a64f07cc6f446d7`。424 个原输入共 2,435,448 B、8 个科学源、binding、输入清单和请求共 435 个目标内容文件，另有最后写入的 `STAGING_COMPLETE`。

首条大 ZIP 上传在 offset 1,114,112 发生超时；同 upload ID、同 offset、同字节调解也超时。两条原状态均保留为未提交上传历史，commit 次数为 0，原 installer 从未执行。随后独立纯 I/O 路线复用远端原 capture 中 418 个既有文件，只传其余精确冻结文件；全部 435 个最终成员逐 SHA 验证，436 个含完成标记的目标文件全读回。此操作没有重新捕获，也没有更改科学请求。

最终预执行包在科学启动前已保存 Library，SHA256 `87aea14c2faa0e0a72a57e0febbcee0735bd750944dfd178411f40fbfbb11856`，3,881,834 B，516 成员：

[Hepta_PRICE_Option_Cycle64_Final_Prelaunch_20261221_R2.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-1b55b33e13a48191a6e10aeec3a41290_8da960a3c0b48191a74898256d846263&account_id=personal)

同目录 `ACTUAL_EVENT_RESULT_PUBLIC.json` 给出 9 份原终态文件的完整字节数与 SHA；`verify_saved_failure.py` 只核保存字节和计数，不调用远端、框架、模型或原 owner。完整实际私包另有 `PRIVATE_ARCHIVE_REFERENCE.json`，公开报告不包含原始设备状态和输入内容。

## 后续边界

此次事件已经结束。后续仅在独立只读观察确认原资源条件实际改善后，才可准备一个有新身份、保留相同科学代码与原阈值的事件。不能以更换 key 隐藏本次失败，不能从这次拒绝伪造 64 个预测，也不能通过放宽准入来完成实验。
