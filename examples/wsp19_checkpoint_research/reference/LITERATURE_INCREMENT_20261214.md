# Weight-Space Programming 增量核查：2026-12-14

本次增量是 **Bench the Weights 的原始论文与实际公开资源边界**。CoreTab 和 Weight-Space Programming Doesn't Need Transformers 已在 [RESEARCH_ADDENDUM.md](../RESEARCH_ADDENDUM.md) 覆盖，不重复算作新发现。对近期论文的版本页复核没有找到可验证的 12 月 12—14 日新版本；这是本次检索结果，不等于证明整个领域这三天没有新工作。未重新运行任何已有论文实验。

## 1. 新增论文：Bench the Weights

[论文 v1，2026-11-27](https://arxiv.org/html/2611.37936v1) 研究带人工注入缺陷的 42 个预训练网络，覆盖七个领域、约 1M—230M 参数。每题有 2—3 个可逆缺陷，修改不超过 3% 权重。Agent 使用 25 分钟工作时间与 50 次 CPU 前向；前向计算时暂停工作计时。最优报告结果是 GPT-6.2 Astra 平均恢复 80% 的损失性能、每轮解决 30—31 题，解决阈值为恢复率至少 75%。恢复率不是最终任务准确率。题目经过筛选，单独修一个缺陷的恢复率低于 20%，简单替代方案低于 50%。轨迹分析发现，一些 Agent 已定位缺陷，却在互补修改完成前撤销了正确的中间修改。这些结果支持对组合修复能力的研究；它们不直接证明对自然缺陷或全新能力的普适提升。

## 2. 官方资源：检查发布内容，而非发布日期承诺

读取了 [Rhine-AI-Lab/BenchTheWeights](https://github.com/Rhine-AI-Lab/BenchTheWeights) 官方仓库的 main 提交、完整递归树、README、branches 和 releases。

| 项目 | 固定观察值 |
|---|---|
| main commit | 57f94f81aa6e643b6c056830aef15ddcfc738403 |
| commit tree | 71b99604c40e54649bb4bf806dce7461309aed1e |
| README blob | c5038da355ada9ee344e78f94a5f1763a9dc83c4 |
| 完整树 | 67 个条目，truncated=false |
| 最近 push 时间 | 2026-11-24T18:10:51Z |
| 返回的分支 / releases | main / 空列表 |
| tags | 连接器不支持该请求；没有据此声称无 tag |

README 仍写着 12 月 1 日发布缺陷注入流水线、12 月 8 日发布 42 题，但该固定树没有 bug_injection/ 或 problems/，论文链接仍是占位符。已有运行框架、模型准备和验证代码。因此当前可独立检查框架，不能据此声称已取得论文那 42 份损坏权重、答案和数据。这个结论只针对已检查的官方快照，不声称作者在其他位置绝无资源。详见同名 JSON 中的完整路径清单及原始 API 地址；没有下载模型或运行其安全测试。

## 3. 已有论文的版本复核

以下只更新版本事实，不再复述已完成的源码审计、官方程序重放或训练对比。

| 论文 | 本次官方版本页观察 |
|---|---|
| [Scalpel](https://arxiv.org/abs/2612.17823) | v1，2026-12-11 |
| [UnWSP](https://arxiv.org/abs/2612.16657) | v1，2026-12-10 |
| [From Diagnosis to Repair](https://arxiv.org/abs/2612.14947) | v1，2026-12-09 |
| [NeuralOS](https://arxiv.org/abs/2612.11933) | v1，2026-12-07 |
| [FWSP](https://arxiv.org/abs/2611.34612) | v4，2026-12-07 |
| [OpenWSP](https://arxiv.org/abs/2611.36676) | v1，2026-11-26 |
| [WeightCode](https://arxiv.org/abs/2611.25476) | v2，2026-11-26 |

另核对了 [Doesn't Need Transformers 作者代码](https://github.com/effl-lab/Weight-Space-Programming)：main 为 c3324efa7e8aeec9ff7b7303094799b67a20793b，最近 push 为 11 月 21 日，许可证为 MIT。此处只记录代码身份，不将架构自由设计当作同一 Checkpoint 的原位修复。[CoreTab](https://arxiv.org/abs/2612.01168) 本次只取得主源检索摘要；直接正文访问失败，因此没有新增关于其全文方法或公开代码完整性的断言。

## 4. 对 Hepta 的推论与可检验边界

以下是本项目的推论，不是论文已验证的 Hepta 结果。

**完整方案的验收与中间搜索轨迹应分开。** 若两个编辑只有合并后才改善目标，要求每个前缀都提升任务分数会剪掉正确方案。Agent 可以在隔离候选上保留有因果依据的中间状态，但完整候选仍须通过既定验收、序列化后完整前向和回滚契约。不得把存在组合收益改写为允许已部署模型暂时退化；也不能在看到失败后放松已冻结的 WSP31 目标或保留约束。

**数学结构给出搜索边界，不自动给出全局最优编辑。** [ROBUST_GUARD_PROOF.md](ROBUST_GUARD_PROOF.md) 已区分动作间隔、策略保持与价值改进。两项互补修改可能共同改善，只是否定逐步单调性的必要性，不证明某个局部修复就是 NDU 全局最优。共享输入的跨 law 目标冲突、单 law 内隐藏表示别名、以及共享鲁棒价值的折中是不同问题。新 WSP33 只检查第一个；不能由它预先宣布单 law Belief 无法修复。

**程序重放成本必须与发现成本分列。** 已有官方编辑程序可重放，说明该编辑可执行；GPT 自主从权重定位缺陷还需要独立记录模型调用、候选探测、失败编辑与选择过程。把现成算法执行时间与梯度训练时间相比，不足以证明总研究成本更低。预训练成本、标签来源和是否曾查看评估集也应保持原来的报告边界。

**参数名字不能代替电路语义。** 本项目已有 resident 模型与 Hepta Neuron 研究模型的架构核查；实际 ACT/ESCALATE 读出不能仅因两个通道就解释为 Call/Put。解析算子正确也不保证表示、动作成本与端到端目标一致。与其对不匹配的张量反复训练，应先证明待修目标在当前输入信息、动作语义和参数约束下确实可达。

本增量不增加 Agent API 实验、论文模型重放、Checkpoint 前向、求解器调用或权重编辑。它也不把资料缺口、访问失败或等待时间算作新的科学结果。
