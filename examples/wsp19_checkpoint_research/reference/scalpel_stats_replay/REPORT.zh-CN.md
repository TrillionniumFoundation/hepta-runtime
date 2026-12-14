# Scalpel 官方 CSV 统计复算与归档一致性审计

## 结果

已独立复算官方 50 个模型运行记录中的聚合统计：**432 个数值项、14 个结构项均与作者汇总一致**，最大绝对数值差为 **6.44×10⁻¹⁵**。计算使用自写 NumPy/标准库分析，没有导入或执行官方模型代码，没有加载权重、做前向或训练。成功统计运行内部墙钟 1.544 秒、CPU 1.533 秒，峰值 RSS 51,220 KiB。

同时确认了一个新的归档一致性缺口：`results.csv` 的原始置零与后续 `round3_results.csv` 的 E1 原始置零在全部 50 对记录上不同；两者记录的未训练/被编辑 embedding 行数也不同。**当前能够复算官方统计，尚不能复现或证明这些原始模型前向与编辑支持的身份一致。** 缺失模型 checkpoint、运行身份和逐样本预测的阻塞仍然开放。

本轮固定版本为 [官方 experiments commit 19c04564c2de42edf12aab33b10c87553faca448](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/tree/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit)。论文为 [Representing Unseen Tokens by Direct Weight Editing，arXiv v1](https://arxiv.org/html/2612.17823v1)。本文的数值来自本次自写代码对已发布 CSV 的实际重算。

## 1. 实际完成的复算

三份 CSV 都有相同的 10 种架构 × 5 个 seed，共 50 个唯一架构/seed 键；后续 round-3 表记录的测试集大小为 7,608。原始文件用完整 SHA256、Git blob 和字节数锁定，详见 `INPUT_IDENTITIES.json`。并未重新获取这些测试样本或检验原数据的字节身份。

重算覆盖原表八项指标的架构均值、样本标准差、ANOVA 统计量、两组置换检验、六架构精确分组检验，以及三个指标的 head/layer 趋势。置换次数、随机数发生器和调用顺序沿用作者声明；另外复算了 UNK 对照的均值、三项配对 bootstrap、符号检验和架构趋势。对于可由 CSV 重建的数字，冻结数值容差是 10⁻¹⁰；没有任何项超出该容差。

作者训练日志中的 warnings、训练参数一致性、checkpoint 与数据字节、逐样本 logits 没有包含在这些 CSV 中，因此没有把这些项目写成已核验。主结果中的 `pass` 只指统计量复算通过；跨表编辑身份缺口单独保留。

## 2. 六项固定配对结果

以下区间是 10,000 次配对 bootstrap 的 95% 百分位区间，单位均为 **F1 百分点**。运行级重采样以一个架构/seed 差异为单位。架构敏感性列先对每种架构的五个差异求均值，再在十个架构均值上重采样；它只描述这张固定架构网格的敏感性。

| 比较 | 平均差 | 运行级区间 | 架构均值敏感性区间 | 正 / 负 / 零运行数 |
|---|---:|---|---|---:|
| 重定心置零 − baseline，第一份表 | +0.932729 | [0.793339, 1.081408] | [0.715898, 1.180676] | 50 / 0 / 0 |
| 原始置零 − baseline，第一份表 | +0.932729 | [0.793339, 1.081408] | [0.715898, 1.180676] | 50 / 0 / 0 |
| 重定心置零 − 原始置零，第一份表 | 0 | [0, 0] | [0, 0] | 0 / 0 / 50 |
| UNK 训练 − 原始置零，UNK/round-3 表 | +0.396457 | [0.158776, 0.626364] | [0.183801, 0.610662] | 35 / 15 / 0 |
| UNK 训练 − 原始 round-3 编辑 | +0.070925 | [−0.202621, 0.345491] | [−0.294703, 0.388369] | 26 / 24 / 0 |
| UNK 训练 − baseline | +1.231714 | [0.958986, 1.499779] | [0.941724, 1.505381] | 44 / 6 / 0 |

运行级精确符号检验还对全部六项比较作了 Holm 校正。例如 UNK − 后续原始置零的未校正 p 为 0.00660045，六项校正后为 0.01980134；UNK − round-3 的未校正 p 为 0.887725。十个架构均值的同向计数分别为：第一份表置零 10/10、UNK − 后续原始置零 9/10、UNK − round-3 6/10。所有对比完整报告，没有按显著性筛选。

这些结果不能给出未来测试样本或新领域的置信区间。50 次训练复用了同一已暴露的评估集，架构也不是从某个总体随机抽取；同 seed 的 UNK 与原模型是不同训练运行。当前统计支持对已发布记录作描述，不能证明直接编辑普遍优于训练。UNK 与 round-3 的区间跨零同样不构成预先界定等效界限下的正式等效性证明。

来源数据分别是固定版本的 [results.csv](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/out/results.csv)、[round3_results.csv](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/out/round3_results.csv) 和 [unk_results.csv](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/out/unk_results.csv)。

## 3. 对此前口径审计的精确补充

此前源码审计正确指出 `analyse_seeds.py` 会对置零 margin 做整个评估批次的无标签中位数重定心，且另存 `zero_f1_raw`。本次实际复算增加了一个更具体的事实：**该 CSV 全部 50 行的 `zero_f1` 与 `zero_f1_raw` 相等**。因此在这份已发布记录上，约 +0.93 的 F1 提升同样出现在原始置零列，不能说该提升依赖重定心。

F1 相等并不证明两组 margins 完全相同，也不证明中位数 shift 恰好为零。没有逐样本输出，本轮不作这些推断。源代码中的数据批次依赖依然存在，但不能用它解释已经观察到的跨表原始置零差异。

## 4. 新发现：两组“原始置零”没有完整对齐

冻结主复算已预先包含跨表一致性检查，发现如下情况。随后仅对记录中的计数做了一次明确标记为后验的来源诊断，没有增加统计检验、重新前向或更改主分析。

| 项目 | 第一份 results 表 | 后续 round-3 表 | 审计结论 |
|---|---:|---:|---|
| 未训练 embedding 行数 | 19,485，50 行相同 | 19,447，50 行相同 | 相差 38 行 |
| E1 被编辑行数 | 第一份程序记录的未训练行支持 | 19,447，50 行相同 | 后续支持计数不能视作同一支持 |
| baseline F1 | 50 对逐项相同 | 50 对逐项相同 | 基准聚合指标对齐 |
| 原始置零 F1 | 比后续表高的 42 对，低的 8 对 | 全部 50 对不同 | 最大绝对差 0.278020 pp；平均差 0.097472 pp |
| UNK 表的 baseline / E1 raw / R raw | 使用后续 round-3 CSV | 对应列逐项相同 | UNK 对照内部来源一致 |

源码层面，当前固定 `analyse_seeds.py` 与 `apply_round3.py` 都使用模型输入窗口的前 199 个 message token 判定未训练行，并排除/保留 padding 行。后者还把“重定心”定义为可选的均值 shift，而原程序使用中位数 shift；固定 recipe 的 `recenter` 为 false。无论如何，这些重定心差异都不能直接解释 **raw 对 raw** 的计数与 F1 不一致。

据当前证据，可以确认归档中的编辑支持计数不同，不能确认具体多出的 38 个 token 身份，亦不能在缺失数据、模型、历史执行清单和逐样本 logits 时定位原因。不能猜测是精度、某次代码修订、不同训练切分或记录错误。需要上述原始材料后才能闭合身份问题；继续重算这几张表无法替代这些材料。

这也意味着不能将第一份表的 +0.932729 增益，与另一份表定义的 UNK − E1 差直接拼成同一干预的严密比较。各自表内的配对数字已复算，跨表适用条件保持明确。

相关原始来源为固定版本的 [analyse_seeds.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/analyse_seeds.py)、[apply_round3.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/apply_round3.py)、[recipe.json](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/recipe.json) 和 [analyse_unk.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/analyse_unk.py)。只阅读这些源码，没有执行或将它们纳入本发布包。

## 5. 运行历史与失败记录

v1 协议 SHA256 为 `c3541803dd0ede69479dbc46ecaad053d7d568f6fb04aabce43b7073993e9277`。首次执行在对六个符号检验作 Holm 校正时中止：全零差异的原始 p 正确记录为未定义，但排序函数没有处理 None。该次已做部分统计计算，工具观察到进程墙钟 3.295 秒；原协议、源码、ATTEMPT 与完整错误均保留。

v2 仅修复这一工程边界：没有非零差异的检验在 Holm 校正中保守按 p=1 处理，原始 p 仍为 null。全部输入、六个比较、置换/重采样次数、RNG、容差和统计方法不变。v2 重新冻结，SHA256 为 `72102c66f023eb2786731499b0562c404f3ef1c6b3da3525cbde2e70fbedc617`；实际成功执行一次，结果文件 SHA256 为 `6bd017072b855b0fa3ea2cb33326a54f5fedb976ff8bda5391fdc68c98319f19`。没有把修复后的结果描述成首次无故障运行。

执行环境短暂 offline 时没有重跑已完成统计；恢复后对所有产物作了完整读取和精确内容保全。本发布内容不含原始官方 CSV、官方源码、权重或数据包，仅含自写分析、输入身份、派生汇总和审阅说明。

## 6. 对 Hepta Neuron 的意义与剩余缺口

Scalpel 给出的有效思路是：先从参数的训练覆盖与解析作用找到具体缺陷，再以有限支持直接修改，并将原路径重放与保留检查纳入验收。这一小型统计任务没有证明 LLM 已自主发现 Hepta 内部电路，也没有为 Hepta 的连续状态、First-Passage/Reset、Belief 或 NDU 建立可迁移的权重编辑规则。

此次新增证据支持两项实践：第一，编辑效果应绑定到具体 checkpoint、具体参数支持和实际数据身份，指标表的同名行不足以替代；第二，对训练基线应使用同口径的配对结果，不能把另一次编辑/重定心/支持改变后的结果混接。当前开放项是原模型 checkpoint 与运行材料缺失、跨表 38 行支持差异原因，以及独立未来数据上的真实能力评估。它们不是增加统计重采样次数可以解决的问题。

