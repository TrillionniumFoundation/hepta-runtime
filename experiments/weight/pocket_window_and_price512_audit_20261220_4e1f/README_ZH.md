# Pocket4 窗口契约与 394 ACT / 512 PRICE 原数据审阅

本次完成的是实际部署源码、旧控制状态及冻结原数据的只读核对。**没有运行新的模型 forward、训练、随机生成、native owner、生产晋升或订单。** 原文件恢复和标签/时间/集合核对不构成新的模型质量实验。

结论有三项：旧候选的 `NO_FORWARD_TRIAL` 是一个终局时间窗口结果；12 月 20 日 11:42 的新训练预检是周日尚未开市、但后面存在可行区间；扩展真实输入已经找回，不过 354 条额外 ACT 全为错误类，而 480 条未进入本候选训练的 PRICE 记录大部分与训练行共享时间区间。

## 1. 两个窗口原因不能混为一谈

使用的是 2026-12-20 **11:42:24–11:42:34 America/New_York / 16:42:24–16:42:34 UTC** 非原子读取保留下来的状态。控制记录时间为 11:42:20.969。后续读取不可变源码、恢复旧数据，没有刷新当前服务状态。

两份实际部署文件与原配置逐字 SHA256 匹配：`resident.py` 为 `d22c7401fc4f22e350eb38f2334f1f8f7db690e2ebd3d9091e2adb80c8a546c7`，`resident_plan_calendar.py` 为 `16cca0a7e577e244a6688f55d615d26cc7dcb984c8cb17356fb6b7a0744c8562`。没有把当前 Git 的不同整文件当成部署原件。二者的核心 `training_forward_window` / `calendar_admission` 函数另经 AST 比较，和固定 Git 源完全一致；部署版本还包含下一常规开市时点的 advisory wakeup。

固定源码入口为 [heptatrader@ffec655e 的 resident.py](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident.py)、[calendar](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident_plan_calendar.py) 和 [market_session](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/market_session.py)。原配置、实际部署字节及设备原回执保持私有；本目录只公开其身份和核对结论。

### 旧候选：不是模型效果拒绝，也不能刷新截止时间重试

旧注册检查发生在 **2026-11-05 06:52:00.349 New York**。候选训练截止为前一天 17:15:00.959，固定验证截止为 11 月 5 日 17:15:00.959。原计划从 06:54:00.349 开始，完整预测/结果区间长度为 **10 小时 6 分 5 秒**，因此结束于 17:00:05.349。

部署日历把 17:00–17:15 排除。最后允许的毫秒是 16:59:59.999，所以原计划超过允许端点 **5,350 ms**（超过 17:00 边界本身 5,349 ms）。17:15 重开后，到这个旧候选的原截止时间仅剩 **959 ms**，容不下原完整区间。这解释了 `NO_CONTINUOUS_OPEN_WINDOW_FITS`。

保存的注册结果明确 `future_observations=0`、`trial_allocated=false`、`registration_retryable=false`、`registration_is_performance_result=false`。它不等于训练失败、模型已被未来数据评价为差，或“给旧候选换一个未来窗口即可”。原候选的截止和终局记录不能在这项研究中被改写。

### 11:42 的新训练：周日现在未开市，未来区间确实存在

原训练预检取 `start = now + 120,000 ms`，长度使用原规则：

`L = (slots − 1) × slot_spacing_ms + input_grace_ms + horizon_ms + 5,000`。

本状态中 `L=36,365,000 ms`。训练预留为 `600 s` child timeout 加 `60 s` dispatch margin，共 **660,000 ms**。若日历给出可行 forward 起点区间 `[lo, hi]`，预检要求现在已在常规开市时段，而且 `lo <= start <= start + 660,000 <= hi`。这要求训练在其完整预算内任意完成时，注册仍能容纳原 forward，而不是只检查立刻完成的理想时刻。

保存状态的日历理由是 `MARKET_SESSION_CLOSED`。其可行 forward 起点已经是 **12 月 20 日 17:17:00 → 12 月 21 日 01:36:15.752 New York**，并给出 **12 月 20 日 17:15** 的新训练 advisory wakeup。该区间能容纳训练预算。因此“now 必须开市”与“完整未来窗口”在这里没有构成永久互斥。

部署中的 `next_new_candidate_training_wakeup` 只是在后续常规开市边界，用**新采集**的 24 小时窗口重新作同一预检；它不延长旧候选窗口。实际数据采集、资源门和最后注册仍需再次通过。日历没有证明实时原始报价可用、假日/故障恢复、已有足够成熟样本，也没有赋予启动 worker 的权限。

## 2. 394 ACT 原件：354 条额外输入全部是错误类

压缩原件 **206,118 B**，SHA256 `89c1b3beb091aefe437704e3a6bbe450f298b5c07cc10eb441cfbf75a18c9ce6`；解压原件 **969,972 B**，SHA256 `450f0903302ff5d187d888e32a8aac69bfe8cb00eeaaa8c523cb8c11d1e41e19`。全字节恢复未重新调用原提取器。

| 固定人口 | 行数 | parent-correct | parent-wrong | 含实际行的计划数 |
|---|---:|---:|---:|---:|
| 全部旧 ACT 来源 | 394 | 20 | 374 | 30 |
| 原选中并已捕获的 ACT 行 | 40 | 20 | 20 | 18 |
| 其余原始行 | 354 | 0 | 354 | 30 |

原 manifest 扫描范围为 45 个已关闭计划；“扫描计划数 45”和“394 行实际来自的计划数 30”不是同一分母。394 行的 row ID、input ID、anchor 各自唯一。数据时段为 **10 月 7 日 04:38:33.957 → 10 月 21 日 04:29:12.972 New York（当时 UTC−04）**，冻结 cutoff 为 10 月 21 日 18:52:35.574。

[已匹配部署 SHA 的原选样源码](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident_closed_action_training.py) 先用全体标签确定少数类，再做少数类时间覆盖和最近异类配对。因此全部 394 个标签已经影响选样；剩余 354 不能事后包装成独立 holdout。40 行的 50% 正类比例也不能外推为自然人群的正确概率。

原件每行含因果 quote 输入、七类 frozen-parent PRICE 概率、原 target 和 correctness、预测/结果 SHA。保存的概率 argmax 与全部 correctness 字段一致。**原件没有神经 hidden、ACT logits、pooled 张量。** 剩余 354 的 input ID 与既有 72 行捕获无交集；这证明有不同的原始输入，不证明已有可直接编辑读出的对应神经特征。

这 354 行可用于预先固定候选的 false-ACT / 负迁移扩展诊断；其单类性质不支持单独报告双类 AUC、正类召回或双类校准泛化。若要这样诊断，仍需新增一次实际 encoder 捕获，不能把旧 parent 的 PRICE 概率代替 ACT hidden。

## 3. 512 PRICE 原件：找到不同输入，但没有新 holdout

完整原冻结文件 **6,280,109 B**、SHA256 `3d433188692b36ae93cef13192a79397f64e256a6788e0adc401b188e47452e9`，其 canonical dataset ID 重算为 `9ae0f8597c56dff220d8f4e8fdfc36222a8eaa02a9e4dfcbfc979eb213d9581d`，与最新候选 manifest 完全一致。恢复采用 96 个版本绑定原字节块；环境重连后从已保留的同一批字节恢复，没有再次读取设备。

全部 512 个主任务输入都有已存、成熟的 300 秒结果，sample ID 和 512 行 pool digest 全部匹配。时间范围为 **2026-11-03 17:15:59.683 → 23:54:12.663 New York（UTC−05）**，最后标签可用时间为 23:59:13.041；这批旧数据不是 12 月的新观察。

| 七类 target | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 合计 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 原 512 行池 | 8 | 54 | 66 | 202 | 83 | 87 | 12 | 512 |
| 本候选训练 32 行 | 0 | 5 | 8 | 9 | 5 | 4 | 1 | 32 |
| 其余 480 行 | 8 | 49 | 58 | 193 | 78 | 83 | 11 | 480 |

以下集合已核对为**同一 32 行**：预留、实际梯度、实际应用、训练测量、child 校准、same-budget parent 校准、parent 初始概率、child 初始概率、child 最终 raw 概率，以及旧捕获里的 32 PRICE 行。两个校准的排序行 ID digest 同为 `398b2d713ea821356bdf58948a8cb40eac9e3a698241c1e604b5e4c4d749c844`。

480 行不在本候选这些训练/校准/测量集合中。不过，以原 `observed_at_ms` 为实际端点、用含端点的闭区间核对：

| 与训练 32 行的重叠定义 | 480 中相交 | 480 中不相交 |
|---|---:|---:|
| anchor 到实际 outcome 的目标区间 | 365 | 115 |
| 输入历史最早点到实际 outcome 的整个区间 | 470 | 10 |

这只是描述性集合审计，**没有据此新选一个 10 行或 115 行测试集**。不相交也不自动等于统计独立。其他旧研究是否读过这些具体行尚未完整对账，原池级标签统计也已曝光；因此只能称“未进入本候选训练的旧行”，不能称全新未曝光 holdout。

512 条的 `raw_features` 都是 **16 维原行情特征**，`native_episode` 是原数值序列，均不是 Laya encoder hidden。原件保留了两个时间尺度的既有标签：900 秒一栏 494 为 OBSERVED，9 为 PATH_GAP，9 为 OUTCOME_MISSING；本轮未补标签，也未把 900 秒替换为当前主任务。全部 teacher 为 null。

原数据带 73 个来源前缀身份（42 个 archive-page pin、31 个原前缀）。本轮确认完整冻结 dataset 字节和候选绑定，未重新读取所有外部原始前缀。完整真实性/原源契约重验仍是新 forward 协议的前置边界，不由本统计报告代替。

## 4. 下一步有价值的实际模型试验应先补什么

优先补 PRICE 的 scorer 级冻结表示，而不是把 354 个全负 ACT 输入当成新的双类训练集。原始输入现已可用；剩余缺项是与精确 checkpoint、原 tokenizer 和原执行图绑定的中间表示。

先清点旧 72 行原 capture manifest 是否已保留 scorer.1 的输入、scorer.3 的输入和相应 raw logits。当前本地 ACT 小包只导出了 72×256 的 `act2_input` 和 ACT logits；没有证据表明它覆盖新增 480 PRICE 行。若旧 32 PRICE 的 scorer 级特征可完整恢复，新的 encoder 上限可定为 480；否则需在执行协议签发前固定为 512。**本报告不把尚未落实的选择称为已冻结执行协议。**

建议后续单次捕获只做 eval/no-grad、不优化参数，保留全部固定输入的 marker/pooled 表示、原 F32 分层输出和原 logits。然后所有直接编辑与训练对照都在同一缓存上运行，并分别报告 raw scorer 效果与固定校准的效果。训练行和未进入本候选训练的旧行分别报告，不以逐行数构造独立样本置信区间。

精确 checkpoint 来源仍为 `convaiinnovations/laya-multilingual@e4e9ddf21a7b1903b7acffd8814ad4307bf63a67`：基座 safetensors **643,835,514 B**、SHA `9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204`；tokenizer JSON **34,363,188 B**，以及另外三个原配置文件均有已取回的 base-manifest 固定 SHA。它们不是本轮已复制到 Colab 的材料。parent adapter 与 latest candidate adapter 也必须按原 SHA 加载；不能用只有六个 head 矩阵的快照伪装完整 encoder。

具体依赖、缺项和建议资源上限在私有 `NEXT_CAPTURE_PROPOSAL.private.json` 中。Colab/Kaggle 的新 readiness、完整输入转移、原源验证、数值环境与捕获 driver 都仍需先冻结；不继承过期或 unknown 云任务。只有执行协议完整后才启动新 forward。本轮新模型调用始终为零。

## 5. 可复核材料与边界

`AUDIT_RESULT_PUBLIC.json` 是已实际执行的只读统计结果；`SOURCE_BINDINGS_PUBLIC.json` 是已执行的 10 文件 SHA / 两核心函数 AST 核对结果；`audit_frozen_inputs.py` 为可复现的集中入口，已在恢复环境对固定原件执行成功。它仅使用 Python 标准库，不导入 scheduler、模型、Torch 或原采集器。

代码需要自行持有固定 SHA 的私有 dataset、candidate manifest、394 gzip、72 capture gzip 和 11:42 control snapshot；没有原件就应拒绝，不能以合成数据替代。原始行情、设备绝对路径、配置全文和远端 tool 回执未进入此公开目录。

本次发现消除了“找不到额外真实输入”的一部分障碍，也明确了这些输入能支持的证据范围。它没有证明某个直接权重编辑提升了未来交易收益，没有为旧候选重新打开注册窗口，也没有完成新 PRICE 表示捕获。
