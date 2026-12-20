# PRICE 标签、七选项与训练／推理契约只读审计

## 结论

对当前研究所用的冻结候选及其原始数据，**没有发现七类索引反转、100 倍单位错位、收益符号反转、300 秒与 900 秒混用、训练与推理 RAW 输入 codec 分叉，或校准偷偷重排类别的证据**。

这是一项有覆盖边界的契约核验，不是新模型质量实验。全部 512 条 300 秒行的 sample／state／outcome 摘要、原标签、分桶和时序一致；其中 152 条的未来报价恰好也保存在同一原件的其他历史输入中，可以独立复算收益，这 152 条均一致。原 32 条训练行中有 10 条获得这种独立未来报价复核。其余 360 条没有完整未来报价在本次输入集合中，不能声称已独立核验每条原始市场标签。

原始头在训练 32 行上仍只有 1 条命中，不能用它覆盖部署契约中的校准后输出。**固定的原校准在这 32 行上全部预测 class 3，命中 9 条，与训练先验的众数预测同为 9/32。** 这一核对重新应用了已经冻结的系数，没有重拟合校准。

本次新增模型前向、encoder 前向、tokenizer 调用、Torch／NumPy 导入、梯度步、权重修改和 RNG 调用均为 0。没有启动 trainer、交易、订单、GPU capture 或晋升。

## 1. 对象与来源

研究对象是候选 `8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a`，adapter SHA256 为 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。这不是一次对当前服务活动版本或线上准入身份的刷新。

从既有训练 job 定位同一个原始 dataset，完整文件为 6,280,109 字节，SHA256：

`3d433188692b36ae93cef13192a79397f64e256a6788e0adc401b188e47452e9`

按原 file version 分 96 块只读恢复，每块与全文件 SHA 均核验。没有运行 dataset 生成器，没有替换样本、重造标签或重新划分训练集。原件含 512 个 sample，保留原来的 300 秒及 900 秒 target／outcome 字段；本报告的主对象是此前已曝光的 512 条 **300 秒**行。原派生文件还保留了 18 条 900 秒 outcome 排除记录，不能误计成 300 秒样本缺失。

全部 512 行的锚点范围是：

- UTC：2026-11-03 22:15:59.683 至 2026-11-04 04:54:12.663。
- America/New_York：2026-11-03 17:15:59.683 至 23:54:12.663（UTC−05:00）。
- 固定训练截止：2026-11-04 22:15:00.959 UTC，即纽约时间 17:15:00.959。

这些是历史训练池数据。未被原 32 行 fit 选中的 480 行也早已在研究中曝光，不能称为新 holdout、当前市场数据或未来收益验证。

## 2. 七类的真实含义与参数布局

原 `dataset.question()` 以字符串键 `"0"` 至 `"6"` 按下表顺序构造 `crit`。原 `common.render_options()` 沿 `crit.items()` 顺序渲染，`build_head()` 在没有显式 `option_order` 时保留这一顺序。训练和预测的调用都没有传入选项置换。

| 类别索引 | 未来 mid 收益区间，单位 bps | 下界／上界 |
|---:|---|---|
| 0 | 小于 −10 | 上界不含 |
| 1 | −10 至小于 −3 | 下界含，上界不含 |
| 2 | −3 至小于 −1 | 下界含，上界不含 |
| 3 | −1 至小于 +1 | 下界含，上界不含 |
| 4 | +1 至小于 +3 | 下界含，上界不含 |
| 5 | +3 至小于 +10 | 下界含，上界不含 |
| 6 | 至少 +10 | 下界含 |

实现使用 `bisect_right([-10,-3,-1,1,3,10], return_bps)`。恰在 −10、−3、−1、+1、+3、+10 时，分别进入右侧的 1、2、3、4、5、6 类。

**七类不是 scorer.3 的七行独立权重。** 原模型对七个 marker 位置获得七个 768 维表示，再使用同一个 `LayerNorm → Linear(768,768) → GELU → Linear(768,1)` scorer。最后的 `scorer.3` 是一个共享的 1×768 行；七个输出列来自七个输入位置。因而不能把“class 0 偏多”直接解释成“第零分类权重行应与别的行互换”。

对原 72 条捕获输入的二进制记录逐 SHA 核对后：

- 所有七个 marker 均启用，qtype 均为 choice 的 0。
- 所有 72 条 marker 位置均为 `[49,60,76,91,106,121,137]`。
- 前 150 个原始 token ID（包括完整问题／选项头）在 72 条中逐字一致，SHA256 为 `3e4109a0e225c923aa8ae7e13090483385f4ee1ff90ca30a00b103ea6c8af778`。
- 七个实际选项 token span 互不相同，没有 marker 被 mask 或移位。
- 完整输入长度为 379–846，小于固定 1024 上限。原 codec 对 state 截断及选项碰撞有拒绝分支。

本次没有重新构造 tokenizer，也没有读取并重新解码完整 34 MB 词表。语义顺序来自已绑定原源码；字级核对针对原保存的输入 ID、marker、mask 与 qtype。这两种证据的范围应分别理解。

## 3. 单位、符号与时间

原 `data.label()` 使用未来 mid 与锚点 mid：

```text
target_scaled = 10000 × (future_mid / reference_mid − 1) / 100
return_bps    = target_scaled × 100
target_class  = bisect_right(bin_edges_bps, return_bps)
```

因此 `target_scaled` 是“bps ÷ 100”，数值也等于百分比点；它不是未经缩放的 fractional return。原 `dataset.rows_for_training()` 的乘 100 与此匹配。原未来评估 `resident_evaluate` 直接计算 `10000 × (future_mid / anchor_mid − 1)` 后使用同一组边界。

正值表示未来 mid 上涨，负值表示下跌。这是 **underlying MID price outcome**，不包含 bid／ask 执行方向、手续费、仓位、Call／Put 决策或交易利润。ACT 的 0/1 监督则是冻结 parent 答案是否正确，不应与 PRICE 的 class 0/1 混用。

原标签生成器选取第一个满足 `quote.t ≥ anchor + horizon` 的报价，要求它不晚于到期后 5 秒，且路径不存在超过 30 秒的断档。样本输入仅含锚点及以前的报价；标签的 observed／available 时间不进入模型 state。训练还要求标签 available 时间不晚于冻结截止。推理使用同一 `causal_state()`、同一 `question(300)`，并要求输入最新报价足够新、预测在标签到期前发布。

实际 512 行的只读核对结果：

| 项目 | 结果 |
|---|---:|
| sample、state、outcome 摘要与派生行匹配 | 512/512 |
| `target_scaled × 100` 与原七类标签匹配 | 512/512 |
| 300 秒 horizon／锚点／已知时间检查 | 512/512 |
| 到期后 outcome observed 延迟 | 2–3,916 ms |
| outcome available − observed | 2–997 ms |
| input known − anchor | 1–999 ms |
| 保存的输入历史相邻间隔 | 10,000–15,045 ms |
| 任何边界上恰好命中的标签 | 0 |
| 距离最近分桶边界的最小距离 | 0.008541284363447588 bps |
| 此原件中可用独立未来报价复算 | 152/512 |
| 其中原 32 训练行 | 10/32 |
| 可复算报价的收益／标签不一致 | 0 |
| 可复算报价“存储缩放往返”与直接 bps 差 | 最大 0.0 |

真实数值的训练缩放往返与未来评估直接计算在理论上可能有浮点舍入差，本报告没有把实数代数等式冒充所有输入的位级证明。本批 512 标签没有落在边界上；152 条可独立复算的保存报价没有出现分桶差异。没有把未找到的未来报价从其标签反推出来，也没有重新读取全部 source-prefix 原始行情来扩大覆盖。

## 4. 训练与推理 codec

v8 候选明确使用 `LEGACY_RAW_CAUSAL_QUOTES_V1`，parent 和 ACT 也为 RAW。原 `encode_rows()` 在 canonical JSON 存储之后恢复 `CAUSAL_STATE_FIELDS` 的固定字段顺序：

```text
instrument, anchor_ms, reference_mid, horizon_sec, columns, quotes, quantity
```

这避免 JSON 的字典排序改变模型文本。训练 worker 与 resident prediction 都调用该函数。v7 的 compact 十特征分支确实存在，但候选 v8 的绑定检查要求 RAW，不能把旧 compact 研究路径误当当前候选输入。

512 个派生 state 全部与原 quote snapshot 按此公式重建的 state 相同。32 个训练 row ID、outcome digest、parent／child input ID、候选保存监督和原捕获 receipt 逐项一致。前述检查未显示“训练用另一种类顺序、推理用另一种类顺序”的问题。

本审计检查的是输入契约及已保存字节，没有新跑 tokenizer 或 encoder。另一次已完成的 scorer1 CPU 基线资格证明了原保存表示可在既定 32-epsilon 门内复放，但不是所有张量逐字相同；这项数值资格与本报告不能合并成更强的位级模型等价声明。

## 5. 标签分布、raw 偏置和校准

| 索引 | 512 条历史池 | 原 32 训练行 | 其余 480 行 | 原 32 raw 预测数 | 原固定校准预测数 |
|---:|---:|---:|---:|---:|---:|
| 0 | 8 | 0 | 8 | 20 | 0 |
| 1 | 54 | 5 | 49 | 0 | 0 |
| 2 | 66 | 8 | 58 | 1 | 0 |
| 3 | 202 | 9 | 193 | 0 | 32 |
| 4 | 83 | 5 | 78 | 2 | 0 |
| 5 | 87 | 4 | 83 | 8 | 0 |
| 6 | 12 | 1 | 11 | 1 | 0 |

32 行的 raw parent、训练后 child、原 ROCm 捕获、已完成 CPU 基线没有 argmax 改变。该样本中，class 0 的 raw 预测偏多与缺少 class 0 真值同时存在；扩展历史池确有 8 条 class 0 真值，说明“32 行无 class 0”不是标签定义根本不产生 class 0。

原 v3 校准保持类别索引，使用冻结公式：

```text
calibrated[k] = prior[k] + alpha × (normalized_raw[k] − training_raw_mean[k])
```

这里 `alpha = 0.0397510467570488`，随后仅对总和舍入做归一化。原先验为同 32 个真实标签的 Laplace 先验，原训练均值同样来自这 32 行。当前只读重放固定公式后，32 行全部选 class 3。因此原保存的校准后 9/32 命中与先验的 9/32 一致，不能表述成获得 9 个新的模型辨别成功。

原保存统计（不重新拟合）：

| 输出 | 命中 | 原保存 mean NLL |
|---|---:|---:|
| raw child | 1/32 | 2.3504294451001884 |
| calibrated child | 9/32 | 1.6834371928823815 |
| train prior | 9/32 | 1.6838880218104881 |

校准后的 Brier／NLL 相对先验有很小的同训练样本改善；命中没有超过先验。这既不是 holdout 结果，也不说明校准后的未来质量。原报告对 `training_only=true`、`held_out=false`、额外独立行 0 的限制保留。

## 6. 对下一步权重研究的约束

本次结果没有支持一个可直接通过交换类别、改收益单位或改符号修复的接口错误。继续分析 scorer1 时，应使用当前已经核对的标签和七 marker 顺序，不应为了抬高命中率重命名 class 0 或重切训练标签。

已完成的单行 scorer3 消融说明，在其固定表示与原有效权重预算内，31/32 理想实数判别不可达；rank1 对 1×768 行本身没有额外表达维度损失。这里的标签核验使“仅标签 codec 错位导致该阴性结果”的解释更弱，但没有证明任意上游编辑可行，也没有授权扩大预算。

下一项有意义的研究应先在已资格的 scorer1 → 原 GELU → scorer3 路径上准备明确的两层可达性界与保护合同，保留实际 F32 路径和原 40 ACT 保护要求。新数值界、拟合、编辑、480 encoder 捕获都需要单独冻结与审阅；本审计没有执行这些操作。

## 7. 复现与证据

`audit_saved_price_contract.py` 是纯标准库只读审计器。它读取固定原件、原派生 512 行、候选 manifest、原 72 capture 中实际消费的记录和 23 个源／metadata 文件；核验 492 个不同文件、8,982,129 字节。此次本地审计 CPU 为 0.489246952 秒，wall 为 0.493521012 秒；远端文件读取 CPU 未测量，没有把它算成 0。

主要 SHA256：

| 对象 | SHA256 |
|---|---|
| 原 dataset | `3d433188692b36ae93cef13192a79397f64e256a6788e0adc401b188e47452e9` |
| 原派生 512 行 | `a1197214d52300f1c5df27e39dacc10d09eb45a587e08246df35af2415d96892` |
| 原 candidate manifest | `4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9` |
| 原 data.py | `4872d45df535f787fbc92dfb6af0df5e5bb7570dd2bc636a6ed9dae7da172f9e` |
| 原 dataset.py | `bdc75bbfbe2b6d6ff674d36b86ddc5502f263cb5cca7ba3f01fb9cb878fea22b` |
| 原 resident_predict.py | `5aeaf0649edc3e9064b94e250c52962a6b19cc36518365230ac58135e5bf88c7` |
| 原 resident_evaluate.py | `953e43e2df527f48ae02dcff392e696871c61ac7d651ded48c582b916f00359e` |
| 原 calibration_v3.py | `623e2e871644d6f68efaba91e331150da0a453b557155aec4665b21b28dd0a96` |
| 本审计器 | `b6c4b042d4295b4ccb6f8c5c4143aa98413838f6b5ad854e5752b8b1fb545d61` |
| 原始完整审计摘要 | `7060452fc86590672abf6480ca7eb69e86a55cf9f366c4fa449f39f291c6e450` |

完整私包含原 dataset、消费的输入字节、23 份绑定源／metadata、原读取回执、审计器及逐行结果。公开材料只包含本报告、审计器、聚合摘要、成本、源码身份与归档索引；不公开历史报价、单行状态、hidden、完整 token 输入、原候选 manifest 或设备回执。
