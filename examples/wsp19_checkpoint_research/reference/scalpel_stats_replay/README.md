# Scalpel published-metric replay

此目录保存对官方聚合 CSV 的独立统计复算，以及发现的归档一致性缺口。主报告是 [REPORT.zh-CN.md](REPORT.zh-CN.md)。本目录不包含官方源码、原始 CSV/JSON、训练数据、模型权重或逐样本预测；这些输入的 URL、Git blob 和 SHA256 列在 [INPUT_IDENTITIES.json](INPUT_IDENTITIES.json)。

## 已完成结果

- 作者可由 CSV 重建的 432 个数值项和 14 个结构项均复算一致，最大绝对差 6.44e-15。
- 主结果位于 `revision_v2/run_v2/RESULTS.json`；两份派生表分别为 `PAIRED_SUMMARY.csv` 与 `ARCHITECTURE_SUMMARY.csv`。
- 原始表的 raw/median-recenter zero F1 在 50 行上相同。它与 round-3 表的 raw zero 不同；两表记录的未训练行数分别为 19,485 与 19,447。详见后验 `SOURCE_ALIGNMENT_DIAGNOSTIC.json`，没有把来源差异解释成已确定的算法或精度原因。
- 原始模型 checkpoint 与完整运行来源仍缺失。本任务不是模型、权重编辑或 LLM Agent 的复现，也没有新保留集。

## 版本与执行记录

根目录科学文件是保留的 v1；它在处理全零差异的符号检验/多重校正边界时中止。`run_v1/EXECUTION_FAILURE.json` 和原协议/源码均保留。当前可执行版本是 `revision_v2`：只修复 None p 值进入 Holm 排序的工程问题，对全零差异保守使用 Holm 有效 p=1，原始 p 仍为 null。统计定义、数据、RNG、六个比较和数值容差没有改变。

v1 协议：`c3541803dd0ede69479dbc46ecaad053d7d568f6fb04aabce43b7073993e9277`。

v2 协议：`72102c66f023eb2786731499b0562c404f3ef1c6b3da3525cbde2e70fbedc617`。

成功主结果：`6bd017072b855b0fa3ea2cb33326a54f5fedb976ff8bda5391fdc68c98319f19`。

`alignment_diagnostic.py` 是在主复算披露跨 CSV 差异后编写的计数审计，已经明确标记后验；它没有新统计检验或模型执行。主复算与冻结协议没有因此被改写。

## 重放

需要 Python **3.12.16** 与 NumPy **2.3.5**。无 PyTorch、GPU、模型或 Agent API 依赖。在新的外部目录下载五个小型聚合文件，并逐一验证双重身份；不要把这些官方输入提交到本仓库。

```sh
python -m pip install -r revision_v2/requirements.txt
python revision_v2/fetch_inputs.py --out /tmp/scalpel-stat-inputs-new
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python revision_v2/analyse_archive.py --input-dir /tmp/scalpel-stat-inputs-new --out /tmp/scalpel-stat-replay-new
```

冻结协议已经随包提供，无需重新执行 `freeze_protocol.py`。分析程序先验证自身科学源码、运行时版本、完整输入字节、50 个配对键和架构元数据，再创建新结果目录。输出路径已有内容时会拒绝覆盖。数值差异会写入结果并返回非零退出码；不会自动替换统计方法或随机种子。

若要重放后验计数审计：

```sh
python alignment_diagnostic.py --input-dir /tmp/scalpel-stat-inputs-new --out /tmp/scalpel-source-alignment-new.json
```

新重放的运行时间与内存观测可能不同，完整结果文件 SHA256 不应被要求相同。输入/科学源码身份必须一致，数值项由冻结容差检验。

## 解释限制

原始逐模型指标均来自作者记录，本次只重算它们的统计汇总。运行级和架构级重采样都复用了同一已暴露测试集；不能给未来测试样本置信区间。训练日志、运行 code/data/model 身份以及逐样本预测没有通过这些 CSV 被补齐。执行成本只覆盖本次统计，不包含作者训练模型、原始评估或 Agent 搜索的成本。

上游仓库声明 PolyForm Noncommercial 1.0.0；本包仅保留引用/身份和独立编写的标准统计实现及派生结果，没有复制上游实现或输入文件。原始材料见固定 [官方 experiments revision](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/tree/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit) 和 [论文 v1](https://arxiv.org/html/2612.17823v1)。

