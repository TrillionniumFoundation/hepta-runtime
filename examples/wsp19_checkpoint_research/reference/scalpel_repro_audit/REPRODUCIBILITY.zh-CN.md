# Scalpel：官方源码与最小复现可行性审计

## 结论

论文全文和官方源码可以取得；**目前不能从已检查的公开发布物完成原论文模型的严格前向重放**，主要缺项是原 archive checkpoints，以及 50 个新模型的 checkpoint/log/data 组合。可立即规划的最小重放是“官方 CSV → 官方统计脚本 → 汇总表”，它只复算已发表统计，不复现权重编辑或 Agent 自主发现。

本轮下载了 26 个小型文本源/结果文件，共 186,769 字节，逐文件重新计算 Git blob SHA-1 并与官方 API 一致。没有下载 checkpoint 或 ZIP，没有执行模型、训练、统计脚本或 LLM API。SOURCE_MANIFEST.json 记录实际 SHA-256、Git blob、来源 URL 和未执行范围。

## 论文与版本

[arXiv 2612.17823v1 全文](https://arxiv.org/html/2612.17823v1)可以正常读取，提交时间为 2026-12-11 01:04:03 UTC。论文研究随机初始化的词级分类器中未训练 embedding 行的修复；收益受表示类型限制。作者承认三轮反复使用同一 holdout、第一轮后更换 guard 指标，部分控制实验复用了开发数据。因此不能将三轮累计研究描述为一次独立封存测试。

官方仓库由 CITATION.cff 的作者、题名及 repository-code 绑定：

| 分支 | 观察到并固定的 commit | 用途 |
|---|---|---|
| tool | f55daf2536c54cd319319b40c2235e4f5cbf5a40 | 通用工具；2026-12-10 提交 |
| experiments | 19c04564c2de42edf12aab33b10c87553faca448 | 论文使用的工具版本、实验和结果；2026-12-08 提交 |
| main | 2c5323b9032f4cda2b769fd8066c445ce0e38baa | 另一份研究树快照 |

仓库为 [Adamonia/scalpel-weight-editing-for-patchrnn](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn)。本轮没有发现 GitHub release assets；这些是已固定的分支提交，不是推断出的论文 release tag。重放论文应采用 experiments 版本，不能直接用 tool 分支替代。

## 公开资产与缺项

| 项目 | 实际核对结果 | 可支持的结论 |
|---|---|---|
| 论文/工具/实验源码 | 可读；experiments 递归树 225 项，API 未截断 | 能审查程序与协议 |
| 50 模型 results.csv、summary、UNK 汇总 | 已取得并按 Git blob 校验 | 能复算公开聚合结果 |
| 冻结 recipe 和 decisions | 已取得，SHA 与 FROZEN.md 完全一致 | 能锁定作者最终编辑规则和接受决策 |
| 原 archive checkpoints | experiments README 明确排除；未在检查的树、releases 或文档找到下载入口 | 缺少实际父模型身份，不能重放 M3 等模型 |
| 50 个新模型 weights、dataset.npz | retrain_kit README 明确未发布 | 不能复放其 50 对 forward 或训练比较 |
| 原 Agent sessions/journals | README 指向本地 runs，公开树没有相应记录 | 无法从已发布包逐步审核“无提示自主发现”的完整轨迹 |
| 数据 bundle | 不能简单写成“全部缺失”：树中有 13,650,427 字节 laser_bundles.zip，README 说含四个 bundle | 本轮只绑定了该 ZIP 的元数据，没有解包证明内容 |
| 原 PatchRNN 数据 | 3 个公开 ZIP 已固定 commit 与 Git blob | 可规划重建输入，不等于本轮已下载/解码 |
| 环境 | experiments requirements 为 torch>=2.1、numpy、nltk、anthropic，未完整锁版本 | 尚不足以保证原执行数值身份 |
| 通用 tiny_text 演示 | 只有训练/模型定义/task 源码，没有预生成模型文件 | 可作为另行训练的演示，不能充当论文复现 |

公开数据源固定为 [shuwang127/PatchRNN](https://github.com/shuwang127/PatchRNN/tree/0ff62de507bc37fcbddf06bec91937d54a6dc9f0)，commit 0ff62de507bc37fcbddf06bec91937d54a6dc9f0：

| 文件 | 字节 | Git blob SHA-1 |
|---|---:|---|
| temp/data.zip | 41,381,390 | 28435ce84265758b0f8849243aa900351a17a4b3 |
| temp/msgs.zip | 5,404,702 | 3a6f5a3363defeafe01f6ab0676807bfdc57a890 |
| temp/props.zip | 58,245,814 | 94805ad85ac8ffcd48d46f5369a2fd8b346efdab |

Scalpel 的公开 ZIP 为 experiments/laser/laser_bundles.zip，Git blob 6ee2f5d8777e38f4c7ffeebdca51162ae07083c3。其旁边 README 仍要求另行提供 model archive；该数据 ZIP 不是可替代父模型的证据。

## 三个直接影响复现结论的源码细节

### 1. 这是可定位的输入表示缺陷，前提相当具体

[scalpel/data.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/data.py)先在全部语料建立词表，然后用 seed 10 划训练/测试。因此词表可含训练输入没有触达的行。源码使用文档频数，而不是把任意 token 的总出现次数都当作相同计数；Transformer 消息窗口为前 199 个 token，另外一个位置是 class token。archive bundle 与新训练模型的 fit/validation 计数角色也不同，必须分别绑定。

这种证据支持修复随机、未被训练更新且没有有效预训练语义的输入行。它不证明任何低频权重都应缩小，也不能直接外推到 Hepta 的 49 个连续状态 Belief 系数。

### 2. “zero edit”有两个不同口径

[analyse_seeds.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/analyse_seeds.py)先算 zero_raw，再以整个 test_rows 的 new-minus-original margin 中位数作无标签重居中。公开列 zero_f1/gain_f1 使用重居中后的结果；另有 zero_f1_raw。

[analyse_unk.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/analyse_unk.py)的 UNK 比较使用 raw zero 与 raw round-3。重居中没有读取标签，但使用了评估批次的输出分布，属于需要声明的额外校准步骤。不能把报告的 +0.93 口径与 UNK 对照中的 raw zero 当作同一个干预。

公开 [unk_summary.json](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/out/unk_summary.json)报告：UNK 相对 raw zero 平均 +0.39646 F1 points，bootstrap 区间 [0.15878, 0.62636]；UNK 相对 round-3 平均 +0.07093，区间 [-0.20262, 0.34549]。这些是作者发布值，本轮未重算。后一项未检出差异不能自动当成统计等价证明；前一项也不支持“任意直接编辑普遍优于训练”。

### 3. 固定 E3 是公开规则重放，不是再发现

[final/code/r3lib.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/study/round3/final/code/r3lib.py)明确：先以 double 计算 c/(c+3)，转 float32，再乘原 FP32 行；pad 行完整保留，不改 bias。最终 k=3 是作者先前候选选择的结果。将它原样重放无需 LLM API，但只能称“复算已发表规则”。

原研究通过外部 Agent 调用 CLI；README 明确内建 API loop 只用 scripted client 测试，并未作为论文实际 live API loop 使用。当前工具默认模型也不是论文配置的 Agent 标识。完整自主发现复现还需要原提示、模型版本、工具轨迹、预算与 sessions，不能由同一个工具名代替。

## 最小严格重放建议

完整的步骤与停止条件见 REPLAY_PLAN.md。当前可做的最小工作只有官方 CSV 统计重放；若要重放真实权重修复，至少先取得 M3 原 checkpoint 和其文件哈希，并重建或取得匹配输入及冻结 split。先验声明 E3_k3、pad 保护、不调 bias，不重新选择 22 个候选，完整验证原 forward 和 stage cache 的一致性，最后只报告已发表数据上的复算。

仅运行 tiny_text、给随机新模型重做同样规则、或重算 CSV，都不能关闭“原论文实际 Checkpoint 直接编辑结果复现”这一 blocker。也不能用已经公开、参与多轮研究的 3804 行重新命名一个新的 quality holdout。

## 与 HeptaRuntime 的关系

可借鉴的是：先证明具体参数支持未获得有效训练信号，再生成小范围编辑、把已使用开发数据与评估角色写清，并使拒绝/恢复成为执行契约。当前审计没有证据把 token-count 缩放移植为 Hepta 的通用修复公式。

仓库 [LICENSE](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/LICENSE)标示 PolyForm Noncommercial 1.0.0，并非 MIT/Apache。此报告只给出处、哈希和独立分析，不将其实现代码并入 HeptaRuntime。

## 本轮已完成 / 未完成

已完成：版本锁定、26 个源码/结果对象的实际字节和 Git blob 校验、数据发布范围审计、固定规则的精确计算顺序审查、最小重放方案。

未进行：ZIP 下载/解包、checkpoint 下载、模型 forward、编辑验证、训练、统计脚本运行、LLM 调用。所有 F1 数字均为作者现有报告，不是本轮实测。
