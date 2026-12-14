# fit53：真实 Kaggle CPU 五臂新场景结果

固定 v3 实验已经完成：16 个 IID、16 个 OOD 新 schedule，五个预先封存的 checkpoint，两种披露的有限合成 law，共 15,548 个状态。没有删去负结果，也没有在新数据评分后修改候选。本目录保存真实云端收集的原始结果、全部 32 个 world、聚合 CSV、来源与执行收据。

**98-word QP 编辑在两种 law 的 IID/OOD 平均 root utility 上都有提升，但新状态上仍存在退化。直接 ridge 与 GD20000 的动作及价值完全相同，两者平均 root utility 都低于训练最终模型 A。** 旧 1004 状态的通过不能保证新场景全状态无退化，直接解头部回归也未表现出超越同目标训练的质量优势。

## 真实执行与失败历史

任务通过 ROG 上的 HeptaRuntime `hepta-compute` 完成 plan、execute、inspect、collect。provider 是 Kaggle CPU，最终状态 `COMPLETE`，HeptaCompute 状态 `COLLECTED`，科学状态 `complete_v3_all32_five_arms_two_laws`。公开收据见 [KAGGLE_EXECUTION_RECEIPT.json](KAGGLE_EXECUTION_RECEIPT.json)。原始远端响应单独保留，含账户信息的内容未进入本发布目录。

用户时区执行时间：2026-12-13 22:05:42 至 22:06:28，America/New_York。原始 UTC 收据：2026-12-14T03:05:42.167835+00:00 至 03:06:28.516543+00:00。科学资格和评价阶段 CPU 29.012477072 秒、wall 29.996542427 秒；包括 Python 下载及依赖安装的 payload 为 46.349103769 秒。这些是传输、资格与评价成本，不能称为五臂从零训练成本。

原 v1/v2 仍是资格失败。v1 被 Kaggle 默认 Python 3.13.18 与冻结要求 3.12 的不一致阻断。v2 使用固定 Python 3.12.16 后通过环境检查，但重建 ridge 的完整权重摘要不匹配；TRAIN features 和样本权重摘要相同，target 摘要不同，尚不足以唯一归因于 BLAS 或硬件指令。两次都在新 schedule 生成前停止。v3 是明确另行冻结的精确参数传输协议，保留原四臂全部 bits，再加入已在旧状态上封存的 positive-margin QP；云端不重新求解或训练。原失败收据保留在同级 [kaggle_execution](../kaggle_execution/README.zh-CN.md)。

## 冻结协议与数据身份

科学源码固定在 hepta-runtime commit [e7b6e4118dc8368cc3f9156e3312fe7ab3119791](https://github.com/TrillionniumFoundation/hepta-runtime/tree/e7b6e4118dc8368cc3f9156e3312fe7ab3119791/examples/wsp19_checkpoint_research/neuron/fresh_compile_holdout_v3)。历史输入固定在 hepta-private-ci commit `5669aa349fde9eb0b6692dbfaa55a1b9897f6e69`，既有实验 source bundle 固定在 hepta-runtime commit `01487bc6076a23e72d5a447d37a15752ef4efe8b`。所有 URL、bytes 和 SHA256 见 [PUBLIC_SOURCE_BINDING.json](run/PUBLIC_SOURCE_BINDING.json)。

新 schedule seed 固定为 `202612140098`，OOD 偏移 `2000000`。排除原 64 TRAIN、历史 IID/OOD、前轮已暴露的 16 个 schedule 和本轮内部完全重复；重复时失败，不重抽。所有候选先封存并通过旧状态资格检查，才生成新数据。本地没有生成或评分新 32 个 schedule；收集后只读取已有结果独立核对完整性及聚合，未重跑评价。

每个候选固定原 Belief、hidden 和 physical，只允许 147 个 Q 参数中的变化。两种 law 分别为 checkpoint 的 learned stored T/C 与既有独立 CTMC 参考。新颖性是新 schedule 和状态，不是未知 law、市场时间外数据或独立模型 fit。实际历史训练 A 的原始解压 JSON 为 384,440 bytes，raw SHA256 `608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937`；不能与 canonical JSON SHA 混为一谈。

| 臂 | 变化词数 | canonical checkpoint SHA256 |
|---|---:|---|
| A | 0 | `a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2` |
| direct ridge | 147 | `624046187a4d2144dabd92dec970ccb71b47abbd610f6dab2e51c330010c6a4e` |
| GD20000 | 147 | `cef17a458b0999eed5e6435ca0c16ca8c2705bdb8e5009ece57e2fc2b349ac32` |
| compiled QP | 98 | `c0f827f62727157bb990552e0f8c7edc856c360047b2286c208f6b81736d34bb` |
| positive-margin QP | 98 | `56ce773e13bfa97e8a35266dacb1b222b24380195967adaa8b89e839274f4ad2` |

## 云端旧 1004 状态资格

两个 QP 都完成原始完整 `NumpyPolicy.predict`、实际 action mask 和原 tie rule 检查；目标动作、旧保护动作、当前 baseline 保护动作不一致全部为 0。均恰好改变 98 个 binary64 参数词，通过精确平方 Frobenius 上限检查，候选与目标策略的当前 profile 全状态价值数组逐位相等，四个旧 rationalized-law 价值摘要也各自 4/4 匹配历史。

原 QP 最小 editable margin 从原本地环境约 1.39e-17 变为 Kaggle 上的 0，tie 仍选择正确动作。positive-margin QP 的最小实际间隔为 `5.960464422027911e-8`，精确值 `536870907/9007199254740992`，超过冻结门槛 `2^-25`。两臂本次都为 qualified candidate；协议保留原 QP 如失败仍作为 diagnostic arm 报告的分支，但此次未触发。资格是当前 profile 的旧 1004 状态结论，不是任意硬件或新状态保证。见 [完整资格收据](run/OLD_1004_FORWARD_QUALIFICATION.json)。

## 新场景主要结果

IID 为 16 worlds、8,836 states；OOD 为 16 worlds、6,712 states。以下是 root utility 相对 A 的变化，量纲是该合成任务的 utility，不是交易收益率。

| law | 臂 | IID 平均 root Δ | OOD 平均 root Δ |
|---|---|---:|---:|
| independent | A | 0.0 | 0.0 |
| independent | direct_ridge | -0.05397972881314581 | -0.022942700989301602 |
| independent | gd_20000 | -0.05397972881314581 | -0.022942700989301602 |
| independent | compiled_qp | 0.029368627150422412 | 0.017000581501898173 |
| independent | positive_margin_qp | 0.029368627150422412 | 0.017000581501898173 |
| learned | A | 0.0 | 0.0 |
| learned | direct_ridge | -0.05486765963265548 | -0.025316058590950707 |
| learned | gd_20000 | -0.05486765963265548 | -0.025316058590950707 |
| learned | compiled_qp | 0.02565546342228438 | 0.01695215885477389 |
| learned | positive_margin_qp | 0.02565546342228438 | 0.01695215885477389 |

A 的 independent IID/OOD 平均 root utility 为 0.19652038639326408 / 0.19955900146701278；learned 为 0.18371334049271115 / 0.18807685585591402。

相同均值有完整身份支持：direct ridge 与 GD20000 在 32/32 worlds 的 action hash 和 64/64 law-worlds 的 value hash 相同；两个 QP 也分别为 32/32 和 64/64 相同。不同系数在测试的有限状态上实现了同一策略。positive-margin 版本改善实际数值间隔，本轮没有额外策略质量收益。

## 全状态退化：未闭合的科学缺口

| law | 臂 | IID 负状态数 | OOD 负状态数 | IID 最坏全状态 Δ | OOD 最坏全状态 Δ |
|---|---|---:|---:|---:|---:|
| independent | direct_ridge | 718 | 227 | -0.5535469912534295 | -0.6144421745460502 |
| independent | gd_20000 | 718 | 227 | -0.5535469912534295 | -0.6144421745460502 |
| independent | compiled_qp | 229 | 61 | -0.48979515078378544 | -0.24603895871136938 |
| independent | positive_margin_qp | 229 | 61 | -0.48979515078378544 | -0.24603895871136938 |
| learned | direct_ridge | 741 | 229 | -0.5669381046561416 | -0.4886688508356978 |
| learned | gd_20000 | 741 | 229 | -0.5669381046561416 | -0.4886688508356978 |
| learned | compiled_qp | 241 | 61 | -0.504199134742281 | -0.24266558363775353 |
| learned | positive_margin_qp | 241 | 61 | -0.504199134742281 | -0.24266558363775353 |

两 QP 在两种 law 下都有 6/16 个 IID root 和 2/16 个 OOD root 退化；independent 最坏 root Δ 分别是 -0.1358091496804386 和 -0.18799999999999997。两个 QP 改变 333 个 IID 动作及 87 个 OOD 动作；direct/GD 改变 1595 及 601 个。

平均改善不能代替全状态采用门。旧集合上的鲁棒 gate 和精确权重编译证明的是该集合的目标保持性，未受约束的新状态仍可退化。新场景全状态保护没有闭合，不应自动采用这些候选。

ridge 和 GD20000 使用相同支持、目标及正则，最终策略相同；本实验没有发现直接求解相对该梯度对照的质量优势。降低回归损失也没有转化为更高任务回报。若后续研究表示、Belief 或终端动作结构，应重新冻结方法与测试集，不能据此调参后沿用这 32 个场景的“新测试”身份。

## 复现与交付

在已核验的 Python 3.12、NumPy 2.3.5、SciPy 1.17.0 单线程环境中，公开入口命令：

```sh
python3.12 kaggle_entry_v3.py \
  --runner-commit e7b6e4118dc8368cc3f9156e3312fe7ab3119791 \
  --runtime-commit 01487bc6076a23e72d5a447d37a15752ef4efe8b \
  --output /kaggle/working/fit53_v3_result
```

实际 payload 先安装 SHA256 固定的 Python 3.12.16，再执行入口；来源见 [PYTHON312_RECEIPT.json](PYTHON312_RECEIPT.json)。这里给出的是复现说明，不表示本次在本地再次执行。

- [RESULTS.json](run/RESULTS.json)：完整聚合及资格结论。
- [AGGREGATE.csv](AGGREGATE.csv)：20 行，split × law × arm。
- [PER_WORLD.csv](PER_WORLD.csv)：320 行，32 worlds × 2 laws × 5 arms。
- [run/worlds](run/worlds)：全部 32 个原始 world 结果。
- [FRESH_SCHEDULES.json](run/FRESH_SCHEDULES.json)：新合成 schedules。
- [CANDIDATES_FROZEN.json](run/CANDIDATES_FROZEN.json)、[EXACT_WEIGHT_TRANSPORT.json](run/EXACT_WEIGHT_TRANSPORT.json)：候选封存与精确传输收据。
- [INDEPENDENT_COLLECTION_CHECK.json](INDEPENDENT_COLLECTION_CHECK.json)：收集后只读交叉验证。
- [LATEST_RESEARCH_BOUNDARY.md](LATEST_RESEARCH_BOUNDARY.md)：近期代码与历史 checkpoint 的对应边界。

关键 SHA256：protocol `64b3fb61eed3c1e04a295f5f461847e8c73cf28a7f93bfdd3b60d62518a09ce1`；schedule `dd24aa8b7349c893c3616a69d1161fb8668ea13180e1ff2a64c066cae8f5c6ab`；candidate seal `e249a542d5bd0155f9d54ac885bf3f6241092bc6f3701af8e8af3025bc8d825f`；RESULTS `7660c87793cfae54bf792541f374e3627afb7aa1b6fa2ae7613bc07f8a68973a`。真实 collected ZIP 为 53,181 bytes，SHA256 `9893ac6e2c925de18fc7ca22b9f0c8cea226095a49285baf08752fa8877c496e`。

本目录没有完整 checkpoint、私有市场数据或账户凭据，没有更改 live 模型、生产指针或交易动作。完整 allowlist、字节长度与摘要见 `DELIVERY_MANIFEST.json`。
