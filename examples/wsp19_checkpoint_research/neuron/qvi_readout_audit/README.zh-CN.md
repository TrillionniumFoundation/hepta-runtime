# QVI 实际 checkpoint：固定重放与 90 词编辑

本目录分析 2026-12-08 训练、随后纳入 Hepta Neuron 主线的两个完整小模型，任务为 PenDigits 十分类。它们不是 fit53 新版或 pocket4 实时交易模型。协议在本轮首次 QVI forward、特征提取和官方测试评分前封存。

## 来源

模型在 `hepta-private-ci@b49ecb2b7b88c95a855572b815bc514ac8413ca2` 的 `codex-rs/hepta-neuron/fixtures/hcsn_qvi/`；原训练档案、格式和 oracle 固定于 `c3a090dc05ece8a6c821cd9fc39fd489ec33d38b`。完整 URL/SHA 见协议 source_bindings。最新主线 ref 不表示历史导出等于实时权重。

| 母本 | 字节 | SHA-256 |
|---|---:|---|
| trained_raw | 1526 | 143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299 |
| trained_anchored_folded | 1526 | 0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26 |

`STATIC_INPUT_AUDIT.json` 实际核对两个 seed271 归档共 78 个 regular members 的长度与 SHA。raw 原 FP32 转 binary64 后完整匹配导出；anchored 前 76 词匹配最终 `core.*`，head 折叠匹配原 export 记录。两模型 **166 词全部不同**，包括内部 76 词，是分别训练的母本；二者质量差不能归因于仅改 head。

原训练为全 166 参数 CE/Adam、20 epochs、lr .02、batch 256、clip 5，旧开发集用于选择 epoch。初次 Colab 部分超时，anchored 后续恢复档案与最终 NPZ 已分别绑定。静态审计没有运行模型；实际复算结果须依据执行收据，不能把原 README 数字冒充本轮复现。

## 参数和计算图

198-byte header 后是 166 个 little-endian binary64。payload 起点不按 8 bytes 对齐，HIA 需先取 payload 再拼回原 header。

| 字段 | 形状 / 词数 | 文件偏移 | 作用 |
|---|---:|---:|---|
| input | 4×5 / 20 | 198 | 五维输入到前四个 cell drive |
| bias | 8 / 8 | 358 | 八个 drive 常数 |
| raw_gains | 8×2 / 16 | 422 | softplus 后以固定负/正符号作用于 call/risk 观测 |
| links | 24 / 24 | 550 | 八个自连接与前四到后四的 4×4 连接 |
| initial_boundary | 8 / 8 | 742 | sigmoid 后初始 boundary |
| readout | 8×10 / 80 | 806 | 八特征到十类 logits |
| offset | 10 / 10 | 1446 | 类别偏置 |

每个 cell 存 40 个 active-law 网格、8 个 remaining-age 队列位置和 escape 账本。law 与局部解析场形成 call/risk 观测，再与输入、gains、links 形成 drive；sigmoid 目标和松弛更新控制 boundary。八位置轨迹每位置重复十次，共 80 steps。八个末层特征是后四个 cell 的时间平均归一化 boundary 与最终 boundary，各四维；head 为 `features @ readout + offset`。

固定网格、紧区间与 CFL 条件保证实数模型下 Euler law 非负并守质量，age 队列一步移位。Reset 的 cubic deposition 使用新 boundary 坐标系，物理一阶矩对应固定 reset 点。不能用矩阵指数替代该 FIFO/Euler 时间约定。boundary 凸组合保持紧区间；浮点仍需检查质量误差，不等于逐位证明。

原 oracle 明确将局部连续 QVI 场作为 features，而非动态 boundary 策略的全局离散 Bellman value。分类任务没有市场 Belief、Call/Put 行权、Continuation Q 或 NDU 全局交易目标，其准确率/CE 不能解释为交易收益或 NDU 最优。

## 固定实验设计

原协议 15,369 bytes，SHA `a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23`。原 7494 官方训练行沿用原 split：5999 fit、1495 development。开发集已用于原 epoch selection。官方 test 3498 行未被这些原始 QVI fits 或本轮候选选择使用，但曾向另一 PEN 家族暴露，不是全球未见测试。

先用原 pinned NumPy oracle 重放全部 1495 开发行，对 retained Torch FP32 logits 检查原 Rust fixture 的阈值、正确计数及零 argmax 差异。实际执行是 NumPy，不是 Rust crate。任何资格失败即保留失败并停在拟合与官方测试之前。

两个母本各固定五臂：parent、full_direct、full_gd、bias_only_direct、physical_weights_only_direct，共十臂。只从各自 5999 fit features 计算 mu 与 population std（下限 1e-4）；九维坐标为标准化八维 feature 加常数 1。目标 `onehot-.1`，原母本每行 class-centering 仅用于 residual，不修改母本。

目标 `||Xδ−R||²/n + .001||δ||²` 的 lambda 作用于九维标准化更新，包括常数偏置。direct 解 9×9 Gram；GD 从零开始，步长 `1/(λmax+λmin)/(1+1e-12)`，首次相对梯度 ≤1e-12 停，否则保留第 200000 次更新。无 dev/test 分数参与停止或参数选择。这里允许的是明示 full_gd 的固定 readout 对照；协议限制中的 “No new model training” 指不增加全 166 参数重训或其它未声明模型训练。

更新还原为 `dW=δ[:8]/scale`、`db=δ[8]−mu@dW`，加到原未中心化母本，保留 class-common gauge。bias-only 仅十个物理偏置词；weights-only 约束 `δ[8]=(mu/scale)@δ[:8]`，求八维系统后物理偏置保持原 bits，只允许 80 个 readout 词。无新增 norm cap；报告位变化与物理/标准化范数。represented zero 更新保持原位模式。

八个编辑候选全部序列化/反序列化、检查 806-byte prefix、支持集与有限性并封存后，才读取官方 ZIP，核验其 SHA 与 train 行完全一致。所有十臂报告 fit/dev/test 的 accuracy、稳定 CE、按类求和的 Brier，以及相对自身母本的逐样本改善/恶化/最坏损失；负结果不删。MSE ridge 不同于原始 CE，全 fixed-feature 比较不能外推 full166 训练上限。

## 恢复、运行和原生接口

全局 scratch 重置发生在任何 QVI forward 之前。原协议按已记录 SHA **精确恢复**；旧 source seal 的 bytes 丢失，新科学源重新封存，`RECOVERY_NOTICE.json` 保留旧 SHA 并明确不冒充原源码字节。源与静态来源审计同时备份 ROG。恢复只改变传输：`cloud_payload.py` 内嵌带 seal 的通用代码 ZIP，未上传模型/数据数组；原模型、数据 Git refs 与 SHA 不变。代码随后可按实际 bytes 同步发布。此方式经根代理授权，不以等待 Git 发布延迟云计算。

HeptaCompute 固定 Kaggle CPU、1800 seconds。Python 3.12.16 分发包与解释器 SHA 固定、NumPy 2.3.5、BLAS 单线程。源码与协议在 forward 前校验；环境失败也写可收集收据。完整私有 ZIP 包含 derived 模型与 features，公开发布须使用明确 allowlist。

`fit_packets.npz` 使用 `<parent>__G/B/mu/scale/theta0/parent_readout/parent_offset/delta_direct/delta_gd`；`feature_cache.npz` 使用 `<parent>__fit_features/__dev_features/__test_features` 和 `fit_labels/dev_labels/test_labels`。每母本/样本只提特征一次，各 head 共用。模型 `models/<parent>__<arm>.hcsnq`，原母本 arm 为 `parent`。

每个 `packets/<parent>.ldlt9.f64le` 恰为 1368 bytes：已含 .001I 的 row-major 9×9 G（648 bytes）加 B.T 的十个连续 9-vector（720 bytes）；HIA 不得再次加 ridge。独立原生后端为数值/编译保持性验证，不能按 test 选择为第十一臂。

合成数学检查 `python -m unittest test_solver.py` 没有真实数据评分。正式命令 `python run_qvi.py --cache CACHE --output NEW_OUTPUT`；`--input-audit-only` 仅来源检查。协议/科学源封存后保持不变，结果另存。
