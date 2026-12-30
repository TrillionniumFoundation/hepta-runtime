# 实际 G 终值上的固定 NDU shadow 桥

本目录把已经通过 348 次公共资格的 `ndu_y128_order` 接到 G 已完成回放所保存的实际终值。固定调用数为 **120=4 臂×5 split×6 候选**，每个候选都与本 split 的 `unchanged` 比较。方法固定为 `zero`、`constant`、`direct`、`GD128`、`GD512`、`permuted`，不按质量符号筛选案例。

准备阶段与原生执行阶段分开：`prepare_shadow.py --declare` 冻结与 G 新结果无关的来源、规则和完整矩阵；收到完整 G 结果及独立保留的文件大小/SHA 后，`--bind` 做纯数据校验并冻结最终协议，仍是 0 native。只有主代理审查最终协议后，才运行 `run_shadow.py` 一次。新输出目录必须不存在，未知原生执行结果不得换目录重跑。不得重新执行 348 次公共资格。

## 数据与科学边界

每对输入都是实际的 128 个 binary64 终值字：前 64 个是原 ARM 的 image marginal，后 64 个是 G 真实完整 Predictor 回放得到的 speech Y。TRAIN 的 image 来源是 `final_train.content.continuation[:64]`；validation/test 用相应 `final` 记录；lineage_unseen/external 使用原 TEST image marginal。后两组不是新的成对多模态样本。比较双方的 image 字节完全相同。

模型身份来自 Stage A、四个 ARM 和 G 的固定来源链。bridge 重新核对 G 完成全部 2080 次 Predictor batch、24 次候选编辑/恢复、960 次恢复 batch 的记录；所有实际 checkpoint 原身份、完整已选与未选参数关系、候选 runtime generation、五组恢复输出检查均需通过。bridge 不再加载 checkpoint、Torch、模型或样本媒体，不调用 forward 或梯度，不改变 G 实验或候选参数。

同一实际 128 字向量必须同时匹配 G 的 `image_anchor_identity`、speech `identities.y`、完整 `terminal_bytes_sha256`、精确均值/总体方差、Q128 区间和 `quality_vs_unchanged`。数学重算用 Fraction 与整数二分平方根包围，不把可编辑价值头自评当真终值。对 train/validation/test，unchanged speech Y 还必须逐字节等于原 ARM；lineage/external 的 unchanged 来自其自己的 G 回放。

状态 0/1/2 分别表示相同、逐项严格占优充分条件成立、存在下降而本判据不决定 NDU 方向。状态 2 必须保留完整 evaluator 的 NDU 结论，不能改写成自动退化。shadow 状态只是一项固定实数终值判断，不授予采用权限，也不证明全分布收益或最优权重规划。

## 内存、事件和失败

每次只读调用使用两个独立自有分配，各为 32 字节前 canary、1024 字节实际输入和 32 字节后 canary。调用后比较完整 owner 字节，并记录双方调用前后 owner SHA。事件严格按 `dispatch`、`native_return`、`verified` 排列；actual 原始 u64 返回先持久化，再做返回值和 owner 断言。共固定 120 次调用，不补额外正负控制。

ELF、Core、源码、资格结果、独立资格审计、原 qualification protocol/events 和实际 loader 文件都绑定至先前资格身份。通过原 sealed loader 运行并检查执行映射；指定文件身份不是完整执行闭包或 authority。执行后重新核对全部具名源文件；完整旧模型复原的证据来源是 G 已保存的实际恢复检查，本桥不重新执行恢复 forward。

预算为 1 CPU、512 MiB 地址空间、60 CPU 秒、120 wall 秒，单文件上限 16 MiB，0 远端任务。失败保留原目录、已持久化事件及可能的部分结果。SIGKILL/abort 等不能产生完整终态时保持未知，不能用新调用覆盖原未知结果。

## 发布边界

`LOCATIONS.private.json` 与可能的 `FAILURE.private.json` 保留私有，不能入公开包。原 G/ARM 文件只读，不复制到本目录公开工件。公开协议、结果与事件只输出来源 SHA、generation/工件身份、标量矩/区间、计数和实际返回，不输出 image_Y 或 speech_Y 数组、checkpoint 参数或绝对源路径。

需公开的核心文件为本说明、三个 Python 源码、规则/最终协议、正式调用收据和成功或失败的公开事件/结果。正式执行仍由主代理审核与调度，本准备工作不自动启动 native。
