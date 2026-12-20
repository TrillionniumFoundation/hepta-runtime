# 固定 16 个模拟世界的三块参数 2×2×2 归因协议

## 目的与边界

本实验诊断 parent 到 reference 的收益变化来自哪些已选定参数块及其交互。全部 16 个世界和其结果已经曝光，属于事后机制诊断。没有新抽样、训练、拟合、候选筛选或生产晋升；不能把结果称为未来 Trader 数据、fresh holdout 或泛化验证。

先逐字核验两个完整 artifact：除 network 外所有字段相同；network 中仅下面三块变化，且三块互不重叠。其余 4,080 个 network 存储词完全相同。三块合计 244 个词均发生变化。

| 因素 | 精确参数范围 | 词数 | 含义 |
|---|---|---:|---|
| A | w1 的全部 48 行、零基列 3 | 48 | 原 public_features 的第 4 项 state["charges"]，已支付累计费用 |
| Q | w2 的第 0–2 行及 b2 的第 0–2 项 | 147 | 三个 continuation 输出 |
| B | w2 的第 3 行及 b2 的第 3 项 | 49 | Belief logit，原 sigmoid 与双 submit 解码保持原样 |

A 改变共享 hidden，因此能同时影响 Q 与 Belief 读出。三个因素是人为选择的参数块，不是三个自然独立机制；Shapley 只是这八个具体插换模型上的归因约定，也不能解释为训练因果效应。累计费用项是合法的原表示输入，移除它是结构消融，不是补回原奖励中遗漏的费用。

## 固定八格及保存的端点

bit 顺序固定为 A、Q、B；0 取 parent 原 F64 词，1 取 reference 原 F64 词。000 直接使用 parent 原 gzip 和原缓存；111 使用 reference 原 gzip 和原缓存。它们不重新序列化成所谓原字节，不重新执行 Actor 或 DP。

六个混合格 001、010、011、100、101、110 在执行前一次构造，逐词验证每个词恰好来自指定原模型。每个完整 gzip artifact 的 SHA 固定于 CANDIDATES.json。所有格都保留，不能看结果后删格或改参数。已有 R3/LP 不进入此归因集合，也不因某个混合格表现较好就改动另一次 fresh 评估的候选集合。

## 输入和原 Actor

输入完整复制自已完成 Fresh16 私包，源 ZIP SHA：
532445ac35cde2e181a072a9b8962a7b5758b56ae1c2f0bdf1bd15548e47c089。

每个世界使用原 INPUTS、原 parent/reference 前向 NPZ、原 ALL_EXACT_VALUES 和 WORLD_COMPLETE，合计 80 个逐 SHA 绑定的文件。global world 0–7 为 IID 的 local index 0–7；global world 8–15 为 OOD 的 local index 0–7。16 个回执、public hash、state-order hash、根及状态数在任何新 Actor 之前全部核对，避免重复上一个 Q-only 事件的索引域错误。

只加载原 legacy_task.public_features、joint_task.public_features、完整 joint_deploy.NumpyPolicy 以及原常量和 prior_mass 的 AST；完整原源码逐字固定，Actor 的两次 MatMult 和所有表示、belief、bank 运算原样保留。不会导入旧研究脚本的 main，不构造 Oracle、不重新生成世界或 law，也不重跑 parent/reference 的模型。

当前 NumPy、SciPy、BLAS、Python、libm/libc、FE_TONEAREST 与 affinity 已按原数值 profile 观察并匹配。执行前后再次检查；这绑定命名数值环境，不是所有硬件和操作系统的形式证明。

## 价值计算与计数

所有格都在同一个原 state 顺序、合法动作 mask、原 learned/independent 两个 law、原终端奖励与逐边增量 fee 上求值。原 fixed_value_core.prepare_law 仅对 32 个保存 law 作归一化和 DAG 结构核验；没有新的 law 构造。原两个端点的值只做直接 Bellman 代入核对，不重新做 DP。

六个新格分别调用原 Actor，对合法 q 做与原执行一致的低索引 argmax，然后对两个固定 law 各做一次固定策略逆 DAG DP。

| 项目 | 严格计数 |
|---|---:|
| 固定世界 | 16（IID 8、OOD 8） |
| 原状态数 | 6,197 |
| 新完整混合 artifact | 6（准备阶段构造，执行中编辑为 0） |
| 新 Actor 实例 | 6 |
| 新 Actor.predict | 6 × 6,197 = 37,182 |
| 新固定策略 DP | 6 × 16 × 2 = 192 |
| 新 DP 状态更新 | 6 × 6,197 × 2 = 74,364 |
| 保存端点 action/mask 核验行 | 12,394 |
| 保存端点直接 Bellman 核验行 | 24,788 |
| 已有 law 核验 | 32 |
| world-law-state 归因组 | 12,394 |
| 非空子集 dividend | 86,758 |
| Shapley 值 | 37,182 |
| RNG、熵、世界生成、Oracle、优化器、梯度 | 0 |

Actor 和 DP 都有前置操作上限及持久开始标记。失败保存当前位置、完整计数和可用的部分前向，随后停止，不能补样本、换 key 或重复已经开始的科学工作。

## 精确交互与 Shapley

在每个固定 world-law-state，令 v(S) 为使用因素子集 S 的格的精确固定策略价值。基准 v(∅)=v(000)。对七个非空 T 定义 parent 锚定的 Möbius dividend：

d(T) = Σ_{U⊆T} (-1)^(|T|−|U|) v(U)。

报告三个单因素项、三个二阶交互、一个三阶交互，不能只给 Shapley 而隐藏正负抵消。每个因素 i 的 Shapley：

φ_i = Σ_{T∋i} d(T)/|T|。

全部使用 Fraction，以原保存浮点词定义的精确有理数为基础；逐组核对所有八格的 Möbius 重构、Σ d(T)=v(111)−v(000) 和 Σ φ_i=v(111)−v(000)。d(∅) 不加入 Shapley。这里的单因素项是 parent 锚定项，不冒充跨背景平均的传统主效应系数。

四个主端点为 IID/OOD × learned/independent；每端点的根均值始终 n=8 世界。保存每世界根的八格值、七项交互、三个 φ，以及全部状态的精确向量。根属于全状态集合，不额外计成新的样本。两个 law 共享世界，状态也互相依赖；不把它们当独立观测，不提供随机或虚构置信区间。

## 资源、准入和历史

准备只运行了参数复制、人工张量/精确归因小例子、AST/metadata 校验和环境观察。58 项资格检查通过，0 真实 Actor/DP/RNG；这不是模型质量验收。

拟冻结限额：worker 2 GiB 地址空间、512 MiB RSS、CPU soft/hard 119/120 秒、150 秒 alarm；supervisor 从入口到最终校验 180 秒以内，worker+supervisor CPU 合计最多 120 秒；owner 等待 195 秒。输出总上限 128 MiB，启动要求 512 MiB 可用空间。单线程 BLAS、原 affinity [0,1]。地址空间、worker RSS 和总 CPU 是不同约束，外层嵌套 CPU 不重复相加。

整个准备包和全部 SHA 保存 Library 后，还需 root 对精确 freeze/protocol 签发，才可启动一次。当前没有 ROOT_REVIEW、launch marker 或 run 目录；本准备本身不授权执行。旧 Q-only 失败、OOD 续算及其他研究事件保持各自独立身份。
