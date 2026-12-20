# Pocket4 实际 ACT 输出头：可达性、训练对照与校准诊断

## 结论

本轮检查了 Pocket4 实际训练状态、基础模型、latest 候选的真实 LoRA 字节与此前 72 行激活捕获，并实际生成、重载、评估、回滚 30 个输出头候选。latest 是训练产物身份，不等于已通过 admission 的 incumbent 或线上启用模型。结果明确：**对父中心、前 64 列、0.5% 相对 Frobenius 半径的有效实数线性层可行集，任何编辑都不足以让本批数据的一行跨过原 ACT 接受门。** 这不依赖直接编辑、PGD 或增加优化器步数。30 个实际候选另有 F32 重载重放证据；实测误差远小于本次缺口，但不是全部 factor 字形或执行设备的统一浮点误差证明。

直接编辑让已暴露训练行的交叉熵从 0.809268695 降至 0.808294254，但 10、80、1000 步梯度得到相同的已存储 F32 行为；打乱标签后也出现几乎相同的下降。所有候选 ACT 次数为 0，原名义成本为 0.5。此结果不是新的泛化、交易收益或全局 NDU 改善。

## 1. 实际设备与检查点

现场状态时间：2026-12-20 07:47:25 America/New_York。资源守护进程存在，实际训练计数为 RUNNING=0、ADMITTED=0、COMPLETED=114、FAILED=2，状态 `HOLD_NEW_TRAINING_FORWARD_WINDOW`。当时 blocker 为 `HOST_FULL_MEMORY_PSI_PRESSURE` 与 `TRAINING_AND_FORWARD_WINDOW_DO_NOT_FIT`。下一次日历可行时间为当日 17:15 New York，但不保证届时资源和数据也可用。

最新候选目录更新时间对应 2026-11-04 17:17:07 New York。完成次数不是累积更新次数：原配置每个作业从固定父候选开始并重置优化器。价格阶段最多 32 个独立行／64 步，ACT 辅助阶段最多 40 个独立行／80 步，重复行不增加独立样本数。

该候选的 `latest_candidate_registration` 明确记录 `training_state=COMPLETED`、`state=NO_FORWARD_TRIAL`、`trial_allocated=false`、`future_observations=0`，原因是 `NO_CONTINUOUS_OPEN_WINDOW_FITS`。登记不是模型表现结论；评估快照同时记录 `promotion_performed=false`。因此本报告评估的是已训练但未获得前向试验的 latest 产物，不把它写成已通过验证或线上启用的 incumbent。

实际模型是 `convaiinnovations/laya-multilingual` revision `e4e9ddf21a7b1903b7acffd8814ad4307bf63a67`，编码器为 `jhu-clsp/mmBERT-base`。基础 safetensors 为 643,835,514 bytes，321,908,998 个存储标量（其中 3 个是 temperature buffer；模型参数元素为 321,908,995），170 张量（169 F16、1 F32），包含 22 encoder 层、两层 transformer head、scorer、act_head。基础 SHA-256：

`9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204`

没有直接命名为 First-Passage、Reset、Call、Put、Belief、Continuation Q 或 NDU 的张量。需先建立六个研究机制与实际计算图的映射，不能按研究模块名猜测检查点中的缺陷。原允许参数位置为 scorer.1 四行 rank-2、scorer.3 一行 rank-1、act_head.2 两行前 64 列 rank-1，最多 3968 effective coordinates。ACT 标签表示固定父答案正确性，不是交易执行权限。

## 2. 数据与决策口径

使用 2026-12-17 的真实固定 72 行 GPU 捕获：32 PRICE、40 ACT，全部是已暴露历史数据，没有新标签或新观测。本轮没有新增 encoder／完整模型前向。40 ACT 行全部作为诊断拟合行，不把旧标签重新划分成未见 holdout。32 PRICE 行只作为无标签输出保护锚点；其价格标签不进入 ACT 拟合。ACT 标签来自 `parent_correct`，不能误用 receipt 的七分类 `target_class`。

数字输入 gzip 74,158 bytes，SHA-256：

`36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2`

包含 72×256 F32 hidden、72×2 原 logits、base／parent ACT 权重、bias、latest 完整 LoRA 与逐行 SHA。latest adapter SHA：

`94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`

原研究门：ACT index=0、ESCALATE index=1；T=2688.9150390625；p_ACT≥5/6 接受；|margin|>10T 则 OOD 弃权；错误 ACT 成本 3、ESCALATE 成本 0.5。来源：[原源码绑定报告](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/a0555bae/qualification/wsp_current_checkpoint_study_20261218_6016/POCKET4_ACT64_DIRECT_EDIT_ZH.md)。raw argmax 不能代替该门。

NumPy 以两个 F32 linear 后相加重建 LoRA，与原 GPU logits 最大绝对误差 0.000732421875。没有宣称 GPU 与 BLAS 逐字节一致；决策门用 F64。

## 3. 可达性推导

父头 W∈R^(2×256)，可编辑前 64 维激活 h_i，raw ACT margin m_i=l_0−l_1。任何该掩码内的 ΔW 满足：

\[
|\Delta m_i|\leq\sqrt2\|\Delta W\|_F\|h_i\|_2.
\]

它覆盖任意 2×64 实数编辑，包含原 rank-1 参数化。父 head 实际范数 0.8278413909381869，半径 r=0.004139206954690934。父 head／当前冻结特征的 margin 范围 2514.87499–2721.41737，而接受门需：

\[
m_i\geq T\log5=4327.641807181407.
\]

所有 72 行允许的最大 margin 移动不超过 14.840213576889083。给 20 个正 ACT 标签分别取最有利方向，距门最少仍差 1612.4575832203382。因此在此有效实数范数预算内，这批行都不能变为 ACT。完整结果保存逐行上下界及门差。这是有效权重矩阵的数学界；原程序以 F32 合并权重计范数、以未合并的两个 linear 执行 LoRA，不能仅由本轮观测误差把它升级为任意极端 factor 或全部设备的浮点证明。

再要求保护 32 PRICE action margin 时，32×64 锚点矩阵秩为 32；剩余核维数虽为 32，ACT 特征在核上的分量很小，父中心范数球可动 margin 上界最多 0.0004821687897535682。实际实验保护当前候选输出，使用仿射约束 X_PRICE(v−v_latest)=0，同时保留父中心范数；没有混淆保留当前输出与保留父输出。

结论仅针对这一检查点、固定特征、掩码、半径与决策门；不排除修改编码／前层后取得收益。

## 4. 同预算对照

直接法对固定校准 margin ±log9 求解信赖域最小二乘：一次 SVD、一维乘子二分，零梯度。PGD-MSE 使用相同平方目标；PGD-CE 另用校准交叉熵。梯度步数 1、10、80、1000，另有标签置乱及五个同范数随机方向。保护与无保护各 15 臂。

| 方法 | 校准 CE | ACT／40 | 原名义成本 | PRICE margin 最大变动 |
|---|---:|---:|---:|---:|
| 原 GPU latest 候选捕获 | 0.809268695 | 0 | 0.5 | 基线 |
| 父 head／当前特征 | 0.809508487 | 0 | 0.5 | — |
| 直接编辑，无保护 | 0.808294254 | 0 | 0.5 | 11.915527 F32 |
| PGD-MSE 1 步 | 0.808294258 | 0 | 0.5 | 11.915527 F32 |
| PGD-MSE 10／80／1000 步 | 0.808294254 | 0 | 0.5 | 11.915527 F32 |
| PGD-CE 80 步 | 0.808294254 | 0 | 0.5 | 11.915527 F32 |
| 标签置乱直接编辑 | 0.808294259 | 0 | 0.5 | 11.915527 F32 |
| 五随机方向，无保护 | 0.809408–0.809674 | 0 | 0.5 | 分别记录 |
| 直接编辑，32 PRICE 保护 | 0.809268695 | 0 | 0.5 | 0 F32 |

置乱标签仍有近乎相同下降，说明该下降几乎不依赖正确标签配对，主要对应共同缩小偏向 ACT 的 margin，不能当成学到区分正确／错误答案的新能力。

30 个候选均为独立 safetensors，保留 header 与六个张量，只换 ACT A/B。重载实际 F32 字节，再计算 BA、effective W、输出和范数，检查其他张量及未选列不变。所有实际单头相对范数≤0.005，全部反向字节补丁恢复原 adapter SHA，落盘读回一致，未部署。

本地整组约 0.89 秒，不含历史模型捕获／设备 I/O。一次直接法约 0.012 秒；PGD-MSE 1 步约 0.0036 秒、10 步约 0.0032 秒、1000 步约 0.067 秒。单次时间不是稳定速度基准；本例少量梯度步已等价，不能声称直接法必然更快。主要算力节省来自可达性判据提前排除无效搜索。

## 5. 事后单温度校准

这是主实验后追加的 posthoc 诊断，不是新 holdout。固定父 ACT head 在当前特征上的 logits，求一次非负逆温度 β=1/T 的凸 CE 最小化。β=0 处导数为 +2.576434326171875，所以全局最小为边界 β=0（T→∞）。正确组 raw margin 均值 2628.127893，错误组 2638.433630，排序对正确性略为相反。

| 指标 | 原父 head 校准 | 事后温度最优 |
|---|---:|---:|
| 校准 CE | 0.809508487 | log2=0.693147181 |
| Brier 两类之和 | 0.603807041 | 0.5 |
| p_ACT | 约 0.719–0.733 | 0.5 |
| ACT 次数 | 0 | 0 |
| 原名义成本 | 0.5 | 0.5 |

两次导数评估约 0.00014 秒，零权重修改。门 5/6、OOD 和成本不变，未发布或部署无穷温度校准器。分数下降没有变为决策收益。

## 6. 事后配对排序可达性

进一步用同一批 20 个正 ACT 标签与 20 个负 ACT 标签组成 400 对，不增加拟合或模型前向。设 d_ij=m_i−m_j，其中 i 为正例、j 为负例。对同一父中心有效实数范数球，有：

\[
|\Delta d_{ij}|\leq\sqrt2\,r\,\|h_i-h_j\|_2.
\]

这个集合包含所有允许的 rank-1 编辑，也允许任意 2×64 编辑，因此得到的是乐观上界；每对各自的最优方向不保证能由一个共同编辑同时实现。

| 排序诊断 | 结果 |
|---|---:|
| 父 head AUC，F64 实数／F32 重放 | 0.4575／0.4575 |
| latest 候选原 GPU AUC | 0.46 |
| 父 head 错序对数 | 217／400 |
| 数学预算内不能翻转的错序对数 | 216／400 |
| 数学预算内必然保持正确的对数 | 183／400 |
| 任意同预算实数编辑的 AUC 范围 | [0.4575, 0.46] |

因此 latest 已达到该宽松 pairwise 上界。本例缺陷不只是原接受门较高：同预算内几乎连正确与错误答案的排序也无法改变。每对可改变量上界为 0.015744–1.066439；最接近可翻转的不可达错序，对所有最有利实数方向仍有 0.674364 的负 margin 差。

父 head、latest 与 30 个已存储候选的 NumPy F32 未合并执行，相对相应有效存储权重的 F64 线性层，观测最大单行 margin 误差为 0.0003589903。额外给每对加上 0.01 的经验保守余量，仍是 216 对不能翻转、乐观上界 0.46。此敏感度检查仅覆盖实测候选，不是任意 factor 或 kernel 的统一误差证明。

共同 bias 与严格正的温度缩放不会改变排序。上一节 β=0 的无穷温度极限会把所有预测压成平局、AUC 变为 0.5，但这不产生区分能力。本节全部使用已暴露的 40 标签，耗时约 0.114 秒；只定位这批固定表示在当前掩码与预算下的瓶颈，不提供新泛化证据。

## 7. 全局约束与剩余工作

独立重建的 parent scorer.1／scorer.3／act2 平方范数分别约 383.319457272、0.173420254、0.685321369；固定 PRICE delta 平方和约 0.00004028137237。若原全局规则为三层聚合 Frobenius 比例≤0.0025，剩余 ACT 半径约 0.0485884，大于单层半径。本标量采用独立逐步 F32 舍入，不替代原部署 norm_report。本实验正式结论只依赖单头的宽松上界，未宣称完整 admission 通过。

本轮已取回并校验原源码完整字节与原 profile，并完成下面所列的原 Torch 四臂执行。后续还必须补齐六个研究机制的实际计算图映射、状态编码／归一化与原 raw quote 输入对照、冻结方案后的新未暴露时间窗，以及完整删失／接受率／成本／NDU 评估。当前有限数值诊断通过不等于全部已经 HIA 原生化。

## 8. 原部署 Torch 四臂与完整三层预算：已实际完成

独立验证执行原 `MaskedActionLinear`、原 v2 inference 和原 `TradingDecisionCell.norm_report`，不是只运行模仿实现。20 tests、0 skip；noop、direct_unprotected、direct_protected、permuted_labels_unprotected 四臂均通过。原类与独立同平台 Torch 图逐词相同；保存后的有效矩阵与独立整数 IEEE-F32 检查逐词相同；四臂原门接纳均为 0、成本均为 0.5。protected 在 32 个 PRICE 锚点上的 64 个 ACT 输出字全部不变。

四次原三层 norm_report 全部通过：ACT 相对范数最大约 0.00499995034；全局相对范数最大约 0.00038658304。预算分母通过固定 head snapshot 重建：原 row-LoRA 未编辑行取 parent，编辑行取保存的 base 行，并与原源码行掩码绑定；没有重新读取整份 643MB 基座。该事实不能写成全 checkpoint 当前字节已重新验证。

CPU 单线程，Torch 2.13.0+rocm7.14.0，主验证约 3.296148 秒，28 次 F.linear 和 8 次 F64 softmax batch（测试图调用另计）。CPU noop 与历史 GPU 输出的 144 个字中 114 个不同，最大绝对误差仍为 0.000732421875；合并与未合并 CPU 图也有 64 字不同。同平台原类重放一致性不能扩展为跨 kernel 的 bit parity。

完整公共结果和原码绑定见同 runtime 研究分支 `experiments/weight/laya_act_protected_edit_20261220_4e1f/`。本节完成了四个候选的原源码和完整预算检查；其余 26 个候选仅有主实验的 NumPy/F32 保存重载、单层预算与字节恢复结果。完整模型的泛化和 NDU admission 仍未通过。原生 HIA owner 的资格与当前 ACT 双张量事务将独立记录。

## 复现材料

通用脚本 action_head_diagnostic.py、posthoc_temperature.py、posthoc_pairwise_reachability.py 不包含模型输入。数字输入、原设备记录、自包含 Colab runner 与实际候选属于私有材料。local_results/results.json 保存全部逐行界、方法、预算、候选与回滚 SHA；posthoc_temperature.results.json 保存事后校准；posthoc_pairwise_reachability.results.json 保存 400 对的实数上下界与各候选 F32 误差；global_norm_diagnostic.json 保存补充标量。

```bash
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 action_head_diagnostic.py --inputs action_inputs.private.json.gz --output replay
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 posthoc_temperature.py --inputs action_inputs.private.json.gz --output posthoc_temperature.results.json
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 python3 posthoc_pairwise_reachability.py --inputs action_inputs.private.json.gz --candidate-dir replay --output posthoc_pairwise_reachability.results.json
```

主 agent 统一核对并发布公开源码和报告；私有权重／特征与数据内嵌 runner 不直接进入公开仓库。
