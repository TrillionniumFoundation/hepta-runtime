# 新增 WSP 复现、ASPIRE 固定 tanh 容量分析与 Hepta 实验建议

研究日期：2026-12-21。范围：作者一手文献与代码核对、独立 CPU 复现、数学推导。本文没有读取 pocket4 实盘检查点；实际 Hepta 检查点实验由主任务执行。本文中的合成结果不能替代 Hepta NDU、交易收益或实盘验证。

## 1. 结论

本轮新增了一个真正执行的作者代码复现：WeightLoop 的 CPU 反馈编辑示例，以及五个数据种子、六个方法的独立对照。其解析拟合确实能在这个已知 ReLU 特征、128 个输出权重、仅两个非零真实系数的问题上，以很少的 CPU 时间降低查询误差。较长的 Adam 训练接近解析解，不能据此断言 WSP 普遍优于训练。该复现没有运行 LLM，因而证明的是数值编辑与原生权重持久化机制，不是 GPT 直接阅读任意网络的能力。

本轮还把 ASPIRE 的容量疏散方程扩展到既有 48 tanh 网络，给出了不增加神经元、不改变激活算子的近似条件编辑编译方法，并数值验证其保护区误差界。明确的理论限制是：一个有限斜率的 tanh 门没有精确零区；如果只允许该门的输出幅度自由变化，非空保护集会把它的精确编辑容量压到零。不能把新增 ReLU 分支称为固定架构 tanh 编辑。

对当前“解析算子正确但端到端收益不足”的任务，最应先执行的是**可编辑容量与状态可辨识性检查**，随后才是局部求解。如果不同真实状态被当前表示映射为同一个输入，而目标动作不同，固定表示后的任何权重修改都不可能同时修复它们。若保护约束已经占满待编辑响应空间，继续搜索权重也不会产生非零精确修补。

## 2. 一手来源与方法边界

| 来源 | 本轮确认的机制或边界 | 可复现性 |
|---|---|---|
| [Sparks of Weight-Space Programming，作者网页](https://rikiyat.github.io/blog/weight-space-programming/)；[作者日志与代码](https://github.com/RikiyaT/lm_understand-logs) | LLM 通过代码和前向反馈分析、修改权重。Qwen p50 运行使用 50 个前向工具请求、158 个 Agent 回合、80 次 Python 运行；约 20.3 小时包含 4.7 小时服务中断。不能把“无反向传播”误写成“无反馈、无计算、无训练数据”。Gemma 后续没有明确改善。 | 原始修改 manifest、脚本和日志公开；较大模型实验需要相应权重与运行资源。 |
| [WeightLoop 论文](https://arxiv.org/abs/2611.07319)；[作者仓库](https://github.com/limengran98/WeightLoop) | LLM 构造可复用编辑程序，观察反馈决定数值修补。本轮运行的 NumPy 示例是闭式 ridge 加有限差分候选；完整科学任务还含 L-BFGS，因此整个项目不能一概称为严格无梯度。 | 已固定 commit 并运行原例和 18 个作者测试。科学数据任务需要上游模型、数据和适配器。 |
| [HypoLoop 作者仓库](https://github.com/limengran98/HypoLoop)；[方法文档](https://github.com/limengran98/HypoLoop/blob/main/docs/METHOD.md)；[求解器](https://github.com/limengran98/HypoLoop/blob/main/hypoloop/solver.py) | Where/How 计划可随反馈修订；默认最多 8 块、8192 个实参数坐标。原生求解器显式使用 autograd 和每候选 80 次 Adam 更新、学习率 0.03。可用作 Agent 规划加局部训练的强对照。 | 公开代码，本文只审计，没有运行其科学任务或 API Planner。 |
| [ASPIRE 论文 v1](https://arxiv.org/html/2612.29914v1)；[摘要](https://arxiv.org/abs/2612.29914)；[作者项目页](https://nju3dv-humanoidgroup.github.io/ASPIRE/) | 以条件协方差/Schur 补吸收既有通道，再用释放的容量写入任务。有效容量由保护响应的零空间决定。压缩结果包含 AdamW 蒸馏；私有容量优化也允许梯度，不是整套方法都无训练。 | 本轮未找到此论文可运行的官方代码；独立实现方程，不冒充官方完整复现。NVlabs/ASPIRE 是同名的其他项目。 |
| [WSP-Scope](https://arxiv.org/html/2611.09382v1)；[项目仓库](https://github.com/WSP-Scope/WSP-Scope-Project) | 验证开发集改善不能自动迁移到终测；9B Math 开发改善与终测退化并存。 | 本轮检查公开仓主要是论文文件，没有可直接运行的完整代码。 |
| [Activation-steering 分析作者页](https://zhi0467.github.io/posts/2026/post6/)；[代码](https://github.com/Zhi0467/astra-weight-edit-as-steering) | 某些矩阵编辑可等价为推理激活变换；解码模式和低秩方向必须成为对照因素。部分学习方向使用 Adam。 | 作者代码公开；大模型实验需要其指定资源。 |
| [WISP](https://arxiv.org/html/2612.29333v1) | 迭代写小策略并用 rollouts 反馈验证，和无观测猜权重不同。 | 本轮未发现可用的官方方法源码；不报告已复现。 |
| [REA](https://github.com/morluto/rea) | Reverse Engineer Anything，是软件逆向理解的工具/工作流，不是独立的神经网络权重编辑算法。 | 可借鉴证据化理解、计划、修改、验证流程。 |

作者原始 Qwen 修改的精确模型 revision 是 `2fc06364715b967f1860aea9cf38778875588b17`。p50 涉及第 15、19 层各 64 个 MLP 输出列；名义触及 131072 个坐标，BF16 实际改变 130188 个。精确作者修改与“在相似层做一个方向投影”必须分列报告。其完整效果依赖原 checkpoint、dtype、生成配置与对应评估协议，不能从若干新写的小题复制论文结论。证据位于作者仓库 `exp8_math/runs/p50c/edit/manifest.json` 与 `exp8_math/code/apply_edit.py`。

## 3. WeightLoop：实际执行的复现

### 3.1 来源固定与运行

上游仓库：`https://github.com/limengran98/WeightLoop`。

固定 commit：`cbd76b57e6ecfc0be0fda3c797146cb06e82f7be`。

本地目录：`WeightLoop/`。`SOURCE_MANIFEST.json` 列出 15 个获取文件的 blob SHA 与本地 SHA256。上游 MIT LICENSE 和 NOTICE 一并保留。

```bash
cd /tmp/bbec3217471b-research_sources/WeightLoop
PYTHONPATH=. python3 examples/feedback_demo.py --output outputs/demo_original
PYTHONPATH=. python3 -m unittest discover -s tests -v
cd /tmp/bbec3217471b-research_sources
python3 weightloop_ablation.py --out weightloop_ablation_results_new
```

复跑使用新的输出目录，因为脚本拒绝覆盖既有实验。当前实际输出是 `weightloop_ablation_results/`。原例选择 `output_lambda0.1_radius1.0`，修改 128 个输出参数，query MSE 从 `0.00464080644959493` 降为 `0.001958806046622593`，BU20 从浮点误差级的零升到 `0.8476527138439386`，保存后重载最大差为零。作者测试 18/18 通过，日志在 `WeightLoop/outputs/unittest_run.txt`。

### 3.2 预注册设置与六臂

独立脚本在执行前写入 `PROTOCOL.json`，并把其 SHA256 写进每个种子的冻结记录。种子是 17、101、211、307、401；每个种子有 75 个 feedback 与 150 个 query，128 维 ReLU 特征，真实输出只有第 7、29 个系数非零。最初输出权重全部为零，偏置固定 0.1。这是作者的合成机制示例。

所有候选只接收 feedback；三折的身份固定。候选按折平均 pair loss 选择，同时要求折平均 BU10 不低于原模型。每个方法的最终检查点和完整候选日志先落盘，随后才执行保留 query 的前向计算。`FROZEN_BEFORE_QUERY.json` 保留参数文件哈希。代码没有 API 调用，LLM 调用次数为零。

| 方法 | 可写参数与求解 | Query MSE 均值 ± 样本 SD | BU20 均值 | 更新耗时均值，秒 |
|---|---|---:|---:|---:|
| unchanged | 保留初始模型 | 0.00453097 ± 0.00028670 | 约 0 | — |
| author_weightloop | 原作者 12 个候选、三折选择，最终选输出层更新 | 0.00200887 ± 0.00026782 | 0.78030 | 0.0581 |
| norm_matched_random | 一次随机输出方向，范数匹配所选作者修改 | 0.00687612 ± 0.00140256 | -0.06488 | 未单独计时 |
| analytic_mse | 作者 static_reference 中 11 个 MSE 配置、闭式解 | 0.00187783 ± 0.00024544 | 0.78428 | 0.0543 |
| adam_80 | 与 analytic_mse 相同 11 个配置，各拟合 80 次 Adam | 0.00384130 ± 0.00068751 | 0.37340 | 0.3414 |
| adam_800 | 同上，各拟合 800 次 Adam | 0.00206213 ± 0.00025288 | 0.77057 | 1.9465 |

各方法每个种子的重载误差均为零。全部失败/未被选择候选保存在 `*_selection.json`，没有按 query 结果删除。特别地，`adam_80` 在种子 101、307 上虽然通过反馈选择，query MSE 却比 unchanged 更差；这两个失败结果已计入均值。random 是未经验证部署的诊断对照，不能误读为候选选择器接受了这些退化修改。

### 3.3 计算与比较边界

analytic_mse、adam_80、adam_800 共享反馈、折、输出参数池、11 项 MSE 配置和原作者的 float32 落盘舍入。三者每个种子都拟合 33 个折候选加 1 次全 feedback refit。解析方法调用 34 次线性求解，目标函数评价 102 次；Adam80 共 2720 个更新步骤、2856 次目标评价；Adam800 共 27200 个更新步骤、27336 次目标评价。考虑每折样本量，其 sample-objective evaluations 分别是 5175、144900、1386900。这些是该实现中的计数，不能直接等同于大模型 FLOP。

author_weightloop 的原程序使用 float64 与另外的 12 项配置；所以它与 analytic_mse 的差异同时包含候选菜单、信赖域及 dtype 等因素。作者选择过程的估计 sample-forward equivalents 为每种子 62325：75 次基准预测、18 个 output 折拟合、18 个 multilayer 折拟合和最终 refit。multilayer 每次用 32 个方向的中心有限差分，即 64 次扰动前向。这是源代码静态推算，并未伪称为 profiler 实测。闭式求解的 Gram 构造与分解成本也不能忽略。

墙钟时间只表示本次共享 CPU 主机的执行时间，线程数受环境配置影响；没有做严格等 FLOP 或等时间对照。此处 strongest training control 是在同反馈和候选配置下多训练十倍步骤的 Adam800。它已接近解析方法，支持“利用线性结构可以省去迭代”的解释；不支持“LLM 看懂内部电路后产生了训练无法达到的能力”。

原例中 `w0=0`，因此最终隐层偏置的有限差分对当前输出也恒为零。multilayer 候选不能在这个原例中显示独立优势；观察到的收益实质来自输出权重拟合。若评估定位能力，必须另设非零已有权重、隐藏表示扰动与错位参数池，不能继续只跑此例。

## 4. ASPIRE 方程与固定 48 tanh 的可用推导

### 4.1 解析吸收能回答什么

设校准隐特征为 A，输出为 AWᵀ+b。保留通道 S、疏散通道 R。在不改变隐特征时，可把 R 的贡献投影到 S。自由偏置情况下先中心化，C=Cov(A)，有

\[
\Delta W_S=W_R C_{RS}C_{SS}^{\dagger},\qquad W'_R=0,
\]

\[
\Delta b=W_R\mu_R-\Delta W_S\mu_S.
\]

对应校准输出平方误差是

\[
E_R=\operatorname{tr}\left[W_R(C_{RR}-C_{RS}C_{SS}^{\dagger}C_{SR})W_R^\top\right].
\]

这些方程来自 ASPIRE 的吸收原理；本轮用 `numpy.linalg.lstsq` 实现稳定的最小二乘版本。正则化逆矩阵和下游 PSD 敏感度 M 可构成该论文的 G-Schur 评分。它度量的是给定响应分布上的局部表示代价。NDU 全局目标若非凸、带离散动作和退出事件，其局部二次权重不能自然升级为全局最优证明。

### 4.2 不改变 tanh 架构的条件修补

下列是独立推导。假定已有一个输出列被疏散的 tanh 单元 j，且该层输出有可写偏置。令 s(x)=aᵀx+c，希望写入向量幅度 v 的近似门：

\[
g_k(x)=\frac{1+\tanh(k s(x))}{2},\qquad \Delta f(x)=v g_k(x).
\]

只需设该单元输入权重为 ka，隐偏置为 kc，输出列为 v/2，输出偏置增加 v/2。所有权重张量形状和 tanh 算子保持原样。总误差由前一步疏散误差与新门误差组成，不能只汇报新门的编译精度。

若保护区满足 s(x)≤-m，m>0，则

\[
0<g_k(x)=\frac{1}{1+e^{-2ks(x)}}\le e^{-2km},
\quad\|\Delta f(x)\|\le\|v\|e^{-2km}.
\]

若目标区满足 s(x)≥m，则 \|\Delta f(x)-v\|≤\|v\|e^{-2km}。因此在有明确 margin 的两区域间，可以根据允许泄漏 ε 预先选择

\[
k\ge\frac{\log(\|v\|/\varepsilon)}{2m}.
\]

这个选择仍要通过实际 dtype、饱和、输入尺度与下游放大的检验。浮点 tanh 偶然饱和到 -1 而显示零，不构成实数数学中的精确保护证明；也不能用校准样本的 margin 代替全轨迹覆盖。

### 4.3 零空间容量是先验拒绝条件

设 ΦC 为所有可写门在保护集上的响应，ΦT 为其在目标集上的响应。固定特征、只改输出系数时，精确保留要求 ΦCΔW=0；可产生的独立目标修补维数为

\[
k_{eff}=\operatorname{rank}\begin{bmatrix}\Phi_C\\\Phi_T\end{bmatrix}-\operatorname{rank}(\Phi_C)
=\dim\left(\Phi_T\ker\Phi_C\right).
\]

单个有限斜率 tanh 门的 ΦC 是非零的一列，只要保护集非空就有 rank=1，因此 k_eff=0。此结论假定幅度是这一分支唯一自由量、相应偏置与幅度按编译式绑定。允许多个门、其他补偿列或独立偏置时，必须重建完整响应矩阵，不能沿用单列结论。

更一般地，固定有限的纯 tanh/仿射网络在连通开域上是实解析函数；两个这样的网络若在非空开保护区完全相等，则其差由解析延拓在整个连通域为零。故非平凡的局部精确编辑需要放宽保护为有限样本/近似误差，或使用具有真零区的分段算子。这个论断只针对所述纯 tanh 子网络；Hepta 的 reset、阈值和其他分段解析算子不能未经检查一并套用。

### 4.4 数值验证与反例

执行：`python3 /tmp/bbec3217471b-research_sources/aspire_tanh_verify.py`。

| 检查 | 本轮数值 |
|---|---:|
| 完全重复单元的疏散后，独立输入上最大误差 | 1.95399e-14 |
| tanh 门在不变张量形状下的编译最大误差 | 1.54347e-15 |
| s≤-1 的保护区输出 L2 最大变化，k=3 | 0.000988751 |
| 解析保护上界 | 0.001135907 |
| 单门保护响应秩 / 有效精确容量 | 1 / 0 |
| 一般非冗余通道的 Schur 预测误差与实测误差之差 | 1.24206e-14 |
| 全量原权重数组恢复 | 逐元素完全相同 |
| 覆盖反例：校准误差 / 未见输入误差 | 0 / 0.403880903 |

覆盖反例的校准数据令第二个输入恒为零，待疏散单元仅依赖这个输入。校准投影会判断删掉它没有代价；独立样本激活该方向后，误差立刻出现。因此“解析数学成立”和“端到端有收益”的距离包括覆盖、识别与控制目标，不只包括求解精度。

上述恢复检查仅证明此独立实现能精确恢复保存的数组，尚不证明 HeptaRuntime 的文件事务、并发 writer 或设备加载自动回滚。后者必须由实际系统测试。

## 5. Hepta 六模块的下一组严格消融

以下是尚待实际 checkpoint 执行的预注册方案，不是已完成结果。每组必须保存同一基线、相同反馈身份、固定候选预算、终测哈希；按时间或完整轨迹分组，避免把同一 episode 的相邻窗口分到训练和测试。先评价原生 NDU/净收益目标，局部数学残差仅用作诊断。

| 模块 | 先区分的失败类型 | 直接编辑候选 | 关键对照和拒绝条件 |
|---|---|---|---|
| 状态表示 | 可恢复的线性混叠；缺信息造成的状态混同 | 现有通道的基变换、冗余吸收、低秩输出修补 | 计算保护/目标响应秩；人工构造同表示不同最优动作的 pair；无信息时拒绝宣称权重可修 |
| First-Passage / Reset | 边界数值、事件遮罩或状态清零语义错误 | 仅在原逻辑正确且标定失配时改允许参数 | 时间到达、重置前后、连续多事件的全轨迹验证；代码语义错误不能以权重补丁掩盖 |
| Call / Put 双通道 | 交换对称、符号、共享尺度或串扰 | 成对约束的列变换、尺度/偏置、对称与反对称分量 | 两方向同时评估；仅修改 Call、仅修改 Put、成对修改、随机同范数四组 |
| Belief | 概率失准、错误观测模型、历史信息丢失 | 允许的 logit 标定、解析证据系数或输出头更新 | 概率守恒与 proper score，加延迟决策 NDU；隐藏历史缺失时局部标定不足 |
| Continuation Q | 即时误差、退出时机或 bootstrap/终止标签错误 | 终止边界约束下的头部闭式/约束最小二乘 | 相同轨迹回报，分离 stay/exit；沿真实序列推演而非只报一阶 Q MSE |
| NDU 价值控制 | 局部损失不对齐、预算/风险乘子失配、离散动作跳变 | 小参数允许集的信赖域编辑、解析风险约束 | 全局目标和约束同时验收；记录 action margin，触发阈值变化必须重新 rollout |

共同方法组应包含：no-op、同范数随机、固定解析候选、反馈选择的解析候选、真实 Agent 提案、相同可写参数和反馈的 Adam，以及更强训练预算对照。架构扩展与固定容量替换单列。Agent 必须记录完整请求/回复和工具预算；手写规则、缓存提案和实时 LLM 提案不能混名。若增加候选数量，采用新的确认集或嵌套验证；不能连续看同一个终测后仍称其为未污染终测。

用于 Runtime 的执行合同应把 `inspect → diagnose → plan → compile → verify → commit/rollback` 绑定到基线指纹、参数 allowlist、dtype、原生 forward 版本和证据。每个 plan 说明目标缺陷、可辨识性、保护范围、预测增益、可写坐标、预算和停止条件。精确 Schur/零空间证明应自动检查自己的条件；条件不满足时返回可解释的拒绝或近似界，不能自动升级为“全局最优”。

## 6. 产物索引与未闭合项

- `WeightLoop/`：作者源码子集、MIT/NOTICE、固定来源 manifest、原示例输出和测试日志。
- `weightloop_ablation.py`：独立六臂协议、拟合、冻结、终测与成本记录代码。
- `weightloop_ablation_results/results.json`：30 条 method×seed 完整结果；各种子目录含全部选择日志与最终参数。
- `aspire_tanh_verify.py`、`aspire_tanh_verification.json`：独立方程核验、tanh 编译、保护界与覆盖反例。
- `HypoLoop_sources/`：来源审计文件与固定 commit；未执行完整 HypoLoop 实验。

本轮新闭合的是：WeightLoop 原示例可运行、原生权重持久化可复现、六臂结果已保存、ASPIRE 局部方程独立验证、48 tanh 条件编辑的近似界与精确容量限制已明确。

仍需主任务闭合的是：实际 Hepta 检查点上的六模块归因与受保护容量、真实目标端到端收益、严格时间外验证、真实 Agent 提案相对手写解析候选的边际收益、HIA 原生实现与设备级事务回滚，以及可用 Colab/Kaggle 上的资源预算对照。本文没有把这些未执行项标记为完成。
