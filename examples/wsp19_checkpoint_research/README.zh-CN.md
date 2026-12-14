# Weight-Space Programming：实际复现、Hepta Neuron 诊断与原生编辑证据

## 新增实证与推导：WSP35 / NDU / QVI

[WSP35 实际结果](../wsp35_snapshot_belief_capacity/ACTUAL_RESULTS.md)及[root独立精确审计](../wsp35_snapshot_belief_capacity/ROOT_ACTUAL_REVIEW.md)已完成：对当前WSP30的1004个固定H状态，一次已确认的独立law LP找到49词B，使所有独立law仿射margin严格正；原B错误161个，候选0个。learned law错误由188变为73，与两law的73个相反标签一致。精确下界约0.0011360619978435106，对偶间隙约2.733e-15。

这解决的是固定表示上的单law符号容量问题。49词全部变化，delta无穷范数约1.164987、Frobenius约5.412720；容量单位盒并非相对原模型的小编辑预算。尚无这两个新B臂的完整forward、校准或策略价值结论。后续四臂A/Q26/B35/Q26+B35已准备，正在独审指标语义。

原WSP35 dispatch仍保持unknown及可能1次LP，新恢复另有1次确认LP，合计可能最多2次；没有把恢复冒充原任务成功。新恢复科学耗时1.37449秒，LP耗时0.05358秒，0模型forward/hidden重算/native调用/安装。root以标准库从全部私有归档和WSP30重新绑定8数组、1004状态、母本B和exact primal/dual证书，通过；root初版审计脚本在compile时的语法失败也保留。

[NDU全局验收推导](reference/ndu_global_acceptance_20261214/NDU_GLOBAL_ACCEPTANCE.zh-CN.md)明确candidate occupancy、固定law与rectangular switching、递归utility与现金和、fee舍入差、raw stored probabilities与normalized law的区别。两项新Fraction反例说明提高收益均值或未裁剪现金和可以降低目标效用。Q32路径误差界针对相同的实数裁剪递归；HIA全局合同仍是设计，不是完整系统实现。

[QVI原生margin bridge](../wsp_qvi_label_native_bridge/README.md)已实际完成11个HIA调用和7个host拒绝case，全通过，0.0087103秒程序时间；它验证输入仿射行，不替代模型forward/损失/NDU。新的[QVI弱标签保持协议](../wsp31_qvi_constrained_repair/label_retention_v1/README.md)已推送并通过13项有限资格（2 tiny LP+2 tiny QP）；实际两母本试验尚未派发。它复用WSP31基线，主门加入分区均值CE/Brier，逐行Brier为同候选secondary gate，不重选。

以下为此前封存的执行摘要；与新增结果并存，各自协议/数据/预算保持原身份。


## 最新执行更新：2026-12-14

新增[主线权重组件审查](reference/RUNTIME_WEIGHT_COMPONENTS_20261214.zh-CN.md)：逐项定位可复用事务、预算、语义重放和HIA缺口；当前adapter的REPAIR只修sensor，未实现latent Reset。另有[固定law全局耦合反例](reference/ROBUST_NDU_LAW_COUPLING.zh-CN.md)，用精确有理数证明逐态minimax可劣于全局minimax；该合成证明不冒充模型收益实验。

[WSP32](../wsp32_snapshot_margin_validation/README.md) 已完成唯一冻结尝试：2,784 个 HIA 原生 margin 检查、1,004 次原始完整模型 predict、1,004 次独立隐藏层复核均通过。未新增求解或编辑；验证的是原 WSP26 候选在单独冻结的当前数值环境上的行为。每种已存 law 的 IID 状态为 31 个价值提高、428 个不变，545 个 OOD 状态全部不变。root 已独立读取并核对完整私有 ZIP 的 20 个成员及内部 manifest。旧 WSP28 失败和跨平台 H 差异仍保留。

[WSP33](../wsp33_cross_law_terminal_obstruction/README.md) 的同输入、不同 law 冲突已获精确证书；[WSP34](../wsp34_terminal_contract_validation/README.md) 已实际完成：28/28终端合法集、56/56零STOP、56/56反对称收益及三类28份证书全部通过。root又从完整私有归档独立重算全部28份原始解/对偶证书，未重新扫描状态。点态结论不能混称为NDU全局最优。

[WSP31 实际结果与独立复算](../wsp31_qvi_constrained_repair/actual_v1/ACTUAL_REVIEW_INDEX.zh-CN.md)已收齐并审阅：236 个完整基线 batch、14,988 例、2 次 LP；两个90词、半径1、原正确样本所有pairwise margin不下降的域均获精确不可达证书。没有QP、候选forward或接受。root从完整私有NPZ和原head独立重建上界，随后又由独立reviewer审读；旧证书对较弱的标签保持域不能下不可达结论。最新 pocket4 只读记录仍为24/24行情输入不可用，本次未获得新的实时收益验收。

研究始于 **2026-12-13（America/New_York）**，本版更新至 **2026-12-14**；各冻结协议和运行收据保留各自原始时间。本目录把文献、官方程序重放、历史训练 checkpoint 实验、条件性策略保证及实际执行的 HIA 内核连接起来。所有模型质量数字都限定到对应数据、law、参数支持和评估器；本公共研究包不包含在线服务的私有状态、市场数据或生产参数。

本轮得到的主要结论是：**直接修改权重确实可以安装有用行为，解析求解也能省去某些重复梯度迭代；但把局部拟合目标优化得更精确，并不自动提升端到端策略价值。** 官方 SCAN 程序的效果得到实际重放；fit53 的 147 参数 continuation 回归暴露了目标、表示、动作排序和环境 law 的差距。随后，区间 gate 返回的有限策略已用 98 个真实 Q 参数修改实现，通过了已暴露状态上的完整前向验收。HIA 也已能执行数值求解、参数 word 编辑及逆向恢复；这些证据尚不能合并成“完整自治系统已经通过”或“已经实现盈利”。

最新补充已经完成两个实际 QVI checkpoint 的十臂 Kaggle 实验和 HIA 9D 求解、90-word 写入与完整 inverse。八个编辑臂在 fit/dev/test 的准确率、CE、Brier 全部退步；同目标 direct 与充分收敛 GD 的预测相同，native 也相同。这是编辑目标与质量不一致的实证，不能用求解速度掩盖。[十臂结果](neuron/qvi_readout_results/README.zh-CN.md)、[全部30行](neuron/qvi_readout_results/ALL_METRICS.csv)、[原生实际接线](../wsp24_native_ldlt9/README.zh-CN.md)

| 最新实际母本 | 原模型 test 正确数 /3498 | 90-word direct / GD | 原模型 CE → 编辑 CE |
|---|---:|---:|---:|
| QVI raw | 2522 | 2414 / 2414 | 0.972812 → 1.975826 |
| QVI anchored folded | 3071 | 2752 / 2752 | 0.419688 → 1.920703 |

PEN 完整导出的 610 个可训练 FP32 参数全部等于 Adam64 最终 state，原分数 2879/3498；2956/3498 属于更早 ridge，不能混记。[PEN 身份和归档分析](neuron/pen_checkpoint_audit/README.zh-CN.md)同时披露环境重置造成原 C replay bytes 丢失，恢复分析为 0 forward 的已有归档复算。QVI 的原协议已精确恢复，native source/image/build receipt 也与重置前相同；新的恢复回执单独标注，没有伪造丢失文件。

另一个以两种已知 law 的完整策略价值为目标、联合规划147Q权重和动作的 [WSP25](../wsp25_known_law_weight_planner/README.zh-CN.md)，已按冻结预算在 Kaggle 完成唯一一次120秒MILP：时间到而无 incumbent，未产生新权重或新收益。不能据此证明不可行，也不能将旧 guard 的较小 margin 当作该次搜索类的可行证明。

随后 [WSP26](../wsp26_fixed_policy_margin/RESULTS_REPORT.zh-CN.md)固定同一个oldguard策略，在原参数盒中实际求解最大间隔：约0.00446473874，精确上下界差约9.60e-12，为原要求的292.6倍；147个实际Q参数修改通过全部1,004状态的原完整forward与两law全状态保留。这个结果闭合了该固定策略的可实现性疑问；已有策略价值不变，联合规划的全局最优性仍未得到证明。

[WSP27](../wsp27_incumbent_value_planning/README.zh-CN.md)已冻结同一原矩阵的完整incumbent输入、编码预检和一次联合搜索协议。原private-dataset请求因datasets.get 403停在compute提交前；显式复用已有kernel输出的新请求随后实际submit返回429 RESOURCE_EXHAUSTED，原目标核对又返回kernels.get 403。原提交保留UNKNOWN，不能断言远端科学调用为0，也没有新的求解或质量结果。原请求不重复提交，WSP27 host后备未启动。UTC 14:07 对原绑定的又一次只读观察仍为 RECONCILIATION_REQUIRED、submit effect unknown，[新观察](reference/WSP27_ORIGINAL_REQUEST_OBSERVATION_20261214_1407.json)未产生结果或新科学提交。最新Colab CPU可用，但当前路由不支持该完整私有输入。[原路由诊断](../wsp27_incumbent_value_planning/evidence/RESOURCE_ROUTE_REVIEW.json)、[实际提交及核对证据](../wsp27_incumbent_value_planning/evidence/KERNEL_SUBMISSION_RECONCILIATION.json)

## 1. 证据地图与阅读顺序

| 问题 | 实际交付 | 证据入口 |
|---|---|---|
| 已发布 WSP 方法能否重放？ | 官方 SCAN 程序、8 个组件组合、3 个随机控制、2 条固定梯度轨迹 | [SCAN 报告](scan/README.md)、[身份](scan/identities.json)、[逐臂结果](scan/results/ablations/result.json) |
| 147Q 直接解是否改善策略？ | 原始 A/C/M、冻结 TRAIN 拟合、16 个新 schedule、两种 law | [fit53 报告](neuron/fresh_law_audit/README.zh-CN.md)、[FITTING](neuron/fresh_law_audit/FITTING.json)、[RESULTS](neuron/fresh_law_audit/RESULTS.json) |
| 不同 law 下如何限制退化？ | Fraction 精确参考 gate、证明、已暴露 schedule 的机制诊断 | [证明](reference/ROBUST_GUARD_PROOF.md)、[后续报告](neuron/robust_law_followup/README.zh-CN.md)、[结果](neuron/robust_law_followup/RESULTS.json) |
| Gate 策略能否成为实际权重？ | 147Q 允许支持内的 98-word 候选、1,004 状态实际前向、失败 LP 保留 | [权重编译报告](neuron/guard_weight_compile/README.zh-CN.md)、[结果](neuron/guard_weight_compile/RESULTS.json) |
| 数值计算是否真的进入 HIA？ | 7×7 软件 binary64 LDLᵀ 原生内核、Rust/NumPy 独立对照 | [原生 solver](../wsp18_native_ldlt/README.md)、[资格验证](../wsp18_native_ldlt/evidence/qualification.json) |
| 参数修改与恢复是否真的进入 HIA？ | 全量预检、逐 bit 旧值匹配、原生 word-patch 与 inverse | [原生 patch](../wsp18_native_word_patch/README.md)、[资格验证](../wsp18_native_word_patch/evidence/qualification.json) |
| 新场景是否保留收益？ | 实际 Kaggle 五臂×两 law×32 world，15,548 状态；QP 平均改善但仍有退化 | [云端完整结果](neuron/fresh_compile_holdout_v3_results/README.zh-CN.md) |
| Q-only 和终端结构能表达什么？ | 7,773 状态 exact 上界与 source-bound STOP 不可严格支配证明 | [Q-only 诊断](neuron/representation_reachability/README.zh-CN.md)、[控制合同](reference/STRUCTURAL_CONTROL_LIMITS.md) |
| First-Passage 是否等于 endpoint？ | 真实 CTMC 的 15 条件、路径事件/Reset 语义验证 | [事件报告](neuron/first_passage_semantics/README.zh-CN.md) |
| 真实 FP32 tensor 能否原生恢复？ | 768 words 中 669 changes，完整 3,072 bytes apply/inverse | [wsp20](../wsp20_native_f32_word_patch/README.zh-CN.md) |
| 验收拒绝是否触发自动恢复？ | 3 个预声明隔离事务，2 次失败后自动 native inverse | [wsp22](../wsp22_offline_weight_transaction/README.zh-CN.md) |
| 区间价值门控是否进入 HIA？ | 136 个合法合同样本、168 个顶点对照、31 个拒绝条件及 4,016 次真实 Bellman 行调用 | [wsp21](../wsp21_native_bellman_row/README.zh-CN.md)、[数学边界](../wsp21_native_bellman_row/MATH_NOTES.md) |
| 更晚的完整 Neuron 导出能否原生修改？ | 两个独立训练 QVI checkpoint 的 166-word 运输；完整 1,526 bytes apply / inverse 相同 | [wsp23](../wsp23_complete_qvi_transport/README.zh-CN.md) |
| QVI head-only 编辑是否提升质量？ | 两个真实母本、10臂、30组指标；direct / 收敛GD均退步 | [QVI完整结果](neuron/qvi_readout_results/README.zh-CN.md) |
| 90-word QVI 编辑能否由 HIA 求解和恢复？ | 9D LDLᵀ复用10个RHS，2次实际求解、2次apply和2次完整inverse | [wsp24](../wsp24_native_ldlt9/README.zh-CN.md) |
| 原参数盒能否实现固定安全策略？ | 147Q最大间隔约.00446473874，精确上下界差9.60e−12，1004状态原forward通过 | [wsp26](../wsp26_fixed_policy_margin/RESULTS_REPORT.zh-CN.md) |
| 最新文献支持哪些方向？ | primary-source 笔记及补充核验，保留反例与复现边界 | [文献笔记](scan/literature.md)、[研究补充](RESEARCH_ADDENDUM.md) |

这里区分四种证据：论文作者报告、重放作者程序、本轮新增固定实验、后续设计。重放成功不等于本轮 GPT 自主发现了同一程序；有条件的数学保证也不等于真实环境满足条件。文中没有结果文件支撑的编译或部署步骤，都不登记为通过。

## 2. 最新方法带来的实际启发

WSP 更适合被理解为“根据模型和任务证据生成可执行参数修改程序”。程序可以读取权重、计算激活或统计量，再在当前 checkpoint 的坐标中求出修改。GPT 不需要直接猜测数百万个数字；可承担假设、定位、提出语义目标和选择验证，而确定性算子承担求解与写入。

| 主论文 | 已核对的要点 | 对本项目的含义与边界 |
|---|---|---|
| [WeightCode，v2 2026-11-26](https://arxiv.org/html/2611.25476v2) | 冻结语言模型写可复用权重程序，借用网络已有计算安装规则 | 本轮重放其 SCAN 发布程序；没有重跑编辑 LLM 的发现会话 |
| [FWSP，v4 2026-12-07](https://arxiv.org/abs/2611.34612) | 将 forward 可观测的问题交给带保留约束的解析权重优化 | 支持“Agent 规划、解析后端求解”的分工；本轮未重跑其整套 benchmark，代码可获取性仍以文献笔记为准 |
| [From Diagnosis to Repair，2026-12-09](https://arxiv.org/abs/2612.14947) | 147 次接受修复中 146 次涉及输出层；禁止 bias 调整后，定向微调可取得相近结果 | 要保留简单校准与同支持梯度对照，不能把输出偏置修正等同于深层表示理解 |
| [DriveSurgeon，2026-12-10](https://arxiv.org/abs/2612.16385) | 小规模闭式编辑结合闭环 rollout 和普通行为保留检查 | 失败场景改善与正常场景保留必须共同验收；其驾驶结论不能直接转移到 Hepta |
| [ALTER，2026-12-10](https://arxiv.org/abs/2612.16706) | 先用 LoRA 学习新任务，再无梯度编辑以抑制遗忘 | 编辑与训练可以互补；不能据此宣称新能力获取始终无需训练 |
| [WSP Policies + Model Checking，2026-11-08](https://arxiv.org/html/2611.11604v1) | 数据集准确率提高仍可能破坏时序要求，使用模型检查反馈验证策略 | 局部预测指标与完整决策要求必须分开；本轮未复现其 Storm/LLM 实验 |
| [NeuralOS，2026-12-07](https://arxiv.org/abs/2612.11933) | 移除早期权重程序时，后继程序可能需要确定性重放 | 最新补丁的 inverse 与多程序生命周期移除是不同问题，详见第 8 节 |
| [Scalpel，2026-12-11](https://arxiv.org/html/2612.17823v1) | 修复随机未训练的词级 embedding 行；收益不覆盖预训练/子词表示 | 完成[源码审计](reference/scalpel_repro_audit/REPRODUCIBILITY.zh-CN.md)与[432数值项统计复算](reference/scalpel_stats_replay/REPORT.zh-CN.md)；第一表raw/recentered F1全50行相同，另两表置零支持相差38行；原checkpoint缺失，未完成模型重放 |
| [OpenWSP，2026-11-26](https://arxiv.org/abs/2611.36676) | 把不同能力维度和模型族纳入统一权重编程评估 | 相同工具工作流不保证跨任务有效；本轮没有重跑该整套 benchmark |

更广的正反证据见[文献笔记](scan/literature.md)。其中关于数值故障、语义能力和保留性失败的结果，提醒我们：找到异常位模式、恢复注入故障、修正校准、改变动作，以及获得可泛化能力，是不同的研究命题。[REA](https://github.com/morluto/rea) 可借鉴的是 Agent 的检查、跟踪、证据记录和继续调查工作流；它本身不是神经权重优化算法。

本轮又独立复算了Scalpel官方CSV的432个数值项与14个结构项，最大数值差约6.44e−15。第一份表raw zero与重定心zero在全部50行上F1相同，二者相对baseline均约+0.932729个百分点；源码中的重定心步骤不能用来解释这份表的F1增益。后续round-3表却记录少38个未训练/被编辑行，全部50对raw-zero F1不同；UNK表与后续表内部对齐。UNK−后续raw-zero约+0.396457pp，UNK−round-3约+0.070925pp，后一运行级bootstrap区间跨零，不能当作正式等价证明。[实际统计、配对区间、支持身份缺口与v1失败记录](reference/scalpel_stats_replay/REPORT.zh-CN.md)均已保留。没有原始模型、运行清单和逐样本输出，统计复算不能关闭模型编辑复现或解释38行差异。

## 3. SCAN：成功重放了什么，比较又限制在哪里

### 3.1 官方程序与组件消融

锁定 [WeightCode 官方代码](https://github.com/Gen-Verse/WeightCode)提交 `297c24db4b63c09a78d3552ac5f90865eaf95c9a`，实际运行官方发布 artifact，得到与作者发布子模型相同的参数哈希。原模型 803,975 个参数中，程序只改变 257 个标量：jump 输入 embedding 的 128 维、输出行的 128 维及一个 bias。中间四层 Transformer 保留原权重。

程序把 jump 接到已有组合计算上：输入位置参考 walk/look/run 的中心，输出行参考对应行的均值，再用旧命令 margin 设置偏置。以下固定组合全部报告，没有挑选最优随机 seed。E/H/B 分别表示 embedding、输出行、bias；完整数据见[消融结果](scan/results/ablations/result.json)。

| 方法 | 新命令正确数 / 2,568 | 旧命令正确数 / 1,000 |
|---|---:|---:|
| 原始 / no-op | 0 | 996 |
| B | 600 | 996 |
| H | 0 | 996 |
| H+B | 683 | 996 |
| E | 0 | 996 |
| E+B | 2,044 | 996 |
| E+H | 0 | 996 |
| E+H+B | **2,563（99.8053%）** | **996** |
| 同 support/范数随机 seed 0 / 1 / 2 | 0 / 9 / 634 | 996 / 996 / 971 |
| Adam，65 条 evidence | 0 | 996 |
| Adam，evidence + 128 条规则例 | 2,450（95.4050%） | 995 |

E 单独修改时没有收益，在 H+B 已修改后却增加 1,880 条正确命令；H 在 E+B 条件下再修复 519 条。完整三阶描述性交互为 436 条。这说明仅凭单模块消融为零就永久排除该模块，可能错过协同修改；它没有证明 Hepta 存在同一电路。随机 seed 2 获得部分新能力却破坏 25 条旧命令，也说明相同位置与范数不足以定义有机制的修复。[配对统计](scan/summary_metrics.json)

### 3.2 梯度对照与输入暴露

新增两条梯度轨迹固定 seed 0、CPU float32、full-batch Adam、学习率 0.01、100 步，只允许同一组 257 个位置变化；没有 direct warm start、early stopping、测试选择或结果后调参。两条轨迹的支持位置继承了已知官方编辑，不能称为梯度法自主定位。这是有限预算诊断，不是最佳传统训练的上界，更不是完整复现论文的 matched baseline。[训练 manifest](scan/results/gradients/training_manifest.json)、[梯度结果](scan/results/gradients/result.json)

公平解读还必须保留三种不同的输入暴露：

1. **本轮梯度诊断**的 65 / 193 个不同训练命令，与最终 3,568 条命令的完整字符串交集均为零。额外 128 条规则例明确作为训练数据，未再充当验证集。运行前做编码行检查，训练开始后又独立核对字符串；原 manifest 保留未改。[字符串审计](scan/results/gradients/split_string_audit.json)
2. **官方编辑程序重放**生成 15,195 条 forward 输入。其中无 jump 探针覆盖全部 1,000 条最终旧命令，jump 探针覆盖 299 条最终新命令。没有读取最终测试标签，但这不是输入完全隔离的发现协议。jump asymmetry 只用于诊断，最终 bias 使用旧 grammar 的无标签 logit margin。[探针审计](scan/results/ablations/published_program_probe_audit.json)
3. **论文的 rule-generated 训练**报告 jump 99.6%、around-right 100%，而对应编辑为 99.8%、89.6%。原文明确承认生成训练命令包含部分 test commands，因此称其为 rule-to-data reference，不能将这些数字写成严格 held-out 监督基线。本轮没有运行这两项论文训练。[原文 Appendix A.2、Table 2](https://arxiv.org/html/2611.25476v2)

本轮完整直接编辑比固定 rule-augmented Adam 多修复 113 条新命令、少损失 1 条旧命令；没有反方向独有正确项。但两边观察量、输入暴露和计算过程不同，不能推出直接编辑普遍优于训练。全部新增运行使用 CPU，没有编辑 LLM API 或 GPU 调用；计时不含原作者训练 base 与发现程序的成本。它证明官方程序可重放及该固定编辑有效，**没有证明本轮 GPT 从头发现该方案**。

## 4. fit53：147Q 的优化已收敛，价值问题仍存在

### 4.1 实际 checkpoint 与冻结实验

从有权限的历史对象恢复训练结束 A 和历史编辑 C/M，并核对压缩、解压和参数身份。A 是 `joint-policy-v1`、renewal、fit53：43 维 public、33 维 current mass、9 维 forecast bank，经 48 个 tanh 隐单元得到 3 个 continuation 输出和 1 个 sigmoid Belief。记录总参数为 4,332。C/M 各仅修改前三输出行及 bias，共 147 个 binary64 words，Belief、hidden、physical 与存储表均不变。[checkpoint 审计](reference/checkpoint_audit.json)

所以 C/M 的效果不能被解释为已经修复 Belief、状态表示或 Reset。恢复的是有限合成任务的真实历史训练 checkpoint，不是当前在线模型的实时快照。存储 CTMC 与独立矩阵指数检查一致，也只说明实现内部一致，不能证明它等于评估 law。

首轮在 policy forward 前冻结协议：原 TRAIN 前 8 个 world，共 3,632 个合法状态；随后按固定种子和域生成 8 IID + 8 OOD schedules，共 7,773 个状态，排除与已有 schedule 完全重复。这里的“新”限于已公开 law 内的新 schedule，没有增加独立训练 seed，也没有获得未知真实环境。[冻结协议](neuron/fresh_law_audit/PROTOCOL_FROZEN.json)、[输入审阅](neuron/fresh_law_audit/INPUT_BINDING_REVIEW.json)

评估分别使用 checkpoint 的 learned law 和冻结的 independent CTMC law，二者共用同一 TRAIN-fitted confusion；independent law 不进入新权重拟合。完整状态保留 tick、budget、pending、broken、history、charges，防止遗漏费用与事件历史。

### 4.2 同支持、同目标的直接解与梯度下降

固定 hidden 特征与原 terminal 标度，先评估原 A 的 learned-law 策略，再构造 anchored continuation targets。每个 Q 行求解：

\[
\min_\delta\;\frac12\sum_i w_i[H_i(\theta_A+\delta)-y_i]^2
+\frac{10^{-3}}2\|\delta\|_2^2.
\]

直接法求解 3 个 49×49 正定系统。GD 从零增量独立开始，以各系统最大特征值倒数为步长，每行固定 2,000 或 20,000 步。权重是原策略 occupancy 与全状态均匀分布各一半；两者使用同数据、同目标和同 147 参数支持。[拟合记录](neuron/fresh_law_audit/FITTING.json)

| 方法 | 拟合目标 | 梯度残差∞范数 | 增量 Frobenius 范数 |
|---|---:|---:|---:|
| A | .0130606502655 | .03486775346 | 0 |
| 历史 C | .0131418054693 | .04617648181 | .2214354430 |
| 历史 M | .00899794208129 | .01736162534 | .7112603440 |
| Direct ridge | **.00626590025516** | **2.60e−17** | 1.0066041150 |
| GD 2,000 | .00628268907985 | 7.04e−5 | .9326819565 |
| GD 20,000 | .00626590026149 | 4.81e−8 | 1.0065773766 |

Direct 与 GD20,000 在全部新状态、两种 Belief 设置上，64 组动作和完整价值 hash 相同。解析解确实更直接地达到该凸目标，却没有显示出优于充分收敛同支持训练的策略质量。[机械审阅](neuron/fresh_law_audit/MECHANICAL_REVIEW.json)

直接 solve 的 CPU 约 .000937 秒、GD20,000 约 .330751 秒，但 TRAIN 准备另需约 4.62 秒；不能用不足一毫秒的求解替代全流程成本，更不能外推成对全模型训练的加速比。

### 4.3 端到端价值与保留性

以下为相对 A 的初始状态平均 utility 变化。utility 是声明有限 law 下、包括费用的精确枚举线性目标；它不是实盘收益。[完整结果与逐 world 记录](neuron/fresh_law_audit/RESULTS.json)

| 策略 | Learned IID | Learned OOD | Independent IID | Independent OOD |
|---|---:|---:|---:|---:|
| Direct / learned Belief | −.046489 | −.034913 | −.045836 | −.032781 |
| GD20,000 / learned Belief | −.046489 | −.034913 | −.045836 | −.032781 |
| A / analytic bank7 | +.003334 | +.065522 | +.004902 | +.076328 |
| Direct / analytic bank7 | −.048681 | +.044554 | −.048132 | +.052179 |
| Own-law exact DP | +.084632 | +.156637 | +.084619 | +.169612 |

平均改善不等于全状态保留。Direct 在 independent IID/OOD 分别有 239/89 个退化状态，最差状态约 −.455/−.609。A 的 bank7 替换改善 OOD 均值，仍有 302/161 个退化状态。Own-law DP 在自身 law 无退化，换成 independent law 后却有 104/57 个退化状态。所有新权重候选及所测 B/Q 组合均未通过全状态非退化门槛。

`analytic bank7` 是运行时结构干预，Own-law DP 是结构参考，两者不能记作 weight-only 编辑成功。前者还表明概率校准和控制价值存在耦合：更准确的 terminal Belief 若与未同步的 Q 尺度结合，可能把原本正确的停止动作改成更差的继续动作。

## 5. 为什么 147Q 最优解不等于 NDU 最优控制

**目标不同。** 正则化平方误差优化的是冻结目标上的平均拟合，策略执行使用合法动作的 argmax，再通过后续状态、费用及停止选择产生价值。低占用状态的关键 margin 可以在平均误差下降时被破坏；新策略还会改变后续访问分布。精确 Q 下的 policy-improvement 条件，不会自动从加权 MSE 最优继承。

**law 不同。** 候选目标来自 learned law。对该 law 最优，只能推出该模型内的结论；已经执行的 own-law DP 反例说明“自身模型全状态保留”不能直接迁移到另一个 law。需单独建立不确定性覆盖或现实评估证据。

**表示和读出能力不同。** TRAIN 的 H 数值秩为 49，意味着 49 个特征方向可区分，不意味着 3,632 个任意状态目标都可被一个 affine 行实现。若两个状态拥有相同 hidden、相同合法动作及相同固定通道，却需要不同动作，仅编辑读出不可能区分它们。当前证据尚未把具体失败唯一归因到某一对表示冲突状态，不能把数学可能性写成已定位的故障。

对固定特征，可把指定动作转成 margin 约束，例如两个 continuation 动作要求
\((\theta_a-\theta_b)^Th(s)\ge m_s\)，与 terminal 动作比较则使用其冻结分数。这样可以检查所需策略是否落在 147Q 可达集合，而不是继续重复同一个回归。若所需的两个合法 terminal 动作排序与冻结 Belief 相反，147Q 本身无权修改那一排序。不可达时应说明冲突，评估 hidden/B/Q 联合修改或定向训练。

**NDU 目标尚未等价建模。** 本实验只有有限时域线性 utility，没有证明风险敏感、路径依赖或其他 NDU 全局目标已被这个 Bellman 模型表达。若目标需要财富、风险预算、首次到达、重置历史或延迟义务，必须先证明状态包含足够信息，并说明价值递推适用条件。不能仅因一个局部二次问题有全局最优解，就称为 NDU 全局最优。

### 各组件还需要什么证据

| 组件 | 应检验的具体问题 | 本轮能支持的范围 |
|---|---|---|
| 状态表示 | 同表示、同合法集合下是否存在不可兼容动作要求；历史是否充分 | 7773状态的精确重复组未发现不相容最优动作；没有证明线性可分、近似别名不存在或表示充分 |
| First-Passage / Reset | 首次越界、重置事件顺序、时钟和重置后演化是否一致 | 已完成实际CTMC的endpoint/ever-hit/first-side与诊断reset区分；仍未将其接入真实NDU任务 |
| Call / Put 双通道 | 事件定义、符号、量纲和两通道相关性是否正确 | 现模型为endpoint互补分数；已证明STOP不能严格胜出，曾命中上下边界则可以同时发生 |
| Belief | 概率校准、状态一致性及与 Q 的联合尺度 | bank7 结构干预有均值改善，也有状态退化 |
| Continuation Q | Bellman 目标、动作 margin、表示可达性与 law 稳健性 | 凸拟合最优仍退化；固定guard已编译为真实权重，后续32场景仍有状态和root退化 |
| NDU 价值控制 | 完整目标、约束、费用、延迟和风险状态 | 尚无该全局目标的修复或最优性证明 |

这里的 First-Passage 区别不能省略。终点事件 \(X_T>b\) 与首次到达事件 \(\tau_b\le T\) 不等价：路径可先越界，再返回相同终点。双边“曾经触及”还可能两边都发生；若定义为先到哪一边，有限时域内又须保留尚未到达的概率质量。Reset 会进一步改变后续分布和事件记忆。当前 fit53 的 `1−2p`、`2p−1` 是固定 deadline 的互补终点分类分数，不能据其准确性声称首次到达、独立上下通道或重置逻辑已经正确。

## 6. 区间 gate：对返回策略的条件保证

[参考实现](reference/robust_policy_guard.py)针对完整有限 DAG：边按拓扑顺序向后，概率位于给定区间与 simplex 的交集，reward 有给定界，分支费用保留。先计算原 baseline \(\pi\) 在这些模型内的价值上下界，仅当

\[
LQ^\pi(s,a)-U^\pi(s)\ge m\ge0
\]

才接受候选动作，否则保留 baseline 动作。对每个满足区间的固定模型，接受动作都有非负 baseline advantage；再对 DAG 反向归纳，可证明同时替换后的每个状态完整价值不降。概率极值根据“后继价值减该分支费用”排序，不能忽略 outcome-dependent fee。Fraction 精确算术与独立审阅记录见[证明](reference/ROBUST_GUARD_PROOF.md)、[审阅](neuron/robust_law_followup/MATH_REVIEW.md)、[11 项测试回执](reference/guard_tests.json)。

**保证只属于返回的 filtered policy。** 即使原候选大部分修改被拒绝、返回策略全部退回 A，nondecrease 仍可为真；它不是原 proposed checkpoint 的批准证书。比较两个策略各自的 worst-case value 也不足以证明同一环境下不退化，因为两者最坏环境可能不同。当前 lower-versus-upper 规则是充分条件，会拒绝一些联合有益的修改，也不是鲁棒最优规划器。

后续机制诊断固定使用首轮已暴露的 IID/0、OOD/0，共 1,004 个状态。learned-only 区间为概率 ±.05、terminal reward ±.1，STOP 和分支费用保持精确；另设使用两种已知 law 的 oracle envelope，仅作为控制组。两个 world 的两种区间都实际包含所查两种 point law，但没有任何未知 law 的统计覆盖保证。[协议](neuron/robust_law_followup/PROTOCOL_FROZEN.json)、[完整结果](neuron/robust_law_followup/RESULTS.json)

| World / 区间 / 候选 | 候选改动作数 → 接受数 | Learned root Δ | Independent root Δ |
|---|---:|---:|---:|
| IID/0 / 固定 / Direct | 107 → 13 | +.247887 | +.255510 |
| IID/0 / 固定 / Own DP | 204 → 13 | +.247887 | +.255510 |
| OOD/0 / 固定 / Direct | 7 → 0 | 0 | 0 |
| OOD/0 / 固定 / Own DP | 100 → 0 | 0 | 0 |
| IID/0 / Oracle / Direct | 107 → 64 | +.209224 | +.218085 |
| IID/0 / Oracle / Own DP | 204 → 111 | +.249670 | +.258618 |
| OOD/0 / Oracle / Direct | 7 → 2 | 0 | 0 |
| OOD/0 / Oracle / Own DP | 100 → 58 | +.025753 | +.018837 |

这八个返回策略在两种 point law 的全状态负值数均为零。固定区间在 OOD 全拒绝，不能称为 OOD 提升；接受更多动作也未保证更高 root value。上述数据重复使用已暴露 schedule，是机制诊断而非新的 holdout 效能实验。

形式证书严格对应 row-normalized rational DAG：原 binary64 概率先精确转 Fraction，再按行归一化。最大概率改变量约 `5.06e−14`，完整策略值与原浮点 DAG 最大差小于 `1.96e−14`；浮点回放支持本次映射，但不等于 HIA 机器浮点证明。

循环环境、风险敏感目标和未知环境 containment，仍不能借用当前有限 DAG 结论自动通过。动作表也不天然等于网络权重；为补上这一点，本轮又完成了以下单独冻结的编译实验。

### 6.1 已将 fixed gate 策略编译为真实 98-word 候选

允许支持仍为三个 continuation 行的 147 个参数，固定 hidden、Belief 及其余所有参数。按照合法动作和 `argmax` 最小索引胜出规则构造 1,500 条可编辑 Q 不等式：723 条严格竞争约束使用预设 `2^-24` margin，777 条允许等分；另检查 1,284 条不可编辑的 terminal 比较。Frobenius cap 预设为 1.006604115。[编译协议](neuron/guard_weight_compile/PROTOCOL_FROZEN.json)、[编译结果](neuron/guard_weight_compile/RESULTS.json)

| 预设候选目标 | 实际修改词 | 实际 ΔF | 1,004 状态动作错误 | 结果 |
|---|---:|---:|---:|---|
| Minimum-L∞ LP | 98 | .0970029139761 | 2 | 拒绝 |
| Minimum-Frobenius QP | **98** | **.0788099010560** | **0** | 本阶段声明范围内通过 |

两者仅修改 WAIT/READ 行，REPAIR 和 Belief 都保持原词。LP 虽报告最优且约束残差约 `5.55e−17`，实际 binary64 前向在两个弱等分状态改变动作，因此被拒绝；没有临时补 epsilon、改 margin 或更换支持。QP 是协议预设的另一目标，以 LP 可行解为起点求解，数值 KKT 提供最优性支持，但验收依据是实际参数与动作，不是优化器 success。[失败 witness](neuron/guard_weight_compile/FAILED_LP_FORWARD_WITNESSES.json)、[机械复核](neuron/guard_weight_compile/MECHANICAL_REVIEW.json)

候选序列化重载后执行原始完整 `NumpyPolicy.predict`，包括 represent、tanh、head、sigmoid、mask 与 argmax；没有使用此前 checked-matmul 的 AST 重写。它复现 IID/0 的 13 个 READ 修改，并保留其余 **991 个未接受状态的原动作**。两种 law 下四组完整价值 hash 与上一阶段 gate 相同：IID/0 learned / independent root Δ 分别为 **+.2478874281 / +.2555097609**，OOD/0 为 **0 / 0**，全部状态无退化。

这关闭了一个具体的 weight-only 环节：固定 gate 的有限动作表在当前冻结表示中可由小范围 Q 参数实现，并保留原证书行为。它仍是两个已暴露 development schedules 上的条件结果，没有把其余首轮 schedule 的失败消除，也没有得到新的泛化收益。QP、约束构造和实际 forward 均在宿主完成；该 98-word 候选尚未通过 HIA 完整算术 profile 的动作验收。原四臂新 schedule 协议及其两次实际 Kaggle 资格失败均保留，后续 v3 精确传输协议另行冻结，见第 6.3 节；未把修改后的运行写成原协议成功。[原冻结执行包](neuron/fresh_compile_holdout/README.zh-CN.md)

### 6.2 固定 Belief 下，Q-only 修改存在可证明的收益上限

对全部已暴露的 16 个 schedule、7,773 状态做了独立的策略可达性诊断。此模型三个 terminal score 为 `0, 1−2p, 2p−1`，其中 `p` 来自固定 Belief；Q 行只能控制 continuation。放宽到每个状态都可任意选择 continuation、完全不受 147 参数或 norm cap 约束，仍只能在 terminal 动作中选择固定赢家。因此该放宽策略集合的最优值是任何 Q-only 权重编辑或训练的上界。[证明与代码](neuron/representation_reachability/README.zh-CN.md)、[独立审阅](neuron/representation_reachability/INDEPENDENT_REVIEW.md)

| Law / split | 最优值与 Q-only 上界差大于 1e−8 的状态 | 严格 terminal 障碍 | Mean root gap | Worst all-state gap |
|---|---:|---:|---:|---:|
| Learned / IID | 302 | 166 | .00114896818 | .1937306713 |
| Independent / IID | 241 | 146 | .000933582414 | .1401625349 |
| Learned / OOD | 383 | 341 | .031985257676 | .5538589667 |
| Independent / OOD | 350 | 315 | .030666380328 | .628366651449 |

这里的 `.62837` 是最坏**状态**差，不是 root gap。结论在逐行归一化的 exact rational 已知有限图成立；与原浮点最优值最大差为 `7.69e−14`。它证明部分收益缺口不能通过继续训练 Q 消除，不证明所有误差均由 Belief 导致。

相同 legal mask 下，raw85 与 hidden48 的精确重复组分别有 862 / 906 组；检查两种 law 的 `1e−8` 最优动作集合交集，未发现互不兼容组。这个结果不支持本批数据存在精确表示别名冲突，也不证明表示充分、线性可分或不存在近似别名。

### 6.3 正 margin 编译与真实 Kaggle 执行

原 LP 的近乎等分动作失败和原 QP 极小间隔提示一个明确的数值风险。另行冻结的 positive-margin 编译只使用旧 1,004 状态，保持原 147Q 支持、norm cap 与目标策略；将 777 条弱比较也设为 `2^-24`，并保留原 723 条严格比较。预声明的 minimum-Frobenius QP 修改 98 words，ΔF 为 `.0788101582620`，完整原始 forward 动作错误为 0，最小实际可编辑 margin 为 `5.960464422e−8`，超过预设验收阈值 `2^-25`。[协议、失败与通过结果](neuron/positive_margin_compile/README.zh-CN.md)

其 complete canonical checkpoint hash 为 `56ce773e13bfa97e8a35266dacb1b222b24380195967adaa8b89e839274f4ad2`。同一 HIA binary64 patch primitive 实际写入 98 words，重构的完整 JSON 与该候选相同；inverse 恢复全部 196-word head。它复现原 gate 策略和四组价值 hash，是数值间隔改进，没有新增 development 质量收益，也未替换原候选。[原生联通回执](neuron/positive_margin_compile/NATIVE_CHECK.json)

HeptaRuntime 已实际执行两次 Kaggle CPU 的 plan → execute → inspect → collect。v1 在默认 Python 3.13.18 与冻结 3.12 不符时退出；v2 安装固定 Python 3.12.16 后通过版本检查，但重建 ridge checkpoint hash 与封存值不符，按协议在新 schedule 生成前退出。TRAIN hidden design 和样本权重摘要相同、target 摘要不同；现有证据不能唯一归因于某个 BLAS 或 CPU 指令。[实际执行摘要](neuron/kaggle_execution/PUBLIC_EXECUTION_SUMMARY.json)

[v3 冻结协议](neuron/fresh_compile_holdout_v3/README.zh-CN.md)使用公开历史 fit53 的预期旧值/新值稀疏程序，传输**同一组精确候选 bits**，不在云端重求解。原 A / direct / GD20,000 / QP 四臂保持，新增的第五臂为预先封存的 positive-margin QP。先核验完整 checkpoint hash、旧 1,004 状态动作、norm cap 和正 margin，再允许生成固定 seed 的 16 IID + 16 OOD。原 QP 若未通过当前数值 profile，会保留为诊断臂，不删除或假称批准。原 v1/v2 的失败状态不变。

**实际 Kaggle 新场景实验已经完成。** 固定 16 IID + 16 OOD 共 15,548 状态、五臂、两种 law，全部 32 个 world 均保留。云端先通过旧状态资格：原 QP 的最小实际 editable margin 变为 0，但 tie 仍正确；positive-margin 候选保持 `5.960464422e−8`。本次两个 QP 都通过资格，协议的失败诊断臂分支未触发。科学评价 CPU 29.01 秒、wall 30.00 秒；含固定 Python 与依赖安装的 payload 46.35 秒，没有在云端重新训练。[完整结果与执行收据](neuron/fresh_compile_holdout_v3_results/README.zh-CN.md)

| Independent law，relative to A | IID mean root Δ | OOD mean root Δ | IID / OOD negative states |
|---|---:|---:|---:|
| Direct ridge | −.0539797288 | −.0229427010 | 718 / 227 |
| GD20,000 | −.0539797288 | −.0229427010 | 718 / 227 |
| 原 compiled QP | +.0293686272 | +.0170005815 | 229 / 61 |
| Positive-margin QP | +.0293686272 | +.0170005815 | 229 / 61 |

两 QP 在两种 law 下均有 **6/16 IID、2/16 OOD root 退化**。Independent 最坏全状态 Δ 仍为 `−.489795 / −.246039`。平均提升没有闭合新状态保持性，当前候选不能因此被当作全状态安全采用。Direct 与 GD 的 32 个动作 hash、64 个 value hash 全相同；两 QP 也如此。Positive margin 改善数值间隔，本轮没有额外质量收益。Learned law 的全部正负结果同样公开，没有仅报告 independent 的较好项。[聚合 CSV](neuron/fresh_compile_holdout_v3_results/AGGREGATE.csv)、[逐 world CSV](neuron/fresh_compile_holdout_v3_results/PER_WORLD.csv)

这里的新颖性只限于单个 fit 在已知合成 law 下的新 schedule；不是未知市场环境或跨独立模型 fit 的收益验证。最新主线已有 source-bound affine 编译器、精确 DAG guard、解析 Belief 和不同 HCSN inference profiles；这些代码进展不代表本历史 fit53 就是最新实时权重。[该阶段记录](neuron/fresh_compile_holdout_v3_results/LATEST_RESEARCH_BOUNDARY.md)在写入时尚未确证更晚的完整训练导出，现保留不改。后续沿主线继续追溯，已经恢复 QVI 的两个完整 166 参数导出与 PEN phase 模型；QVI 原生运输见第 7.6 节。它们属于不同任务与训练流程，不能代替本 fit53 的新场景检验，也不能被登记为 pocket4 在线部署的 Hepta Neuron。

### 6.4 First-Passage、Reset 与双通道的语义诊断

实际 A 的三个 33-state CTMC generator，分别在五个冻结 horizon 上做了 endpoint、ever-hit、first-side 与 reset 诊断。实际 storage 中 index31 是下参考节点，index16 的坐标为 `+.0625`，不是零；分类按坐标完成，保留原 off-diagonal rates 的精确 bits。[完整报告](neuron/first_passage_semantics/README.zh-CN.md)、[数学推导](neuron/first_passage_semantics/MATH_NOTES.md)

在原 drive=0、t=1 条件下：endpoint 下/上质量约 `.182320/.189800`；ever-hit 下/上约 `.357835/.374887`；first-side 下/上约 `.349942/.367617`，survival 约 `.282441`。曾经上穿但终点不在上区的质量约 `.185087`。这些是不同随机事件，不能互换标签。

另外明确引入的“阈值命中后立即 reset 到 index16”只是诊断模型。在 t=1.5，两个 ever-hit 通道之和约 `1.185–1.193`：这可以来自先后命中两个边界，不是概率错误。若任务需要区分命中历史，而状态只保留相同物理 index，则同一 index16 可对应五类正概率历史，单纯修改该投影上的权重不能恢复被丢弃的信息。这是条件性表示障碍，没有假定当前 Hepta hidden 一定丢失该历史。

75 次 expm/uniformization 和 105 个后向 ODE 标量对照最大误差分别 `1.565e−14` 与 `1.077e−14`。这些检查确认声明的有限 CTMC 运算和事件区分，不是连续扩散的无离散化误差证明，也没有单独证明 NDU 端到端收益。

### 6.5 Belief49：区分权重、预算与表示限制

新的[纯理论诊断](neuron/belief_linear_diagnostic/THEORY.zh-CN.md)将固定 hidden48 的 Belief 行写成49维仿射分类问题。对严格 terminal 方向标签，存在正确读出等价于带符号特征行的凸包不包含原点；精确的非负、和为1且加权特征和为0的见证可以证明该固定仿射族不可分。有界参数盒另有支持函数上界，能将“给定预算不足”与“无界仿射读出也不足”分开。只有相同可用表示、mask和事件时间下的严格冲突，才排除该表示上的任意确定性读出。

实际诊断现已实现并封存为 [WSP29](../wsp29_belief_separability/README.zh-CN.md)：三组固定问题各最多一次30秒LP，随后用actual-binary64 beta的逐行Fraction正间隔或精确simplex λ的零stationarity给证书。固定支持只允许一次RREF，失败保持unresolved。首次27项合成资格通过，只运行一个小型XOR LP，未运行真实checkpoint诊断。[协议](../wsp29_belief_separability/PROTOCOL_FROZEN.json)、[独立审阅](../wsp29_belief_separability/evidence/INDEPENDENT_REVIEW.md)

**实际fit53的B49可分性尚未判定**。两law标签冲突可能只是两个逐状态oracle要求不相容；它不证明原WSP25/WSP27的共同价值与retention目标无解。零gap应保留动作集合，deadline、first-passage、reset history也不能混作同一个目标。未来改变B后，须重算完整策略价值，不能直接把固定Q当作新策略的真值。WSP28的ROG特征/动作身份拒绝尚需独立拆分诊断；WSP29不在已知不匹配的平台上盲目重复同一资格门，也不会把旧expected H替换成新观察值。

## 7. 已实际运行的 HIA 原生部分

### 7.1 七维求解与真实 checkpoint 联通

[原生 LDLᵀ 模块](../wsp18_native_ldlt/README.md)把 r17 所需的 \((G+\rho I)a=d\) 七维求解放进 HIA，包括全部分解、三角代入和 binary64 运算。固定 Hepta Core v8 没有 primitive F64；实现复用已存在、源 hash 与逆向 AST 关系固定的软件 binary64，通过 HIA 整数运算执行。Python 编译器直接输出 x86-64，Rust adapter 只打包和调用；这不是 Python 求解结果的包装。

实际资格验证包括 75,080 次逐 bit 算术对照、62 个矩阵与独立 Rust Cholesky/NumPy 对照、182 个拒绝案例。软件舍入顺序不同，因此不声称与 Cholesky 逐 bit 等价，也不外推任意 near-tie 动作等价。[构建回执](../wsp18_native_ldlt/evidence/build.json)、[数值记录](../wsp18_native_ldlt/evidence/qualification.json)

另做固定功能联通：从实际 fit53 A 和第一 TRAIN public 的原枚举中，取前七个 wait 合法状态，得到真实 `H(7×49)`、`G=HHᵀ`、anchored residual，固定 `ρ=.001`。HIA 求七个 dual，宿主重构 `Hᵀa`，只改 row0 的 49 words。序列化重载后，完整 NumpyPolicy 在该 world 的 210 个状态上与 NumPy reference 前向最大差 `4.87e−14`，动作分歧 0，原模型身份不变。[功能联通记录](../wsp18_native_ldlt/evidence/checkpoint_integration.json)

这个 49-word 候选与前述 147Q 效能实验是不同候选。它验证真实训练模型输入的函数链，未估计质量或 utility 改善；也没有验证 r17 的私有 ModernBERT 激活 packet。

### 7.2 原生 word-patch 与逆向恢复

[独立 HIA patch 内核](../wsp18_native_word_patch/README.md)接受 base words 和严格递增的 `(index, expected_old_bits, new_bits)`。它先完成所有长度、索引、重复、旧值匹配及 finite 检查，随后才复制并写输出。为使所有接受补丁都能通过同一 gate 反向恢复，被编辑旧值、新值均须 finite；正负零按精确 bits 区分，未修改 words 原样保留。任一验证拒绝保持全部输出原字节不变。

实际 fit53 196-word head 中，原生修改 49 words、保留其余 147 words；同一内核执行逆补丁，恢复全部 1,568 bytes。重建 JSON 与上节已完成前向验证的候选逐字节相同。总计执行 8 个成功 native 调用、35 个拒绝案例，包含真实 packet 的 stale、NaN、重复应用与错误 parent。[验收记录](../wsp18_native_word_patch/evidence/qualification.json)

另将第 6.1 节实际通过验收的 **98-word QP 候选**接入同一 HIA primitive：完整 196-word head 的变化按行是 `[49,49,0,0]`，REPAIR 与 Belief 各 49 words 原样保留。根据原生输出重构的完整 canonical JSON 与已验收候选逐字节相同，SHA-256 为 `c0f827f62727157bb990552e0f8c7edc856c360047b2286c208f6b81736d34bb`；同一内核的 inverse 恢复全部 1,568 bytes。这是两个新的成功原生调用，证明参数写入与既有候选等价，没有新增效能或原生完整 forward 证据。[98-word 联通报告](../wsp18_native_word_patch/evidence/guard_checkpoint_integration.json)、[可重放集成代码](../wsp18_native_word_patch/guard_checkpoint_integration.py)。

这里已经有真正原生的参数 buffer 写入和逆向恢复。它仍是同步、稳定、互不重叠 buffer 上的保证；不是文件系统 crash-atomic 事务，也没有自动修改线上模型指针。

### 7.3 实际 resident FP32 参数的独立原生资格

[独立 wsp20 FP32 内核](../wsp20_native_f32_word_patch/README.zh-CN.md)采用 4-byte base words 和 24-byte records；旧值与新值的高 32 bits 非零直接拒绝，严格检查索引、finite、旧 bits 和全部记录后才写输出。它不借用 binary64 的资格来声称 FP32 已通过。

实际 resident 模型一个 `scorer.3.A` tensor 为 768 FP32 words、3,072 bytes。HIA apply 修改其中 669 words、保持 99 words，得到与记录 target 完全相同的全 tensor 字节；inverse 恢复所有原字节。合同验证为 6 次成功、39 次拒绝；实际包验证另有 2 次成功、7 次拒绝，合计 **8 / 46**，所有拒绝保持输出原样。[实际 packet 回执](../wsp20_native_f32_word_patch/evidence/checkpoint_packet_integration.json)

这验证的是单 tensor 原生传输与恢复；其他 scorer、B、ACT tensor 没有因此被完整重构，原生完整网络 forward、模型采用和生产 rollback 也未由此完成。私有权重 bits 与 packet 不进入公共目录。

### 7.4 已实际连通离线验收与自动恢复

[离线参数事务](../wsp22_offline_weight_transaction/README.zh-CN.md)在 HIA 写入候选之后，重新执行原始完整网络 forward 和旧 1,004 状态的两种 known-law exact value gate。三个案例均在执行前冻结：direct147 因范数与价值双重失败被拒绝；positive98 通过当前隔离验收；另外显式注入的 validator exception 验证异常恢复路径。

共 5 次 HIA 调用，两个拒绝路径都自动 inverse，并从恢复 buffer 重建返回模型；完整 196 words / 1,568 bytes 和整个 canonical JSON 都回到原 A。Direct 的实际 ΔF 为 `1.0066041150008846`，略超严格 cap `1.006604115`，同时有 28 个 state×law 价值下降对。原始结果状态名保留，并单独注释双重拒绝，未把它写成仅质量失败。[结果](../wsp22_offline_weight_transaction/RESULTS.json)、[解释注释](../wsp22_offline_weight_transaction/RESULT_ANNOTATION.json)

这是正常进程内的隔离流程验证。宿主负责 schema、完整 forward、exact value 与文件；HIA 负责参数写入和 inverse。接受的候选只保留为 task-owned artifact；没有 live pointer、生产采用或 crash-atomic 生产恢复证据。它也没有把旧状态资格外推到上节的新 32 个场景。

### 7.5 单行区间 Bellman 极值与门控已原生执行

[wsp21](../wsp21_native_bellman_row/README.zh-CN.md)把至多 16 个 outcome 的概率区间 / simplex 极值、branch fee、向外取整与优势门控放进 HIA 整数内核。概率网格为 `2^-30`、价值网格为 `2^-24`；宿主用精确 Fraction 向外编码，HIA 验证全部有限域后计算最小 / 最大期望。排序使用 child value 减该分支 fee，避免将费用遗漏在排序之外。[推导](../wsp21_native_bellman_row/MATH_NOTES.md)

首次冻结后的实际执行包括 136 个合法合同样本、168 次独立小规模 LP 顶点对照、31 个拒绝条件，以及旧 1,004 状态上的 **4,016 次 native 行调用**。8 组历史 guard 的返回策略均相同，跨这些组的 261 次已接受动作变化全部保留，没有包络违反、错误接受或额外拒绝。另一个非 dyadic 零优势合成案例展示预期的保守拒绝。8 组中包含使用真值的 oracle 对照，不能全部解释为未知环境验收。[实际联通](../wsp21_native_bellman_row/evidence/old1004_integration.json)

该域下单行端点额外宽度上界为 `4/2^24 + 48n/2^30`；`n=16` 时为 `2^-20`。向外取整可损失接受机会，不会把原 Fraction 失败变成通过。这个证明仍要求来源、baseline 上界与 child 包络有效。输出范围 `[−48,32]` 比 child 输入允许范围 `[−16,16]` 更宽，任意输出不能直接递归串成整图求解。完整 DAG、真实环境落入区间、风险状态和 NDU 全局目标不由单行内核证明。

### 7.6 完整 QVI checkpoint 的 166-word 原生运输

[wsp23](../wsp23_complete_qvi_transport/README.zh-CN.md)绑定 `HCSNQ001` 的 `trained_raw.hcsnq` 与 `trained_anchored_folded.hcsnq`：每个文件 1,526 bytes，前 198 bytes 为相同 metadata，其后为 166 个 little-endian binary64 参数。全部参数都不同，包括前 76 个 physical / hidden words；这两个文件来自**两次独立训练**，不是对同一模型仅做一次 readout 折叠。

HIA 在单独对齐的参数 buffer 中预检并写入 166 words，宿主保留原 header 重构完整文件。候选全部 1,526 bytes 与目标相同；inverse 恢复源文件的全部 1,526 bytes，两份原输入未变。[逐块计数与 hash](../wsp23_complete_qvi_transport/RESULTS.json)

它关闭完整小模型参数运输的实际格式连接；没有把 raw 与 anchored 的训练质量差记为无梯度编辑收益，也没有执行 HIA 全网络 forward。评价更晚模型的 head-only 编辑，需要保持同一 parent 的前 76 words，并单独冻结特征、目标、支持与梯度对照。

### 7.7 实际 QVI 的9D求解、90-word编辑与质量复核

[wsp24](../wsp24_native_ldlt9/README.zh-CN.md)已将一个9×9正定系统的LDLᵀ分解及10个RHS的求解放进HIA。原生内核接收已经构造并加入ridge的矩阵，复用一次分解；宿主仍负责特征、归一化、Gram和参数fold。资格覆盖24个矩阵、240个RHS与564个拒绝案例。环境恢复时重放的是同一批资格案例，不能把它们重复计为更大独立样本。

两个实际QVI母本分别运行一次native求解，共20个RHS。每个模型90个head words实际改变，前806bytes的metadata和76个物理/hidden参数原样保留；分别apply后inverse，全部1526bytes恢复。对真实系统，精确backward error约`4.32e−17 / 4.24e−17`，相对NumPy参数差约`2.78e−14 / 7.37e−15`。舍入顺序不同导致每个候选88个参数的位模式与NumPy不完全相同，但fit/dev/test的argmax分歧均为0。[实际接线回执](../wsp24_native_ldlt9/README.zh-CN.md)

质量结论仍然为负：raw test正确数2522→2414，anchored 3071→2752，与云端direct和充分收敛GD相同。原生数值计算和参数运输正确，并没有修复平方误差编辑目标与分类质量之间的失配。此接线在云端效能实验完成后冻结，属于后续数值后端复核；它使用绑定的物理feature cache评分，不是HIA全物理网络forward，也不是新盲测效能臂。

### 7.8 HIA 区间动作间隔验证

[WSP28](../wsp28_native_affine_margin/README.zh-CN.md)将至多147项的 b−Aδ 区间计算与margin接受比较放进HIA整数内核。Q29系数/参数增量端点相乘直接产生Q58；有界性推导保证signed64不溢出，整个输入完成检查后才写输出。首次资格61个合法原生行、90个全局顶点对照、35个原生拒绝、7个宿主范围拒绝，错误接受和Fraction差异均为0；12次保守拒绝单列，不当成格式失败。

WSP26实际候选的1,500行集成另行冻结，逐条使用两个实际存储词各自的Fraction之差和exact RHS，随后核对原完整模型1,004状态及两已知law。首次ROG执行已在基线准备阶段被固定动作/特征身份门拒绝，native0、LP0、改参0；140.706秒为包含解释器和依赖安装的运输总时间，不是native耗时。原候选字节未变，8,023-byte完整归档与11个成员已核对。[原始失败与归档证据](../wsp28_native_affine_margin/evidence/host_v1/ARTIFACT_VERIFICATION.json)。随后 WSP30 已单独确认只有 H 身份不同，target 与其余身份匹配；尚不能认定具体浮点库或权重错误。原 WSP28 协议未放宽，也未重试。

### 7.9 分离平台漂移与 Belief 表达能力

[WSP30](../wsp30_platform_identity_diagnostic/README.zh-CN.md)单独冻结两 world 的原始 prepare_world 观察，分别核对 target、H、state/root/order、action/mask 和两套 graph；源码、数值 profile 及隔离宿主运输均已静态独立审阅。首次实际诊断已完成 1,004 状态，每个 world 的九项非 H 身份均匹配、H 身份不匹配；母本未改变，native/LP/改参均为 0。科学耗时 0.992786 秒；完整归档的 19 个成员及两份内部 manifest 已核对，13 个公开成员见 [执行证据](../wsp30_platform_identity_diagnostic/evidence/host_v1/ARTIFACT_VERIFICATION.json)。没有旧平台参考数组时，hash 差异不能转成绝对、相对或 ULP 误差，也不能据此认定具体库是原因。[迁移证明义务](../wsp30_platform_identity_diagnostic/PORTABILITY_OBLIGATIONS.md)给出 A、b 区间和机器 score 误差的保守传播，并明确同一 H 的相关性、1,284 条固定 terminal 比较和原 tie 顺序均须覆盖；已有内核不等于已有全网络区间 forward。

[WSP29](../wsp29_belief_separability/README.zh-CN.md)把 Belief 头缺陷拆成可证明的线性分离问题：共享 B 的正 margin 见证，或精确非负凸组合 Gᵀλ=0 的不可分见证。27 项资格通过，只有一个四行 XOR 合成 LP；实际 checkpoint 诊断尚未运行。07:50 UTC 的三条 Colab CPU 身份曾报告 AUTH_KEYRING_LOCKED；12:49 UTC 的新只读观察已均为 ready（不保证分配）。WSP30 已定位共享 H 身份失败，但没有旧参考数组，仍不能把新 H 当作原冻结 H。冻结期望值不因资源或平台改变而被替换。

### 7.10 与 H 无关的终端目标冲突：先冻结、再观察

[WSP33](../wsp33_cross_law_terminal_obstruction/PROTOCOL.md)已封存一次只读扫描：使用 WSP30 完整归档中两个 mask 和四个 terminal reward 数组，按固定原顺序检查两已知 law 对相同可观测输入的 submit0/submit1 方向是否相反；只保留首个严格冲突见证。预算为 1,004 状态、60 秒、1 CPU，模型前向、H 数组 materialization、LP/QP、native 与改参均为 0。**唯一实际扫描现已完成**：73 个相反严格标签（IID 26、OOD 47），其中 45 个可 continuation、28 个不可 continuation；6,024 次存储奖励与图的 exact Fraction 一致性检查通过。执行子进程 wall 0.217577 秒，诊断内计时 0.046545 秒。[实际观察与证据](../wsp33_cross_law_terminal_obstruction/OBSERVATION.md)。

已经取得的首个冲突为 world 0 / state 20。共享 law-blind 表示下两行 h 与 −h 的等权凸组合严格消去，因此该 joint 规范化最优间隔精确为 0；即使不限制参数大小也没有正间隔。该有限反例不否定单 law Belief 修复、continuation 获取信息、共享 NDU 折中或优于弱母本。两 submit 的条件 minimax regret 推导见 [独立数学说明](../wsp33_cross_law_terminal_obstruction/CONDITIONAL_REGRET.md)，不把条件 regret 外推为完整策略的下界。

### 7.11 最新文献资源增量

[2026-12-14 文献核查](reference/LITERATURE_INCREMENT_20261214.md)补充 Bench the Weights 的多缺陷修复任务、预算与公开资源缺口。官方代码快照未包含已承诺的 42 题完整权重/数据，不能宣称全量复现。组合编辑可能需要保留无即时收益的中间状态，但最终候选仍须通过完整既定验收；程序重放成本与 GPT 自主发现成本分列。

新增[WSP-Harness固定源码审查](reference/WSP_HARNESS_REVIEW_20261214.zh-CN.md)：阅读作者五个诊断工具，区分残差归因、干预重放、teacher-forced副作用与统计detector。一次纯代数资格给出RMSNorm探针缩放与AUC ties的边界；没有运行其80GB模型/Agent session，作者分数不是本轮复现结果。

### 7.12 新冻结的实际检查与仓库增量

[WSP31](../wsp31_qvi_constrained_repair/actual_v1/ACTUAL_REVIEW_INDEX.zh-CN.md)已完成两个真实QVI母本的固定错误修复诊断。精确上界raw −0.8546720298683418、anchored −0.1032944022994836，都低于τ=2^-20；实际accepted=0。结论受“所有正确pairwise margin不下降”限制，不能当作全标签保持域不可达。root还从同一dual推出必要半径和统一margin松弛比例，0新增求解或forward。原十臂负结果保持原样。

[WSP32](../wsp32_snapshot_margin_validation/README.md)已对原WSP26候选完成当前WSP30平台的唯一验证：1,500个Q比较、1,284个固定terminal比较全部通过原HIA内核；1,004次原完整predict与1,004次独立hidden核对通过，0LP/0新编辑。它是不同于旧WSP28的单独冻结协议；旧H身份失败仍保留，不能据此给出跨平台误差界。

[private-ci 新增合同审阅](reference/HEPTA_CI_INCREMENT_20261214_03ee8cbc.md)固定到 03ee8cbc：新增有验证的 TaskFlow 历史分页、typed memory 值/有限解释器、V14 SourceEvidence 回退与恢复 frontier 身份字段。它们提供证据和执行接点，尚不是权重优化器或 HIA 全栈。测试源码的覆盖意图与本轮运行结果分开；本轮这些 Rust 单测没有执行。

[WSP33 的 STOP 后续推导](../wsp33_cross_law_terminal_obstruction/ALL_TERMINAL_CONDITIONAL_REGRET.md)的逐词义务已由[WSP34实际证据](../wsp34_terminal_contract_validation/README.md)完成：28个无continuation冲突状态的合法集、STOP=0及submit反对称全部通过，root独立重算全部28份随机regret、确定性regret与maximin-payoff证书。它们仍是点态、固定存储law结论，不是共享NDU全局最优性。

### 7.13 当前H上的单law Belief容量

[WSP35](../wsp35_snapshot_belief_capacity/README.md)源码、21项累计纯资格和两份静审已发布：两law报告原B的精确margin，只有independent law允许一次1004×49共享head容量LP。正证书要求所有存储词margin严格为正，负证书要求非负规范化乘子的每个stationarity坐标精确为零。原运输请求随后遭遇连接中断，返回launch_unknown；[正式fence回执](../wsp35_snapshot_belief_capacity/TRANSPORT_UNKNOWN_RETIREMENT.json)只阻止旧请求晚到执行，历史仍未知。本次没有据此发布容量结论或新权重。

## 8. 原生子系统还缺哪些连接

现有 Runtime 已有 Rust 的模型检查、不可变参数 artifact、逆向恢复、ridge/QR、trust-region、Bellman/语义证书及 guard journal；这些是既有能力。本轮新增的是已实际执行的 HIA 数值求解与参数写入组件，不应将旧 Rust 能力算作新完成，也不应把 HIA 内存测试称作全 Runtime 重写。当前会话只广告了其中部分模型/权重接口，源码存在不等于全部已启用。[既有能力与 HIA 边界](reference/EXISTING_RUNTIME.md)

| 职责 | 当前实现边界 |
|---|---|
| 模型身份、schema、tensor 名称、shape、dtype、支持许可 | 宿主负责，不能仅凭局部旧值匹配替代全 checkpoint 身份 |
| 特征、目标、Gram、参数 fold、完整 forward | 本轮仍在宿主；HIA 已实际承担固定7D和9D数值求解，9D复用分解处理10个RHS |
| 参数 word 校验与修改、最新补丁 inverse | 已实际由 HIA 执行 |
| 区间 law gate 与条件证书 | HIA 已承担有限域单行极值、向外取整与接受比较；整图 baseline、来源和 law 覆盖仍由宿主提供 |
| 状态信息诊断、策略可达性、联合 hidden/B/Q 规划 | 已完成 7,773 状态的 Q-only 上界、First-Passage 语义诊断和 1,004 状态的 98Q 回编；通用联合 hidden/B/Q 规划仍未完成 |
| 持久化 journal、采用权限、发布指针、失败后的生产恢复 | 不能由本轮内存测试声明完成 |

REA 风格的 Agent 应输出可检查的假设与候选：绑定原始模型、输入证据和数值 profile，说明拟修改的模块与支持集合，再交给确定性编译器、实际前向和完整价值 gate。局部拟合失败、策略不可达、环境不在区间内或实际 forward 不符合预期，应成为明确拒绝原因，而非继续无区别地训练同一个头。

还核对了一个完整参数族的结构边界：当前 `fit53` 的 terminal scores 固定为 `0, 1−2p, 2p−1`，两种 submit 始终合法，因此即使编辑全部网络权重，STOP 也不能对两者获得严格正 margin，只能在 `p=.5` 时靠 tie rule 胜出。这符合原零新增提交费用的合成任务；若要加入正费用或风险形成稳定 abstention 区间，则需要修改 terminal payoff/schema，而不只是调整旧权重。[源码证明与 NDU 语义合同](reference/STRUCTURAL_CONTROL_LIMITS.md)

还要区分最新补丁撤销与历史程序移除。[NeuralOS](https://arxiv.org/abs/2612.11933)指出，后续程序可能读取先前改过的参数，即使二者写位置不重叠，移除早期程序后仍可能留下过时后继。未来宿主需恢复可信前缀，用原代码、证据、种子及数值 profile 重算仍保留的请求，重新验收；简单减去 delta 或只恢复早期修改位置不足以证明得到“从未安装该程序”的状态。本轮原生 inverse 没有实现这一多程序生命周期。

## 9. 重放、审计与后续完成标准

SCAN 的[包说明](scan/README.md)提供锁定 commit、官方 artifact、逐命令结果和重放入口。核心实验命令已实际成功；打包的 bootstrap launcher 只做过语法检查，没有从全新目录额外再运行一整轮。不要将两者混写。复查输入暴露时应同时阅读探针审计、训练 manifest、字符串审计和 [RESEARCH_ADDENDUM](RESEARCH_ADDENDUM.md)。

fit53 重放依赖固定的历史 Git 对象和 checkpoint 输入；[materialize_sources.py](neuron/fresh_law_audit/materialize_sources.py)核对原身份，运行需复制到新的同级目录以保留 create-only 证据。区间后续还依赖首轮固定候选。公开包提供代码、协议、汇总、证书与 hash，不重复收录原始公开 checkpoint 的完整权重数组。各原生模块有独立构建说明、源码 manifest 和实际执行回执；Python 生成源、HIA 执行内核、宿主 forward 和持久化的边界均应保留。

新的32个schedule已完成，平均价值提升与全状态退化同时保留；更强泛化保持性仍未闭合。更晚的QVI完整模型已完成十臂实际质量实验和原生head接线，PEN完整导出已完成参数与已有归档核验；不同任务不能拼接优点。QVI的负结果要求重新选择与分类质量一致的编辑目标。WSP25无候选后，WSP26已解决同参数盒中固定guard的margin可行性问题；联合价值搜索和全局最优性仍需独立证据，不能继续重复原目标并预设成功。独立义务仍包括在新冻结数据上研究联合表示与Belief修改，把路径事件状态和实际NDU费用/风险语义接入目标，为未知law建立覆盖证据，以及迁移完整forward与持久化采用职责。已有First-Passage语义诊断、Q-only上界和STOP结构证明缩小了可行修复范围；每一步需固定baseline、输入与预算，并保留拒绝和失败结果。

主线增量静审现已追到[private-ci fcc0dc08](reference/HEPTA_CI_INCREMENT_20261214_fcc0dc08.md)。相对03ee8cbc的21个提交历史合计只改变4文件：Planner日志句柄生命周期、Engram索引和流式摘要及其测试；没有新增Neuron checkpoint、训练或采用权限。本轮审源码，未运行该次Rust测试或性能probe。此前7c2c37af和03ee8cbc的独立记录继续保留；不把基础设施优化算成权重质量修复。

本目录已经提供能缩小这些问题范围的可执行证据；未声称所有 blocker 闭合，未声称生产部署、自动盈利或无条件优于训练。
