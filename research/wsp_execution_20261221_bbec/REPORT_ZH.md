# Hepta Weight-Space Programming：实际权重、严格对照与原生执行进展

日期：2026-12-21；本报告采用 America/New_York 表示设备状态时间。

## 1. 本轮结论

本轮完成了当前 Pocket4 权重身份核验、WeightLoop 官方 CPU 例子与扩展对照、ASPIRE 固定 tanh 容量保护推导、实际 Hepta Neuron checkpoint 的原生构造—修改—完整 Actor—价值检查—回滚，以及三种子、15 臂的真实历史 Tiny7 直接编辑/训练比较。环境恢复后又完成独立复跑、45个模型的独立实际前向核验，以及HIA binary64除法与33×33闭式求解；六组真实统计量对应的完整F32候选参数逐字匹配。随后完成真实Q147的177世界、13臂、raw/aligned×ridge/Adam联合消融，以及HIA49×49实际求解。四个拟合候选均被质量门拒绝，六个随机对照全部保留。

证据支持“用解析结构减少搜索，并以闭式解快速解决明确的局部权重问题”。证据没有显示直接编辑已普遍优于训练，也没有产生经过独立未来市场评价的交易收益改善。本轮 Tiny7 的 CE 闭式编辑小幅改善 Brier，完整训练改善更大；实际 Q147 单坐标编辑域全部保持策略不变，候选被拒绝并逐字恢复。联合147参数回归能够改变策略，却在这批世界上降低价值；数值求解正确和拟合损失降低均不足以保障端到端收益。

新增共同安全优势诊断找到50/177个根的双law严格正一步替代，尚未证明同一组Q147权重可实现。最新公开WSP的13份结果独立重算也已完成，显示强推理基线可在这些记录中接近发布补丁的质量。实际Colab验证在基础文件下载阶段被正式文件预算拒绝，0模型前向，失败与资源释放均已完整留存。

进一步完成的F64研究owner在28个冻结案例中达到全部预期结果，含并发CAS、完整模型lease、进程终止恢复与真实劣化候选拒绝；它仍未接入生产worker。对Laya保存上界的新精确推导表明，在固定原H和理想合并W3范围内，即使取消W3单层限制，原全局预算也不足以纠正31条原错误训练行中的任何一条。这分别补足执行机制与停止无效搜索的依据，没有新增质量采用结论。

已完成实现及结果位于同一研究分支：

- [原生 Q147 行构造](../../experiments/weight/hia_fixed_q147_rows_actual_20261221_bbec)
- [WeightLoop 与 ASPIRE 对照](../../experiments/weight/wsp_weightloop_aspire_20261221_bbec)
- [原生 allowed-set 聚合](../../experiments/weight/hia_allowed_intersections_20261221_bbec)
- [真实 checkpoint 闭环和回滚](../../experiments/weight/wsp_actual_checkpoint_bridge_20261221_bbec)
- [Tiny7独立复跑及全部45模型结果](../../experiments/weight/tiny7_independent_replay_20261221_bbec)
- [HIA原生F64闭式求解](../../experiments/weight/hia_ridge33_20261221_bbec)
- [真实Q147完整2×2及13臂结果](../../experiments/weight/q147_restricted_joint_2x2_20261221_bbec/results/README.zh.md)
- [HIA49×49实际六系统](../../experiments/weight/hia_ridge49_20261221_bbec)
- [HIA原生Q32 NDU数值路径](../../experiments/weight/hia_ndu_q32_path_20261221_bbec/RESULT_ZH.md)
- [四方向实际存储几何](../../experiments/weight/q147_e6_alpha_geometry_20261221_bbec/results/README.zh.md)
- [F64完整模型owner的28案例实际资格](../../experiments/weight/research_f64_owner_20261221_bbec/results/RESEARCH_F64_OWNER_QUALIFICATION_RESULTS_ZH.md)
- [W3原全局预算的新增精确界](../../experiments/weight/laya_w3_budget_frontier_20261221_bbec/results/RESULT_ZH.md)
- [首两个实际F32事件及两份可行完整模型](../../experiments/weight/first_storage_changes_20261221_bbec/results/README.zh.md)
- [两端点全部76,984状态策略恒等：实际收益变化为零](../../experiments/weight/q147_policy_identity_screen_20261221_bbec/results/README.zh.md)

## 2. Pocket4 当前状态与权重

最近一次完整 checkpoint 状态审计为纽约 **2026-12-21 14:18:25**（新原始捕获及公开投影另存；13:17:59–13:22:15记录仍保留）：RUNNING=0、ADMITTED=0、COMPLETED=114、FAILED=2，状态 HOLD_NEW_TRAINING_FORWARD_WINDOW，剩余列表为 TRAINING_AND_FORWARD_WINDOW_DO_NOT_FIT。此前的内存压力标记不在这次列表中；本轮没有重新执行重计算准入。当前不是持续训练状态。

Latest candidate 的 adapter 为 9,988 B，SHA256：

94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0

Configured parent 为 9,572 B，SHA256：

52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73

候选标识 8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a。Latest 目录不等于已部署采用。本轮确认这两个文件与 R13 的历史原件相同，捕获中 8 个 scorer A/B 张量和 32 行 PRICE 的 ID、顺序均与当前文件/作业逐字相符。此项只读绑定没有触发新的模型前向。

基础文件大小 643,835,514 B；本轮检查头部含 170 张量、321,908,998 个存储元素，其中 321,908,995 个 F16 模型参数与 3 个 F32 temperature 元素。历史 R13 曾记录基座完整哈希；本轮没有重读全部 644 MB，故不把历史全文件哈希称为本次重新测得。

父 adapter 有 4 个张量、2,313 个 F32 元素；子 adapter 有 6 个张量、2,379 个元素。共享张量实际改变 2,214 个值；新 ACT 张量共有 66 个元素，其中训练记录更新 37 个，故历史训练的 2,251 次变化为 2,214+37，不能写成 2,214+66。三个有效矩阵涵盖 3,968 坐标。两个 rank-2 scorer.1 矩阵之差在该次 F64 SVD 阈值下是 rank 4，说明低秩因子、有效矩阵和增量的秩不是同一概念。

每个历史作业从配置父模型重新开始，并重置 optimizer；114 个完成作业不等于累积的 114 轮模型进化。readiness状态中最近已验证报价为纽约2026-11-03 23:59:12.990（14:18:25核查时source验证时刻为14:15:34.837，revalidation_pending=true；本次未扫描原始行情）；已记录的 24 个重叠探测窗口均不可用，未来评估仍无有效观察。窗口和原 guard 未被修改。

## 3. 真实 Laya 的既有负结果仍然适用

本轮的新身份绑定表明，R13 与 Phase B 的结果正对应当前 latest/parent：

- 32 行真实 scorer 输入、LayerNorm/scorer 基座、LoRA、marker mask 和父子 logits 已有完整捕获；原捕获有 35 次完整模型前向。
- 后续 480 行 Phase B 已执行 PRICE 输出经原 ACT0→GELU→ACT2→v2 的完整尾部传播，包含 14 个独特 adapter、6,720 次 PRICE 对和 6,720 次 ACT 尾部评估。
- 14 个 adapter 全部为 **28/480**，错误→正确和正确→错误均为零。
- 无保护 direct 的 CE 改善与标签置乱只差约 2.46e-7；原冻结先验为 **193/480**。
- 固定旧 ACT hidden、只改允许末层球时，最大可移动 margin 约 14.84，距门仍至少约 1,612.46。此限定族不可达，继续在该族盲搜不会解决问题。

因此没有把相同缓存重复执行列为新能力实验。原始文本/选项循环置换后的新encoder前向已另立[独立CUDA FP32诊断协议](../../experiments/weight/laya_cuda_fixed32_20261221_bbec)：固定32个已曝光原训练行、64次配对加2次重复控制，不重新tokenize，保留原CPU loader后转CUDA、原parent/latest恢复顺序与norm gate。新CUDA epoch须独立报告，不能冒充原Pocket4 ROCm门通过；完成结果另列。独立未来窗口仍未获得。固定H的尾部回放不能回答选项顺序与上游表示是否失配。

出处：[R13](https://github.com/TrillionniumFoundation/hepta-runtime/blob/6f1cce25c/research/wsp_r13_actual_checkpoint_continuation_20261221/REPORT_ZH.md)；[Phase B](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b668336c34cf3e861e803c9448a631c3dde533a9/experiments/weight/laya_price_readout_20261220_4e1f/phase_b_fixed14_20261221_r2/completed/PHASE_B_COMPLETE_REPORT_ZH.md)。

### 3.1 新CUDA验证：Colab实际失败与资源契约

本轮按用户算力优先级实际分配一次Colab T4，执行固定32条PRICE训练输入的独立CUDA epoch准备。原计划为32 NOOP、32 CYCLE及两次首行重复；原始token、父子adapter、完整loader、六factor身份、norm门、FP32及全状态检查均固定。实际在下载完整基座时触发运行器32MiB的 `RLIMIT_FSIZE`，基础权重需要643,835,514B，模型未加载、forward为0。这是资源契约失败，没有产生质量结果。

四个依赖阶段成功；下载阶段返回1。完整driver及子进程CPU为28.823297840秒、driver wall32.964881989秒。Router已COLLECTED，科学结果失败；运行时于纽约14:31:13.936494释放。原V2仅PLANNED且effects为空，历史状态保留。完整失败包10,601,602B、668成员及独立资源审阅包150,198B均已保存Library。

审阅当前正式配置发现，最大128MiB文件预算仍不足以容纳基座；artifact预算被同时用于限制输入文件写入。新增V4草案在pip前读取限制并明确拒绝，17项纯资格全部通过，但 `ready_for_cloud_launch=false`。没有修改或绕过资源上限。另行检查用户已有RTX4060的现成环境，为新独立数值协议准备；尚未完成新的模型前向。详见[完整实际失败与预检来源](../../experiments/weight/laya_cuda_fixed32_20261221_bbec/v3_failure_resource_review/README_ZH.md)。

### 3.2 新主线的父子尾部、W3上界及实际adapter事务

纽约15:34后重新拉取并审阅 hepta-private-ci `d02476ce7671783849a7e57464abe9c14af0da1c`、hepta-runtime `7771c16975141de0769036582182255dce990163` 的相关增量，以下为其他已完成研究线的原始结果核读，未在本轮重复其计算。

实际父/子各552条缓存尾部已经算完，PRICE训练32为1/32对1/32、ACT保护40为20/40对20/40、已曝光PRICE480为28/480对28/480，全部PRICE选项不变。对应CE略降，未变为正确性收益；两臂在共同v2研究门下均为ESCALATE。原事件仍为FAILED：严格CPU边界断言未通过，另有264/552条act2_input超过冻结NOOP门，最大差0.00140380859375。其他五类张量通过各自检查不能抵销该失败。实际1104次尾部、0encoder/fit，CPU9.260069秒、wall11.230028秒。[完整父子结果与失败](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/d02476ce7671783849a7e57464abe9c14af0da1c/research/hepta-wsp-pocket552-parent-current-tail-20261221-0b80-r1/README.zh.md)。

更有决策意义的是原R7上界的独立精确核验：88件原输入、三层预算和192个pair上界均一致。固定原capture H、原parent中心精确半径的理想合并W3族中，31个原错误训练行都有严格负margin上界，故正确数上界仍为1/32。pairwise保护空间只是同一球的子集，追加SVD或W3拟合不能突破这个边界。该结论尚不覆盖W1改变、新encoder表示、未合并F32执行及不同准入舍入，不能扩写成整个Laya不可修复。[精确边界与范围](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/d02476ce7671783849a7e57464abe9c14af0da1c/research/hepta-wsp-pocket-original-w3-upper-bounds-verified-20261221-0b80-r1/README.zh.md)。

另一事件已经对当前真实9988B adapter执行11次正式MCP模型工具调用，修改scorer.3.B的单个F32字，再通过原生逆补丁逐字恢复完整9988B。隔离generation为0→1→2，原snapshot和源文件不变。候选因没有自身科学质量与NDU定价被客户端拒绝，server_enforced_quality_gate=false，0模型forward。这个真实文件事务能力已存在；F64整Actor、可信质量注册及驻留版本接线仍是不同问题。[实际adapter往返](https://github.com/TrillionniumFoundation/hepta-runtime/blob/7771c16975141de0769036582182255dce990163/experiments/weight/pocket4_real_adapter_roundtrip_20261221_0b80/README.md)。

在线数据还有独立设备问题：15:09–15:16 EST，execution服务持续auto-restart。只读完整账本发现恢复checkpoint后一笔已接收、PreSubmitted订单缺少成交或合法取消终态，与恢复拒绝条件相符；日志缺少成交不证明实际上未成交。未查询券商当前经济状态、未运行完整恢复重放，也未修改订单、账本或服务。权重编辑不能补造这些事实。[只读账本定位](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/d02476ce7671783849a7e57464abe9c14af0da1c/research/wsp_pocket4_restart_lifecycle_20261221_0b80/README.zh.md)。

### 3.3 新推导：取消W3单层门仍没有新增分类可达空间

在上一节已经独立核验的原理想固定H问题上，本轮新增精确有理数预算投影。31条原错误训练行各自的必要W3半径下界为原半径的44.0613–47.2206倍；取消0.005单层门后，保留0.0025全局门及固定W1/ACT，只允许W3移动23.3447倍。全部31行仍严格排除，正确数上界保持1/32。若只想增加这些行的正确分类，在同一理想族内追加W3拟合或换求解器已无作用。

推导使用保存的margin m与上界 u=m+q，在半径kR₀内有margin≤m+kq；逐行必要倍数取max(−m/q)，零宽度与first-index tie单列。对原全局残余平方半径G²，以整数/有理数比较m²和q²G²/R₀²，浮点平方根只用于展示。固定倍数0、1、2、4、8、16、32的正确数上界均1/32；64、128仅得到未排除上界32/32，既超出原全局门，也不证明共享矩阵可同时实现。

唯一执行仅读取四份已保存原件111,312B，核对32行、192pair和原正确行7，新增0模型/H读取、0forward/fit/DP。源码先发布52dfc195；12固定小例、22断言及两个独立审阅先于实际运行。子进程CPU0.222583秒、完整wall0.270065265秒，外层计量CPU另0.005979951秒。完整RESULT为164,364B，SHA `b8e08366000f694a950d6da639e49eeaf896e695d04ef3c1cb35792adc3648e9`。

这个结论只排除新增正确分类，不排除CE/Brier校准变化。它限定于原捕获H、同一父中心及范数坐标、理想实数合并W3，不能覆盖未合并F32 LoRA的任意因子舍入、W1/encoder干预、新输入或交易收益。实际有效矩阵范数也不能自动控制任意因子的中间舍入。完整encoder的固定输入干预因此仍有必要。[逐行结果、证明及原件](../../experiments/weight/laya_w3_budget_frontier_20261221_bbec/results/RESULT_ZH.md)；[完整归档](https://chatgpt.com/library?file_id=libfile_fde3_f-27995c9da43c81919115c6f5692eb74e_8da960a3c0b48191a74898256d846263&account_id=personal)。

### 3.4 再次核读新主线：原四行W1与W3联合界

最新private-ci `f28757d87c03daa9ca815c6c2e210703b26b0e4e` 比d024新增4提交、38件差异。根代理与另一代理核读新叶目录的协议、完整数学推导和实际RESULT；以下是主线已完成研究的归并，没有重复运行。新联合族固定原LayerNorm后X、W1 bias与current ACT，允许W1行0..3及共享W3在原parent名义预算内联合变化，另外764个hidden通道沿用原capture常量。理想GELU的全局Lipschitz上界1.13与联合式 `M+tD+LC(a+t)d1` 保留交叉项；64固定分段包围共同平方球。

唯一事件计算192个pair、12,288个分段及1,792个解析神经元包围，0模型runtime/encoder/fit/候选。全部31个原错误行仍排除，唯一未排除row7原本正确；最弱的逐行最佳排除上界是row14/competitor5的−0.1224456922。114个负pair中最接近零的−0.0032639231属于另一pair，不能误用它代表逐行最弱排除。内部分析CPU0.751919275秒、wall0.857728177秒止于序列化前，不是整次研究总成本。

与本轮固定H、取消W3层门的全局扩球结果相比，这个新结果改变了不同假设：它允许四行W1变化，但仍保留原各层名义半径。两者互相补充，不能直接拼成“取消层门且W1变化”的新结论。当前点的未合并/合并残差约3.79e−6及anchor误差约6.50e−4也不能推广为任意未来factor的统一界。F64 norm_report准入相对名义球的外包、任意F32因子执行误差仍未关闭。[新联合界原件](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/f28757d87c03daa9ca815c6c2e210703b26b0e4e/research/hepta-wsp-pocket-joint-w1-w3-upper-bounds-20261221-0b80-r1/README.zh.md)。

同批提交没有552 NOOP修复通过结果；head196另一事件因前241矩阵乘法与后64显式求和的算序来源混用而在父输出核验失败，真实A/g尚未生成。新增精确QP检查器只有12项合成资格，不能当成305世界直接法质量实验。风险preflight仍在科学wrapper前失败、正式router待核对，未产生新305世界风险求解。综合README晚于旧事件、早于联合界叶提交，归并以明确叶结果为准。[38件增量核读与来源](https://chatgpt.com/library?file_id=libfile_fde3_f-e40a133f20f08191bda399dccfbbee66_8da960a3c0b48191a74898256d846263&account_id=personal)。

### 3.5 独立CPU完整encoder诊断：源码已审，原资源门仍阻断实际执行

原固定32行、32 NOOP + 32 CYCLE + 2次重复共66前向，现另冻Pocket4原环境CPU FP32 epoch，复用完整base、原parent→current恢复、norm和原sandbox。数值worker不重tokenize，不训练、不编辑；前后核完整参数、六因子、buffer、RNG、eval与无梯度。CPU2/1线程、math SDPA、禁MKLDNN/MHA fastpath单独冻结，不能继承旧ROCm/552/T4的通过身份。

独立审阅后修复owner的SendSIGKILL依赖、未知训练窗口拒绝与归档后cgroup成本范围。原7项真实stdlib进程监督资格和新增19项纯边界资格分别保留，首次/proc与纯夹具失败未覆盖。完整受限unit、Torch导入和66次前向尚未运行。

纽约16:43:09重新调用原guard：full PSI avg60=0.25高于原0.1；MemAvailable=10,296,688,640B低于该方案12GiB启动余量；距下一训练1910.597秒不足2100秒总预算。RUNNING/ADMITTED/viable均0不能抵消拒绝。原controller只有训练窗口HOLD分支写next_training_at_ms，其他状态可在后续step重新收集训练；字段缺失不是空闲预约。没有改原门、服务或数据状态。

[CPU v3完整公开投影、最小修复和资源观察](../../experiments/weight/laya_cpu_fixed32_20261221_bbec/README_ZH.md)。完整私有源和输入单独存档，公开投影不含原tokens、权重或主机路径。

### 3.6 实际32行的数据语义：单位与类别相符，原报价覆盖10/32

从原完整SHA相同的6,280,109B冻结数据集只提取原任务32个row ID；它们与实际捕获payload的ID/顺序/类别全部一致。原数据函数重建32/32类别、32/32输入快照摘要；精确有理数与F64乘100的分类一致。标签生成的/100与分类时的×100配套，没有发现100倍单位错误。实际离类别边界最近0.07235730945509644bps，全为300秒预测；结果观察最多晚于到期3260ms，可用延迟最多968ms，均在原门内。

同一冻结数据集的内嵌报价找到10条所需结果receipt，原十进制mid规则、F64标签字和时间字段10/10重建成功；其余22条未找到原结果报价，本次不替代、不冒称已独立重建。没有重新扫描行情源链或验证全部token文本对应。0模型/forward/分词/训练；两次远端脚本CPU0.085548281/0.062630711秒、本地正式审计0.023892626秒均按其程序范围记账，未声称覆盖传输或探索性读取。

[逐项报告与独立静审](../../experiments/weight/laya_original32_label_audit_20261221_bbec/RESULT_ZH.md)；[41成员完整私有证据](https://chatgpt.com/library?file_id=libfile_fde3_f-c58cc93526188191a80eb5ae54ec95cc_8da960a3c0b48191a74898256d846263&account_id=personal)。结果没有把标签内部一致扩展成模型、交易收益或整个行情链正确，现有证据也不支持靠调换类别或补比例常数来修复当前31条错误预测。

## 4. 最新 WSP 成果与本轮复现

[Sparks / Weight-Space Programming](https://rikiyat.github.io/blog/weight-space-programming/) 展示了模型借助代码、前向工具和参数文件实施局部改写。作者 Qwen 数字不能当成本轮自己的评测；工具调用、搜索时长、模型版本、精度和上下文预算都属于方法的一部分。GPT 读取少量权重并猜测语义不等于完成因果定位。

[WeightLoop](https://arxiv.org/abs/2611.07319) 官方仓库固定到 cbd76b57e6ecfc0be0fda3c797146cb06e82f7be。本轮运行作者 CPU demo 和 18/18 检查，并完成五种子×六臂的额外实验。作者 demo 的 MSE 0.00464080645→0.00195880605。五种子均值如下：

| 方法 | MSE 均值 | BU20 | 每候选平均墙钟 |
|---|---:|---:|---:|
| 原模型 | 0.00453097 | 约0 | — |
| 作者 WeightLoop | 0.00200887 | 0.78030 | 0.0581 s |
| 等范数随机 | 0.00687612 | -0.06488 | 未计 |
| 同菜单解析构造 | 0.00187783 | 0.78428 | 0.0543 s |
| Adam 80 | 0.00384130 | 0.37340 | 0.3414 s |
| Adam 800 | 0.00206213 | 0.77057 | 1.9465 s |

这保留了 Adam 80 的失败种子，也表明更充分优化的 Adam 已接近 WeightLoop。34 个解析拟合与 2,720/27,200 个 optimizer updates 并非相同计算预算。本轮没有重新调用 GPT 搜索，LLM API 调用数为零；它是固定作者程序和算法对照复现。

[ASPIRE](https://arxiv.org/abs/2612.29914) 当前 primary history 仅 v1、12月18日；未验证到“12月21日新修订”。没有取得完整官方可执行代码，因此本轮复现的是 Schur 吸收公式和固定 tanh 编译/泄漏边界，不能称其全部 21 项实验复现。有些作者实验包含 AdamW 训练阶段，不能把整篇所有结果归为无需梯度。独立 48-tanh 实验的重复单元吸收误差约 1.95e-14；gate 编译误差约 1.54e-15；有限 tanh 的保护泄漏小但不精确为零。校准样本零损失仍可伴随未见样本约 0.404 的 MSE。

[HypoLoop](https://arxiv.org/abs/2611.23718) 的实际实现包含局部 Adam，固定源审计看到最多 8 个 block、8,192 坐标、80 步、学习率 0.03；应作为“定位后局部训练”的强对照，不应称纯无梯度编辑。

[Tool Use and Reasoning are Key](https://arxiv.org/abs/2612.27474)（12月16日）测试 14 个 30B–550B 开源权重模型，未发现跨任务可靠成功的单一模型。官方代码/数据需向作者索取，目前没有可核验的完整公开复现命令。REA 的 [官方仓库](https://github.com/morluto/rea) 可借鉴检查、规划、应用、验证和恢复组织方式，它不是已解决 Hepta 神经电路定位的现成算法。


### 4.1 WeightCode、ICL写入与可解释模型构造

[WeightCode](https://arxiv.org/html/2611.25476v2)（11月26日v2）将可复用的“测量并构造权重修改的程序”作为交付物。同一程序在新网络重新测量后产生新参数，与复制原模型的固定delta不同。SCAN程序复用已学组合电路，把新primitive的embedding与输出读出接入已有计算；它仍需要数据、前向和候选检查。

最新private-ci主线已完成[官方SCAN程序精确重放](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcfd1cc52e9846bf068a4a0627ecb6e83c40423d/research/hepta-wsp-weightcode-scan-20261221-0b80-r1/README.md)：新命令0/2,568→2,563/2,568，旧命令996/1,000保持，修改257/803,975参数，子模型身份与官方一致。本轮读取并纳入该项已完成研究，没有重复计作本轮新运行。重放为零LLM调用、零梯度步骤，仍有数据和前向成本。

[将ICL写入权重的研究](https://arxiv.org/abs/2611.26841)（11月23日v2）给出task-vector与低活跃MLP单元路径，也报告换措辞时效果下降和未完成运行；这支持对Laya检查原始输入、选项顺序与格式变化。[iWSP](https://arxiv.org/abs/2611.18114)（11月13日）从可解释特征和计算规则构造模型，方向更接近Hepta解析算子。本轮核对这两项primary摘要与版本，未将作者实验列为本轮复现。

[零工具权重阅读审计](https://arxiv.org/abs/2611.08070)发现标签排列和熟悉数据集先验会误导语义解释；该探索同时承认未作直接前向核验。Agent的语义假设需要变成可执行干预和反证对照，才能作为电路定位证据。


### 4.2 12月16日公开实验记录的独立重算

固定Nicole Koenigstein官方仓库commit `085ba35473ddb312bf22af09c1561553bcc93bb7` 的13份结果JSON，执行独立精确汇总；输入2,505,057B逐文件SHA/Git blob绑定。三个四样本数据集共1,440问题、34,560索引排列与官方评分逐问题一致。15项合成资格先通过，源码及协议先推Git；唯一重算exit0，完整子进程CPU0.497946秒、wall0.518183838秒。没有模型重放或新编辑搜索。

| 已保存条件 | MATH正确率 | 平均生成tokens |
|---|---:|---:|
| 原模型thinking | 7.60% | 30,928.818 |
| 原模型不thinking | 45.10% | 3,825.819 |
| 发布权重补丁thinking | 50.00% | 21,861.175 |
| 匹配随机方向thinking | 8.80% | 30,683.989 |
| 原模型四次一致性选择 | 50.7167% | 8,243.140 |
| 发布补丁四次一致性选择 | 63.20% | 73,193.129 |

原模型一致性相对发布补丁单次的配对正确率差为+0.7167个百分点、问题级标准误1.7342个百分点；不能据这组记录判定质量显著领先。原始thinking的截断比例为93.1%，仅与该设置比较会混淆生成控制和权重编辑。GSM原模型一致性65.0568%/3,028.701tokens，对比发布补丁65.7955%/11,812.015tokens，差值也小于问题级标准误。IFEval预算基线正确率稍高但token也稍多，没有同时节约两者。

这要求Hepta比较纳入合理的预算、停止和聚合基线。公开记录只有一个模型和每条件一个种子，不同条件的thinking、token预算与样本数不同；四次一致性是对原已存回答的离线重排，并非本轮新交互。提示token和完整GPU成本不在这些字段中，不能据此得到货币NDU。完整 `claims.py` 及原作者权重搜索未重放。[本轮精确结果、配对统计与全部限制](../../experiments/weight/wsp_radar_saved_reaggregation_20261221_bbec/results/REPORT_ZH.md)。

## 5. Tiny7：已完整保留的独立复跑

本次完整交付以环境恢复后的新执行事件为准。原冻结协议与原历史数据逐字恢复；原第一版源码、checkpoint与逐行日志未恢复，原观察投影单独保留。新实现的随机流和实现差异明确记录，旧评价集已经曝光。

Pocket4当前约322M基座及LoRA、历史数据上的新Tiny7基线、Hepta joint-policy 4,332参数，是三个不同模型。Tiny7用于检验编辑/训练的质量与成本，不能将其效果认作当前Laya已被修复。

![Tiny7独立复跑质量](../../experiments/weight/tiny7_independent_replay_20261221_bbec/QUALITY.png)

三 seed 均按 validation 冻结选择后才评估历史 test。固定选择平均 Brier 为 **0.572331528261**，相对 no-op 改变 **-0.000826497917**。选择分别为 `head_ce`、`head_ce`、`full_brier`。

原源码字节未恢复。本次使用新源码、原冻结协议及同一数据；旧 test 已曝光，且数据来自已研究的 revised 历史。这是固定协议的独立复跑，不是新未来市场证据，也没有重建旧 checkpoint 或旧日志。

### 全部 15 臂质量

数值是三个训练 seed 的均值；Brier 对七类求和，CE 为稳定交叉熵。三 seed 共用同一 9,216 行，不能把 27,648 次预测当成独立市场样本。均值后括号为 Brier 的三 seed 样本标准差，不是泛化置信区间。每行指标使用实际 F32 logits 和 NumPy float64 统计，不主张与原 Torch float32 指标逐位一致。

| 臂 | Brier（seed SD） | ΔBrier vs no-op | CE | Accuracy % | Macro recall % | ECE15 | 被选 seed 数 |
|---|---:|---:|---:|---:|---:|---:|---:|
| noop | 0.573158026178 (0.000156690) | +0.000000000000 | 1.137164891182 | 57.736545 | 16.234520 | 0.030378599 | 0 |
| train_class_prior † | 0.616342926675 (0.000000000) | +0.043184900498 | 1.234491988022 | 57.660590 | 14.285714 | 0.062433899 | 0 |
| ce_ridge | 0.573057902423 (0.000182224) | -0.000100123755 | 1.136914546724 | 57.729311 | 16.103247 | 0.031014908 | 0 |
| ce_same_j_adam1000 | 0.573057896007 (0.000182234) | -0.000100130170 | 1.136914551997 | 57.729311 | 16.103247 | 0.031014616 | 0 |
| brier_ridge | 0.573147871406 (0.000156894) | -0.000010154772 | 1.137139403000 | 57.725694 | 16.165951 | 0.030439341 | 0 |
| brier_same_j_adam1000 | 0.573141910145 (0.000167161) | -0.000016116032 | 1.137127217437 | 57.725694 | 16.165951 | 0.030298463 | 0 |
| ce_permuted_labels † | 0.577582278192 (0.000660891) | +0.004424252014 | 1.144565927922 | 57.732928 | 15.267970 | 0.049519052 | 0 |
| ce_norm_matched_random † | 0.573104897325 (0.000214474) | -0.000053128853 | 1.137148649146 | 57.707610 | 16.166438 | 0.030496990 | 0 |
| brier_norm_matched_random † | 0.573149229177 (0.000171976) | -0.000008797001 | 1.137155211763 | 57.754630 | 16.248146 | 0.030446779 | 0 |
| head_ce | 0.572632169681 (0.000607366) | -0.000525856497 | 1.136268135272 | 57.751013 | 16.061287 | 0.027279777 | 2 |
| head_brier | 0.572658280354 (0.000484951) | -0.000499745824 | 1.136419546878 | 57.751013 | 16.037777 | 0.027933069 | 0 |
| full_ce | 0.572386118927 (0.000169250) | -0.000771907251 | 1.135712399094 | 57.729311 | 16.238499 | 0.028035480 | 0 |
| full_brier | 0.572688101176 (0.000300136) | -0.000469925001 | 1.136613104381 | 57.707610 | 16.245563 | 0.029257964 | 1 |
| aspire_naive_neuron_drop † | 0.573145923052 (0.000068083) | -0.000012103126 | 1.137125646822 | 57.725694 | 16.176716 | 0.030377058 | 0 |
| aspire_schur_absorption | 0.573151082251 (0.000148103) | -0.000006943926 | 1.137134747437 | 57.747396 | 16.230151 | 0.030363173 | 0 |

† 参考／反证控制未进入候选选择池：训练先验、置乱标签、两个随机方向、naive drop。保留这些臂的完整结果；被选择的对象只在合格候选池中按原规则产生。

### 固定选择的效应与限制

固定选择的 CE 为 1.135922325650，accuracy 为 57.718461%，macro recall 为 16.065520%，ECE15 为 0.026346170。

跨三个 seed 的配对记录合计错误→正确 86 次、正确→错误 91 次；这些是 seed-行预测计数，不是不同市场事件数。Brier 降低同时伴随 accuracy 和 macro recall 小幅下降，不支持把结果概括成所有能力全面提升。逐 seed 配对和逐日 Brier 差总和保存在原 SUMMARY 与 AGGREGATE。

CE 残差 ridge 的 Brier 改善约 1e-4，Brier 残差 ridge 约 1e-5；两者均未成为 validation 选择。本次两个同范数随机方向也有小幅 Brier 改善，Brier 随机对照与解析编辑的差距很小。置乱标签的平均损失恶化，但三 seed 对照不足以证明解析方向具有稳定的端到端优势。

Schur 吸收是对训练 logit 重建的无标签压缩；它的 Brier 变化量很小，naive drop 在该指标上也有改善。这不构成已编程新行为、修复 Hepta Neuron 六模块或优化生产交易价值的证据。

### 同一二次目标的直接解与 Adam1000

两法共享每 seed 的 M/G 与冻结残差 R。下表在实际存储参数差除以 eta 后重算 J(D)，不把 eta 缩放混入目标对比。J 是训练 logit 残差代理目标，J 更小不保证历史 test 损失更小。

| Seed | 目标 | Direct J | Adam1000 J | Adam − Direct |
|---|---|---:|---:|---:|
| 20261221 | ce | 0.31410549620614 | 0.314105498329185 | +2.12304446e-09 |
| 20261221 | brier | 0.0771093258537348 | 0.0771189644217897 | +9.63856805e-06 |
| 20261222 | ce | 0.314216249644289 | 0.314216249644289 | +0 |
| 20261222 | brier | 0.0766965531196172 | 0.0766966361791588 | +8.30595416e-08 |
| 20261223 | ce | 0.314021385670958 | 0.314021385670958 | +0 |
| 20261223 | brier | 0.0767479149305304 | 0.0767483583294212 | +4.43398891e-07 |

实际 F32 logit 差与 HΔW 的偏差已分别记录。平滑界检查是数值证据，不是跨任意设备／任意实现的浮点形式证明。

### 成本

下表为每 seed 平均 CPU 秒；construction 与 fitting 分列。same-J Adam 的 1000 步属于权重空间构造成本，continuation fitting 是对原 CE／Brier 的真实反向训练。表内不包含另列的共享和 baseline 成本。

| 臂 | Construction | Fitting | Fit scoring | Diagnostics | Store | Selection | Test 全部记账 |
|---|---:|---:|---:|---:|---:|---:|---:|
| noop | 0.000000 | 0.000000 | 0.055903 | 0.075617 | 0.007317 | 0.000000 | 0.031610 |
| train_class_prior | 0.001554 | 0.000000 | 0.050645 | 0.064024 | 0.004576 | 0.000000 | 0.013196 |
| ce_ridge | 0.001315 | 0.000000 | 0.050779 | 0.120657 | 0.004948 | 0.000000 | 0.029212 |
| ce_same_j_adam1000 | 0.207689 | 0.000000 | 0.067049 | 0.078609 | 0.015131 | 0.000000 | 0.027809 |
| brier_ridge | 0.003157 | 0.000000 | 0.052897 | 0.084470 | 0.005552 | 0.000000 | 0.029826 |
| brier_same_j_adam1000 | 0.224973 | 0.000000 | 0.048871 | 0.081299 | 0.012118 | 0.000000 | 0.030839 |
| ce_permuted_labels | 0.027648 | 0.000000 | 0.050213 | 0.078743 | 0.069412 | 0.000000 | 0.030125 |
| ce_norm_matched_random | 0.001942 | 0.000000 | 0.062022 | 0.087440 | 0.004900 | 0.000000 | 0.027888 |
| brier_norm_matched_random | 0.001872 | 0.000000 | 0.054850 | 0.112636 | 0.004324 | 0.000000 | 0.032788 |
| head_ce | 0.001131 | 0.390024 | 0.322796 | 0.067748 | 0.007377 | 0.002637 | 0.030054 |
| head_brier | 0.001676 | 0.444268 | 0.316586 | 0.067966 | 0.007140 | 0.003204 | 0.031538 |
| full_ce | 0.001135 | 0.399487 | 0.307910 | 0.064810 | 0.006592 | 0.003219 | 0.029962 |
| full_brier | 0.001114 | 0.409985 | 0.285788 | 0.066622 | 0.006948 | 0.002179 | 0.029634 |
| aspire_naive_neuron_drop | 0.000000 | 0.000000 | 0.050864 | 0.063188 | 0.005706 | 0.000000 | 0.032764 |
| aspire_schur_absorption | 0.000000 | 0.000000 | 0.051854 | 0.082204 | 0.007215 | 0.000000 | 0.029667 |

共享 Schur 几何选择与两个候选构造合并计一次，未复制成两次独立成本；因此 naive／Schur 的独占 construction 为零不表示其构造免费。

| 共享类别 | 每 seed CPU 秒 | 每 seed wall 秒 |
|---|---:|---:|
| selection | 0.000042 | 0.000043 |
| shared_epoch_permutations | 0.018316 | 0.018309 |
| shared_features | 0.028755 | 0.028748 |
| shared_schur_geometry_and_construction | 0.370703 | 0.371609 |
| shared_statistics | 0.031990 | 0.031983 |
| store | 0.556671 | 0.557107 |

Baseline 独立记账每 seed 平均 CPU 2.456427 秒，包含其构造、训练、评分和存储。

整次 fit：wall 30.908530110 秒，CPU 30.699645000 秒，child peak RSS 377430016 B；整次 evaluate：wall 5.878688172 秒，CPU 5.865952000 秒，child peak RSS 236187648 B。

外层 whole-call 包含内部分类成本，不可重复相加。Agent 推理、此前研究和资格检查不包含在 fit/evaluate 两次调用总量；Agent 成本与能量未测量。没有 GPU 时间或能耗优势主张。

### 与旧 observed projection 对照

旧文件是原成功运行已观察输出的转录投影，不是原 checkpoint、原 logits 或完整日志。这里只对照均值，不进行不存在的逐行旧新配对。新代码明确记录随机控制和 continuation 的 RNG 实现差异；同-J Adam 也没有旧源码逐字恢复证明，不能将全部差异归因于单一随机因素。

| 臂 | 旧 Brier 均值 | 新 Brier 均值 | 新 − 旧 |
|---|---:|---:|---:|
| noop | 0.573158026178 | 0.573158026178 | -1.11022302463e-16 |
| train_class_prior | 0.616342926675 | 0.616342926675 | +0 |
| ce_ridge | 0.573057902423 | 0.573057902423 | +1.11022302463e-16 |
| ce_same_j_adam1000 | 0.573057958956 | 0.573057896007 | -6.2948996904e-08 |
| brier_ridge | 0.573147871406 | 0.573147871406 | +0 |
| brier_same_j_adam1000 | 0.573152792033 | 0.573141910145 | -1.08818877596e-05 |
| ce_permuted_labels | 0.577668978310 | 0.577582278192 | -8.67001177092e-05 |
| ce_norm_matched_random | 0.573442206842 | 0.573104897325 | -0.000337309517159 |
| brier_norm_matched_random | 0.573203391193 | 0.573149229177 | -5.41620156118e-05 |
| head_ce | 0.572960681208 | 0.572632169681 | -0.000328511527538 |
| head_brier | 0.572959370877 | 0.572658280354 | -0.00030109052286 |
| full_ce | 0.572652449282 | 0.572386118927 | -0.000266330354947 |
| full_brier | 0.572772487295 | 0.572688101176 | -8.43861183061e-05 |
| aspire_naive_neuron_drop | 0.573145923052 | 0.573145923052 | +1.11022302463e-16 |
| aspire_schur_absorption | 0.573151082251 | 0.573151082251 | +0 |

| 固定选择指标 | 旧 observed 均值 | 新 replay 均值 | 新 − 旧 |
|---|---:|---:|---:|
| brier | 0.572671516654 | 0.572331528261 | -0.000339988393357 |
| ce | 1.136455742668 | 1.135922325650 | -0.000533417018276 |
| accuracy | 0.576931423611 | 0.577184606481 | +0.00025318287037 |
| macro_recall_present_classes | 0.159973359655 | 0.160655199143 | +0.000681839487959 |
| ece15 | 0.026012151551 | 0.026346169790 | +0.000334018239625 |

旧选择为 full_ce／head_ce／full_brier；新选择为 head_ce／head_ce／full_brier。No-op、解析 ridge、先验及 Schur 对照的汇总数值在浮点求均值差异内重现；这不能替代缺失旧 logits 的逐字比较。新随机对照的表现与旧投影不同，必须一并保留。旧运行包含失败及不同实现路径，不由两次总耗时差推导方法加速比。

### 独立复核与文件

独立脚本不 import study，实现实际 Torch F.linear/tanh 前向，核验 451 个冻结条目、39202757 B；45 个模型共 414720 行／90 batch 的 F32 logits 逐字一致。10162 项浮点指标比较最大差 1.7763568394e-14，三个 seed 的选择一致；没有训练或候选改动。

独立复核 CPU 1.460228942 秒，wall 1.464456664 秒，peak RSS 238833664 B。这是追加验证开销，独立于上述 fit/evaluate。

- [AGGREGATE.json](../../experiments/weight/tiny7_independent_replay_20261221_bbec/results/AGGREGATE.json)：15 臂均值、三 seed 原值、分项成本、同-J 六组对照及来源哈希。
- [ALL_45_ARMS.csv](../../experiments/weight/tiny7_independent_replay_20261221_bbec/results/ALL_45_ARMS.csv)：每 seed 每臂质量、配对计数与独占成本。
- [ARMS_MEAN.csv](../../experiments/weight/tiny7_independent_replay_20261221_bbec/results/ARMS_MEAN.csv)：15 臂质量与成本均值。
- [OLD_PROJECTION_COMPARISON.json](../../experiments/weight/tiny7_independent_replay_20261221_bbec/results/OLD_PROJECTION_COMPARISON.json)：显式映射旧新字段后的均值差。

关键身份：

- Source SHA256：`3452d0e72ccf0c2aabfea559327bd275efdafb96f03477144fa357b87fdc1af9`
- Protocol SHA256：`912083b1007ac024026519b67a0b7c32297debf1e63d1ddda6a6d16baeb58553`
- Pretest FROZEN SHA256：`d825d09015ff9afaa68b3889157d14c834f7928e4a3e0571ba6d3908baf93770`
- Evaluation complete SHA256：`e51cb81041647d81b7384a249a0d57dbba2bbb7e0ff2ec1053e077cc4399a308`


## 6. 实际 Hepta Neuron 的原生闭环

实际 joint-policy 网络 85→48→4，神经网络 4,324 参数；包含8个 core 参数时模型共4,332。前3个头是 Q147，第4头 Belief49。实际 Actor 数组使用 F64；Q147 的 F32 存储值被精确拓宽，不应称整个 Actor 是 Torch F32 路径。

实际父 checkpoint、旧候选 e6、R3 和 319 状态世界均绑定到完整原件。本轮实际执行：

- 新 Q147 行构造 36 项功能/拒绝 + 全319状态一次，共37调用；真实输出957行、832,016B，与独立参考逐字一致。
- 成功桥接中18,117次原生 inverse-add调用，92,829个实际product/prefix/score消费，30,305个family-state约束。
- 两次原生F32 forward/inverse patch；完整原Actor957次、两种law共6次精确DP；候选与父策略在319状态中零差异，所有状态ΔV=0。
- 整个95个可行单坐标域的原生策略均恒定；52族为空。这是该有限域的排除结果，不覆盖多坐标联合编辑。
- 候选未被采用，隔离ResearchOwner的generation 0→1→2，父gzip逐字恢复。生产权重未变。

最接近R3的选择仍是coordinate56及旧e6候选，没有产生新策略增益。该同一e6文件还绑定到既有177世界、76,984状态的旧评估：相对R3，两种law分别有446/440个状态价值下降。没有把旧跨世界失败改写为“还没评估”；也没有把旧177世界评估当成本轮新跑。

第一个桥接attempt因独立参考记账上限停止后恢复父文件。只提高该代码导出的计账上限后执行第二次，质量约束和候选域不变。两次共36,234 inverse调用，CPU30.206s、wall30.267s，失败成本保留。

新 HIA 整数聚合核 hia_f32_allowed_intersections_v1 完成完整预校验、147族inner/outer交集和拒绝时输出不变。遵守已有1MiB ABI，分192+127状态两批，第三调用使用前两次真实返回值合并。24项功能+3次实际调用=27/27，最终147交集与全319状态独立重算一致。

此聚合核在桥接后对该次真实逆解输出验证；原桥接执行时聚合仍在宿主。二者不能倒置成“完整桥接当时已使用新原生聚合”。payload摘要重算、生产owner认证、持久故障恢复和Agent规划尚未全部原生化。固定33×33求解已补齐，见第8节。原生区间核在恢复后用原源码/输入重跑27次，ELF与最终输出SHA相同；新原始页按replay单独保留。

## 7. 六类机制的正确定位

| 机制 | 当前可定位事实 | 权重编辑的有效边界 |
|---|---|---|
| 状态表示 | Laya文本encoder；joint-policy输入43 public+33 mass+9 bank | 同一观测/hidden对应不同最优目标时，单纯改读出不能创造缺失信息；先验别名与输入顺序必须审计 |
| First-Passage/Reset | joint研究core中有boundary、reset±、reset_sd、recovery等解析参数 | 参数编辑必须保持物理可行域、边界/质量守恒和实际执行语义；不能从Laya张量名虚构同名模块 |
| Call/Put | 解析概率与互补量、终端动作排序相关 | Laya PRICE七类与ACT/ESCALATE不是Call/Put两头；固定终端排序会限制Q头能实现的策略 |
| Belief | joint独立Belief49；Laya七类softmax是PRICE概率 | 二者语义不同；保护Belief可能使其他目标无法同时满足，需要明确放宽范围和真实质量检查 |
| Continuation Q | joint前3×49参数，真实H48+偏置 | 95单坐标域不改策略；应研究与固定终端分数一致的联合目标，不把Q MSE当实际NDU |
| NDU价值控制 | Laya外部predictive utility使用-loss/n；joint有有限世界DP | 预测损失utility、研究世界价值和真实交易收益不能互相替代；验证必须包含实际成本和风险 |


### 最新主线：任务、概率模型、停止规则和预算

本轮已继续读取private-ci至 `11ce5c38852a9186db80ffa31c2b8f8c23655600`、runtime main至 `f3b7c04cc1471d53b688aa3bfeaecffad89eff44`，heptatrader固定为 `ffec655e69c610e0c4af41c00e3565e84edeb940`。逐文件blob和URL记录在LATEST_MAIN_SOURCE_REGISTRY.json。下面是其他已提交研究事件的原结果，本轮核对并综合，不重复计为新运行。

**实际joint-policy-v1是deadline-six的终点符号任务。** 物理reset、记忆reset与图上的first hit是不同对象，当前没有证明实际First-Passage/Reset实现错误。两个提交Q为1−2p与2p−1，对应二元终点±1支付。若改成first-hit任务，需要左右首次命中及存活概率；ever-hit可需要独立事件对或联合四格状态。这属于任务/状态定义变化，head编辑无法恢复已丢失的路径信息。现有weight_edit.rs声明了不同事件及decoder合同，应继续使用。[模块源码审计](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcfd1cc52e9846bf068a4a0627ecb6e83c40423d/research/wsp_root_aware_three_arm_20261221_0b80/module_audit/AUDIT.zh.md)

[Root-aware LP与BP](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcfd1cc52e9846bf068a4a0627ecb6e83c40423d/research/wsp_root_aware_three_arm_20261221_0b80/root_aware_edit/README.zh.md)在177开发世界中，LP两law各改善4个root、0个负root，仍违反R3地板；LP与BP使用不同损失和停止条件，不能称等算力胜出。随后[Fresh64](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcfd1cc52e9846bf068a4a0627ecb6e83c40423d/research/wsp_root_aware_fresh64_20261221_0b80/root_aware_fresh64/README.zh.md)中同一LP在两law各有2个负root、0个正root、51个负状态，平均root变化−0.01358674/−0.01352339，必须拒绝。两种BP候选均未改变动作。旧缓存与新世界producer存在变化，因此全部差异不能唯一归因于分布变化。

该LP的[原生残差资格](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f3b7c04cc1471d53b688aa3bfeaecffad89eff44/experiments/weight/hia_newlp_f64_native_20261221_0b80/README_ZH.md)逐字匹配461,904个Q、76,984个动作和13,164,264个中间字；质量决定仍是拒绝。数值实现正确不替代模型质量门。

[终点语义重接](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/11ce5c38852a9186db80ffa31c2b8f8c23655600/research/wsp_semantic_endpoint_rewire_20261221_0b80/README.zh.md)进一步定位：

| 相对原E6 | A independent | A learned | B independent | B learned |
|---|---:|---:|---:|---:|
| 负root / 正root | 4 / 26 | 0 / 30 | 18 / 34 | 15 / 37 |
| 负状态 | 660 | 0 | 3,716 | 3,073 |
| 平均root增益 | 0.01886246 | 0.01490556 | 0.02123347 | 0.01593886 |
| 最差root增益 | −0.01903366 | 0 | −0.35773778 | −0.40222084 |

A只在父策略原本提交时用bank[7]重选标签，保持停止时刻、占用及任务费用；B同时改终点分数并重选动作。bank[7]与learned posterior最大观察差约4.44e−16，而与independent posterior达0.06136。A的条件改进保证不能迁移给会改变停止规则的B；两者也都未通过双law门。这些是结构连接修改，不属于固定Belief49的Q147编辑。曝光样本最大误差不能作为未来统一概率误差界。

[Pocket4精确有效矩阵预算](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/11ce5c38852a9186db80ffa31c2b8f8c23655600/research/wsp_pocket4_effective_geometry_20261221_0b80/README_ZH.md)绑定与本轮相同的parent/child：

| 层 | 相对有效矩阵变化 | 单层0.005预算使用 |
|---|---:|---:|
| scorer.1 | 0.00030845 | 6.169% |
| scorer.3 | 0.00468838 | 93.768% |
| act_head.2 | 0.00166279 | 33.256% |

三个已编辑矩阵直和变化约0.00033134，符合0.0025总预算；这不是完整322M参数的范数。最后PRICE层接近单层上限，全局余量不能取消此约束。因子A/B在可逆重参数化下保持BA，因子范数不能代替有效矩阵范数。上述预算约束矩阵物化，不证明原base(x)+B(Ax)数值执行或未来质量。


## 8. HIA原生F64除法与实际闭式编辑

[完整源码与结果](../../experiments/weight/hia_ridge33_20261221_bbec)

在已有 `hepta.hia.program.fp64_words_research.v1` 和逐件校验的52份研究编译器源码上，新增并实际执行了有限F64除法和固定33×33、7个RHS的LDLᵀ求解。没有修改compiler、opcode、生产profile或borrowed-buffer gate。

### 实际结果

除法资格26/26通过：2个成功批次包含4,115个商，其中19个手写字值核对；另24项拒绝。Ridge synthetic资格30/30通过：7个成功例和23项拒绝，涵盖满秩、秩亏特征加ridge、零特征加ridge、广动态范围对角矩阵、非对称输入、非有限输入、非正pivot及中间溢出。

随后对**新的独立Tiny7复跑**中3种子×CE/Brier的六组冻结统计量执行6次原生求解。它们由全局FROZEN SHA `d825d09015ff9afaa68b3889157d14c834f7928e4a3e0571ba6d3908baf93770` 绑定；并非丢失的原run_v1六组输入。

| 实际六例检查 | 结果 |
| --- | --- |
| 原生返回、完整scratch/output页、只读输入、canary、MXCSR | 6/6通过 |
| 对NumPy解的最大元素绝对差 | 4.536301889679351e-16 |
| 最大相对∞范数解差 | 8.700612478809644e-15 |
| 最大scaled backward error | 1.2266412658848436e-17 |
| 同一定义的固定J：native minus NumPy | 六例均0.0 |
| native D→F32→官方safetensors实存重读 | 六例均通过 |
| 对对应冻结ridge候选完整1,031参数比较 | 六例均逐位相同，0差异字 |

读取实际统计量前，比较协议固定为SHA `26e9b192db8f36c97b817dbc7186a9d18504592096b0beb797d2ac4cd52c0139`，预先限定六个问题、统计量SHA、λ=0.01、CE η=1、Brier η=0.4、容差和F32比较规则。准备阶段只进行7项合成parser检查。实际比较没有打开数据集、标签、split、normalization或test文件，没有训练、模型前向或重选候选。

### 数学和数值顺序

求解 `M D=G`，其中上游已冻结 `M=HᵀH/n+0.01I`。程序依次构造单位下三角L及对角Δ，再作前代、对角除法、回代。H和G的构造仍由上游完成。

F64加、乘复用已有RNE及渐进下溢primitive；减法翻转被减数符号后执行加法，没有FMA。除法将有效数归一到53位、比值归一到 `[1,2)`。q从1开始且 `0≤r<den`；每轮使用 `2r`、比较和减法，整数中间值小于 `2^54`。normal收集53位，subnormal按指数收集所需位数；以 `2r` 与den比较执行ties-even，最小半个subnormal及signed zero另行处理。

除法独立参考使用 `Fraction` 精确有理数舍入；LDLᵀ另用顺序Python/Fraction参考核对完整工作页，并与NumPy solve比较解差和残差。固定J按 `J0−<D,G>+<D,MD>/2` 比较，并对照上游保存的直接目标值。这些资格结果不构成编译器整体形式化证明，也不保证每个实数SPD矩阵均能通过浮点pivot检查。

### 外部入口与helper前提

最终除法ELF**仅导出** `hia_f64_positive_division_v1`；求解ELF**仅导出** `hia_ridge33_ldlt_v1`。驱动强制导出集合检查，编译器再次核验二进制defined exports。

`finite_positive_divide_rne`、`ldlt_numerator`、`triangular_numerator` 均实际使用borrowed read view，没有scalar C导出。除法helper依赖有效operand offsets、有限分子、严格正有限分母；它不是不可信输入的公开wire入口。Numerator helper还依赖固定维度、有效workspace和已构造因子。公开入口及求解过程在调用前建立这些条件。

Ridge输入10,624字节、scratch 10,568字节、输出1,912字节。输入只读，三个buffer须有效且不重叠。Schema、精确长度、输入有限性与对称性均在首次scratch写入前验证；所有算术完成且结果有限后才写输出。失败可保留scratch中间值，输出整页保持原值。调用者需检查完整返回状态和完成字段；不宣称进程崩溃时的原子提交或生产owner事务。

资格驱动保护输入为只读，并比较完整映射页及canary；默认RNE与非默认rounding+FTZ/DAZ初态交替测试MXCSR保留。只链接已有 `abort`、`memset`，没有宿主浮点求解器调用。

### 失败和成本

前三个除法attempt均为0次native调用，并保留原源码、HIA、错误与成本。第一版自动暴露scalar helper，被资格驱动拒绝；第二版显式scalar export含resource descriptor，被type gate拒绝；第三版空scalar export与borrowed-byte契约混用，被ABI gate拒绝。最终改用真实读取operand的borrowed helper，满足既有契约，未放宽gate。

成功除法资格记录CPU0.263764秒，synthetic Ridge资格CPU0.341393秒。六个实际native调用累计CPU8.514101毫秒、墙钟8.608785毫秒；包含来源核对、参考、NumPy比较及F32存取的比较阶段记录CPU0.143345秒、墙钟0.151236秒。失败及记录范围见 `ATTEMPT_COST_LEDGER.json`；未计时的Agent推导、编写、准备、环境恢复及上游训练不被记为零。这些不是端到端训练加速或NDU收益测量。

### 复现与范围

`source/` 是本轮源码；HIA、冻结协议及聚合结果同目录保存。私有完整证据另含ELF、Core/object、每次调用前后完整页、参考字节、真实M/G、父/候选模型、依赖归档和失败attempt。公开子集不含实际权重、M/G或原始页。

跨目录复现可先设置 `native_harness.SOURCE`、`native_harness.COMPILER`、`native_harness.QUALIFIER` 为保留row源码、固定compiler和原资格驱动路径，再调用 `qualify_division.main(new_output)` 或 `qualify_ridge.main(new_output)`；固定SHA检查仍生效，输出目录必须为新目录。实际六例使用已冻结 `ACTUAL_SIX_PROTOCOL.json` 和相应私有输入。

本轮关闭固定尺寸原生求解及真实冻结候选参数一致性这一具体缺口。参数身份验证和质量/采用门分别报告；没有把本轮计为额外模型质量实验，没有生产模型或线上交易修改，也未宣称全局NDU最优搜索或任意神经电路理解已完成。


### 8.1 HIA49×49：实际Q147两个端点

[完整资格、源码与实际记录](../../experiments/weight/hia_ridge49_20261221_bbec)。该内核在保留33核和52文件compiler字节的前提下，增加固定49×49、1 RHS求解。预先完成26/26合成资格和输入拒绝检查；实际协议与源码在读取六组真实M/RHS前冻结并发布。

实际raw/aligned各三个action系统共6/6通过。两个147参数向量与已冻结NumPy ridge候选的F32存储逐字相同，差异词数为0；最大scaled backward error为1.3167×10⁻¹⁷，相对保存NumPy方向的最大∞差约5.3764×10⁻¹⁴。此次没有新增Actor、DP、拟合或选择。

六次native CPU/wall共0.020462337/0.020486097秒；完整比较0.225362498/0.240839908秒，外层wall0.622269978秒。三个区间相互包含，不能相加；也不能用该比较耗时与另一方法的纯solve块构造端到端加速比。原生端点与宿主端点相同，而后者的策略质量失败，故换求解器不能修复这两个已知坏端点。

## 9. Agent规划与全局NDU的连接

Agent应输出可重放的权重程序及其检验条件。执行链为实际身份与计算图、表示/可达性诊断、目标与保护约束、参数构造、实际存储与forward、双law价值与费用、采用或恢复。HIA已承担数值构造、有限参数域求交、定点字节修改/逆修改及固定尺寸求解；上游表示采集、部分规划和完整研究owner仍有宿主组件。

### 固定终止排序与目标对齐

固定H48和Belief49的Q147问题中，STOP及两个提交分数不变。令最佳固定terminal为bar a，其分数为t。任意Q147策略若终止，只能选择bar a。因此受限动作集合为合法continuation加bar a；反向DP得V†，每个可实现策略满足Vπ≤V†≤V*。

真实受限continuation价值应按固定终止分数对齐：

\[
T^\dagger_\ell(s,a)=t(s)+Q^\dagger_\ell(s,a)-r_\ell(s,\bar a(s)).
\]

精确实现T†时，真实价值差与实际score差一致，原argmax实现受限最优。共享147参数、F32量化和F64实际执行能否实现该目标，需要分别验证。不同law的数值标签冲突不等于最优动作冲突；各状态存在共同最优动作也不等于一个共享线性头可实现。

本轮已执行的319状态train世界，两law均有V*=V†，根部V†−Vparent严格为2^-57，约6.94e−18。仍有33个状态存在局部Q147改善空间；196个deadline状态的Q147改善空间全为0，其中14个存在固定terminal排序损失。这个世界根部空间近乎耗尽，不能外推成其他176世界无可改善空间。

### 多law改进与双方完整路径成本

双方策略在每条law均proper时，定义δℓ(s,a)=rℓ(s,a)+Pℓ(s,a)V0,ℓ−V0,ℓ。若候选在全部状态选择对全部law均满足δ≥0的动作，则

\[
V_{\pi,\ell}-V_{0,\ell}=(I-P_{\pi,\ell})^{-1}\delta_{\pi,\ell}\ge0.
\]

根严格改善还要求候选占用分布访问正优势状态。只保证父策略proper不够；零奖励无限自循环可满足局部零优势却不能取得父终止奖励。原DAG有限期限满足双方proper条件。

完整净变化同时考虑双方在线费用及离线分摊：

\[
\Delta V^{net}=V_\pi-V_0-C_\pi^{online}+C_0^{online}-C_{offline}/K.
\]

相同结构也可能改变调用次数。双方每调用同价c时，差额为c(Nπ−N0)；只有c专指候选新增调用费用时才扣cNπ。原bridge根Nπ=7、毛收益0，因此该额外定价下为−7c。纯静态参数修改可能不增加在线调用，但仍需明确离线成本分摊。pricing、owner、generation、目标和归一化未绑定时保持Unpriced。

### 对类似REA子系统的具体要求

| 环节 | 当前可用内容 | 尚需补齐 |
|---|---|---|
| Inspect | 实际checkpoint字节、张量/LoRA支持、当前Actor、H48、mask与law | Laya原始输入和选项顺序干预后的encoder激活 |
| Diagnose | 参数自由度、同输入目标冲突、受限DP上界、根占用和反证控制 | 可跨模型泛化的自动电路定位 |
| Plan | 固定参数族、同目标ridge/Adam、保护合同与多law安全优势 | 对任意网络及全权重空间的全局最优规划 |
| Edit | HIA字节patch/逆patch、原生F64闭式求解、实际F32候选身份 | 更广算子/尺寸及生产工具集成 |
| Verify | 完整实际forward、双law精确价值、原保护/R4/box、完整成本分账 | 未曝光未来环境和生产NDU定价 |
| Recover | 隔离研究owner generation 0→1→2及父文件逐字恢复 | 生产持久owner与进程/主机故障恢复资格 |

### 9.1 F64研究owner：完整模型、证据准入与恢复已实际连接

[逐函数接线审计及来源绑定](../../experiments/weight/native_wsp_wiring_20261221_bbec/NATIVE_WSP_WIRING_REVIEW_ZH.md)覆盖40件源码身份。固定F32线性头的 `weight_guard` 已运行实际前向，并按strict gain/约束决定接受或自动逆向恢复；`weight_guard_journal` 已有同请求持久日志恢复实现。此次为源码审查，没有把其中SIGKILL测试源码当成本轮新执行。驻留worker也已有参数检查、激活干预、临时候选前向、参数恢复及研究候选封存。

另对已有Q147实际事务的24件保存输入作了独立字节回查：完整gzip第0/2代均为162,016B且逐字相同；196个F64 head words与各代gzip一致；仅flat coordinate56正向变化，Belief49 words始终不变；generation为0→1→2。CPU0.076922225秒、wall0.086115663秒，新增0 native/Actor/DP/fit。它确认隔离研究owner的真实回滚，不等于运行中生产Actor或在途请求已切回同一版本。

上述审计之后，本轮已完成一个受控本地Python研究owner，调用不变的HIA F64 patch/inverse ELF。owner内部读取安装时冻结科学证据，禁止请求自带accepted/callback/证据路径/profile/阈值；同一request的持久journal连接真实CommitPlan、完整模型版本、CAS和恢复。源码先以1e88f2a3发布。28/28冻结案例达到预期，47子进程中34正常退出、13按预定位置SIGKILL；28份完成native收据与3份未知调用意图分别保留，不声称内核恰好执行一次。

真实四个Q147拟合候选均为REJECTED_UNCHANGED、epoch0、零native；parent no-op仅保留而不洗掉原质量失败。四臂validation16的负状态I/L分别为541/533、543/535、864/854、832/822；原R4都通过、required-path失败数都为0，结构失败各16世界。UNPRICED继续保留。正向事务资格使用独立合成配置和已存在E6，仅验证机制，不能当作模型改进。

实际机制包括相同请求重放不重复forward、冲突payload拒绝、两个进程只能一个CAS发布、ABA陈旧epoch拒绝、旧lease在0→1→2始终读取完整parent，以及跨重启的epoch1 E6完整lease。10个恢复案例均回到同一162,016B完整parent、196个F64 head words和原Belief49；恢复后的epoch为2。13个故障点覆盖意图、native、rename与fsync，未知inverse在原PID/start_ticks仍活着时阻止恢复，终止后仅允许有界第二次尝试。已有inverse PLAN可直接复用，无再次forward/inverse。

整次子进程及被等待后代CPU67.729807秒、wall75.539337708秒，外层计量CPU另1.026020968秒；不能用28次短内核总wall1.596ms冒充完整事务成本。事后仅回读1,408个索引成员、28个active模型和168个存储副本，27个原输入摘要未变。报告脚本的首次路径别名错误另存，修正只重新读取保存文件，没有重跑资格。

这关闭了本地研究owner的可信安装证据、完整模型lease、同请求journal和进程恢复接线。生产worker读取lease、正式MCP路由、动态新候选的可信评价服务、NDU价格与摊销、优化器状态迁移仍未连接；受控文件系统下的安装证据不构成恶意同UID条件下的生产鉴权。SIGKILL资格也不等于物理断电验证。现有safetensors patch接受F32/F16/BF16，不能把F64 gzip伪装为该接口；`seal`仍只是研究候选封存。[全部案例与边界](../../experiments/weight/research_f64_owner_20261221_bbec/results/RESEARCH_F64_OWNER_QUALIFICATION_RESULTS_ZH.md)；[完整1,486成员归档](https://chatgpt.com/library?file_id=libfile_fde3_f-1b29dac5e6088191a833e07f60f22b01_8da960a3c0b48191a74898256d846263&account_id=personal)。

### 9.2 E6共同安全动作：实际空间与实现缺口

新增冻结后诊断直接用原始两law转移、已存E6精确价值和固定终止排序计算一步优势。原JSON binary64转成Fraction，再按原行概率和精确归一化，continuation费用保留在 `p*(V_child-fee)` 中。177世界、76,984状态的153,968个E6动作残差均精确为0；全部354图验证为有穷DAG。仅读取保存结果，0Actor、0拟合、0DP、0候选和owner写入。

| 原数据角色 | 有共同安全真替代的状态 | 有双law严格正替代的状态 | 有双严格替代的根 |
|---|---:|---:|---:|
| 16 fit世界 | 1,029 | 983 | 3 |
| 16 validation世界 | 1,273 | 1,253 | 4 |
| 145已曝光audit世界 | 11,794 | 11,547 | 43 |
| 全177世界 | 14,096 | 13,783 | 50 |

safe集合大小1/2/3分别有62,888/9,018/5,078状态。原493个双方oracle最优动作冲突状态中，172仍有共同安全替代、164有双严格替代。因此oracle冲突不足以排除共同改进。按已存E6正占用率筛选，每law只有344个到达状态有双严格替代；全域正优势数量不能当作根收益。

若一个可实现策略在所有状态选择两law共同非负优势动作，则在当前DAG、当前任务费用下，可用非负策略传播式推出相对E6的期望价值不降。严格根改进还需候选路径到达正优势状态。该条件未证明共享Q147的可实现性，也未补齐相对R3的地板；F32落盘、完整4×48 F64 GEMV、mask、first-max tie和原guard必须随后实测。期望优势条件不自动保障CVaR或非线性递归NDU。

唯一诊断完整CPU16.36357847秒、wall16.515222807秒，峰值RSS34,928KiB；source/protocol先以b2a4656d发布。2,087,998B的新诊断ZIP和中文报告均已保存Library，原1254输入正文由固定索引绑定此前177完整包。[实际诊断](../../experiments/weight/q147_e6_safe_actions_20261221_bbec/results/Q147_E6_A_SAFE_POSTFREEZE_RESULTS_ZH.md)与[共同安全编辑理论](../../experiments/weight/q147_e6_safe_actions_20261221_bbec/theory/Q147_E6_Common_Safe_Edit_Theory_ZH.md)分别保留实际结果及适用条件。

### 9.3 原生Q32 NDU路径内核：已实际通过

已把当前Rust的确定性有限路径数值式 `U[k]=clip(r[k]+RNE(d[k]*U[k+1]/2^32),L,H)` 实现在HIA整数机器码中。原NDU源码固定于private-ci `9880676a873b12a74d65e7af2f7e1736adb08b72`；到新main d02476c时相关NDU目录没有变化。HIA沿用52文件研究编译器，未改生产profile。乘法用32位分肢和最近偶数舍入，加法精确判有符号溢出再投影。

最终115/115原生用例通过：97合法路径共8500事件、18拒绝输入、33终点有序比较，全部输出原字与独立Fraction参考一致，完整输入/输出页、保护字节和MXCSR检查通过。ELF为21,960B，SHA `6ac682403e6ea0048a0c5e6cb0786f587ab60e7d8e8147a8c95a1dfe946b378e`。完整资格子进程CPU0.610445秒、wall0.671459273秒。此前0-call构建拒绝及1-call错误标准算例均完整保留；累计116次native，115次验证成功。

这补齐了一个可复用数值部件。它不解析原objective/episode来源，不产生原证据digest，不求随机FBSDE、条件期望、策略最优解或CVaR，也没有安装真实成本价格；0模型forward/fit/Hepta Neuron价值DP。固定事件和非负折扣给出非递减性，量化、投影和零折扣仍可消去严格增益。不能以该资格替代真实候选质量与UNPRICED状态。[实现、数学与全部失败](../../experiments/weight/hia_ndu_q32_path_20261221_bbec/RESULT_ZH.md)；[完整971成员归档](https://chatgpt.com/library?file_id=libfile_fde3_f-0ed52dba68748191b9e688a319f7b896_8da960a3c0b48191a74898256d846263&account_id=personal)。

### 9.4 四条失败拟合方向的实际存储几何

以E6为起点、四个既有F32候选为终点，固定分立F64减/乘/加后存F32的路径，α=0复用E6原字。新诊断完整使用原13,165个active有理约束、33,520个常量/trust谓词、完整196维半径与294条Fraction外盒条件。没有使用历史收紧RHS或inner box代替原门。

| 方向 | 实数线段原门上限 U_linear | 实际舍入路径可行点的必要外包 U_outer |
|---|---:|---:|
| raw ridge | 1.676835754e−11 | 1.763081445e−6 |
| raw Adam | 1.678182601e−11 | 1.753435098e−6 |
| aligned ridge | 1.745086056e−11 | 1.310472775e−6 |
| aligned Adam | 1.748551786e−11 | 1.309319761e−6 |

四个[0,U_linear]区间都证明实际全部147个存储字等于E6，故在这些区间试小步长只会得到原模型。完整舍入路径仍未排除不同可行端点；U_outer是必要条件，不能当作允许步长。理想首换字都在coordinate109，约3.23–3.54e−11，不能冒充实际双舍入阈值。连续门的最紧行比较a1与a2，而coordinate109属于a3，尤其不能跳过实际存储校验就宣称整方向不可行。

唯一几何运行CPU20.133204秒、wall20.260461464秒，3,848,607个缓存点积项，0新候选/Actor/fit/DP。四个理想全线段R4与全局舍入R4充分界都通过。后续有限首换字检查另行冻结，不会把已证明不变的U_linear/2、U_linear当成新模型。[完整结果](../../experiments/weight/q147_e6_alpha_geometry_20261221_bbec/results/README.zh.md)；[原输入与逐行结果归档](https://chatgpt.com/library?file_id=libfile_fde3_f-785c7cecc1d08191bcf520a246e38f39_8da960a3c0b48191a74898256d846263&account_id=personal)。

随后已完成预发布68d71cec绑定的唯一实际存储检查。四方向各定位前两个不同向量，八事件逐字去重仅有两个端点：第一个仅将coord109/action3 hidden11减少2⁻³⁶；第二个保留该变化，再将coord22/action1 hidden22减少2⁻³⁵。两者完整模型均162,928B，全部非Q与Belief49保持原E6身份。独立整数/Fraction参考逐级核对实际分立F64运算、F32存储以及每个直接前驱，没有将单次理想RN32当实际阈值。

E6控制和两个端点全部通过原46,686项、完整196维R4及294条Fraction外盒。全部事件α都越过连续U_linear；连续紧行在那里为负，但首端点只动action3，紧行的action1/action2参数仍逐字不变，第二端点也经完整原门实测通过。这提供了连续不可行位置舍入到可行新存储向量的实例，没有观察到实际射线先失败再恢复。

原门检查3次共39,495个active有理比较，完整运行CPU8.590126秒、wall8.671423772秒，496主查询/52,419坐标与16独立参考/2,352坐标分别计数。0Actor/head/fit/DP/真实PMF/Fresh64。四方向后续平台未搜索。随后已完成两份冻结端点的全域策略恒等筛查：原177世界/76,984状态E6 NOOP的full50与动作先全部逐字通过，再顺序检查两端点。输出分别变化76,983和153,965个F64字，但所有状态与所有root的动作变化均0。故在相同有限图、law、奖励与费用定义下，两个端点的V、calls、continuations、task_fees及occupancy严格继承E6，新增任务收益为0。这个结果不增加R3、风险或NDU采用身份。[全部事件、精确字与原门](../../experiments/weight/first_storage_changes_20261221_bbec/results/README.zh.md)；[87成员完整原件](https://chatgpt.com/library?file_id=libfile_fde3_f-5ffc43e08b448191a8eb7bd5e639dba9_8da960a3c0b48191a74898256d846263&account_id=personal)。

实际筛查按预提交2816d28f与根审一次执行，原完整4×48 F64 head及argmax各230,952行，CPU37.867078502秒、wall43.291214249秒，RSS312,228KiB，exit0；0完整Actor、0 DP、0拟合、0新候选。按策略恒等可剪掉两端点共708次law-policy DP，未测量其省时。独立回读23源、1444输入、2133输出，无损重建全部230,952行；CPU3.888931257秒、wall4.100872127秒，未再运行head。[实际结果、继承绑定和费用](../../experiments/weight/q147_policy_identity_screen_20261221_bbec/results/README.zh.md)；[完整3629成员原件](https://chatgpt.com/library?file_id=libfile_fde3_f-2795f79c21348191baf2458fbc342150_8da960a3c0b48191a74898256d846263&account_id=personal)。

### 9.5 均值与终端尾部的共同安全目标

新增推导把参考优势 δ≥0 与同一根阈值的终端 stop-loss 余量 D≥0 相交。有限DAG上，只要新策略在整个相关可达闭包逐状态使用交集中的动作，逆拓扑归纳同时给出任务期望不降和同阈值正部期望不增。以参考根的CVaR最小化阈值为固定z，可进一步保证指定根/law/α的CVaR不增；无需猜候选VaR。若阈值网格穷尽所有允许终端损失支持，分段仿射性可扩展到全部阈值。

关键条件已独立审阅：累计成本须进入评价状态，终端使用完整随机损失核；实际网络看不到的累计成本，不能被标签偷偷当作新观测。相同实际输入的上下文还须取安全动作交集。静态Q147只对合法1/2/3与原fixed-best-terminal构造目标；安全排序采用非负共同优势或集合内平移，保留原terminal分数。原R3失败、结构门和未知NDU定价继续保留。

仅检查文中五个固定有理数PMF的独立小实验已经完成：A处均值损失1→−1且条件CVaR₀.₉从100降至70，根均值也下降，但根CVaR从50升至70。固定根阈值z=0时，A的一步余量为−4，正确排除此动作。阈值最小化与独立上尾原子分割完全一致，CPU0.112536秒、wall0.116620495秒；0真实模型/PMF读取、0新权重/Actor/fit/实际任务DP。这个反例用于核对推导，不是Hepta实际效果实验。[完整证明、修订与独立核对](../../experiments/weight/q147_e6_safe_actions_20261221_bbec/theory/mean_tail_safe/Q147_Common_Mean_and_Tail_Safe_Actions_ZH.md)。

## 10. 真实Q147完整2×2：已执行、全部拒绝

[完整结果和全部13臂](../../experiments/weight/q147_restricted_joint_2x2_20261221_bbec/results/README.zh.md)已发布于提交 `7a283b88c1e8f035974d7906bce0cf32895d31fc`；执行前源码为 `c9d6e393a23fabfec7113e8857b0a6a95a6cb77a`。本轮真实执行177世界、76,984状态、双law，按原完整4×48 head运算顺序、mask和tie重新计算三基线，未用旧价值缓存作比较。

16个train世界拟合；16个validation世界准入/选择；选择冻结后审计145个历史曝光世界。全部177世界此前已曝光，原固定保护域还包含其中17个audit世界信息。它们不能称为新的盲测。本轮没有使用Fresh64调参或根据audit重新选择。

四个拟合臂为raw Q†/aligned T† × closed ridge/同J Adam1000，固定λ=0.001、η=1，bias也正则化。Adam是真实F64全batch反向传播，不是Tiny7中的缓存Gram梯度。两套目标各共享3个Gram/Cholesky；另有六个范数匹配随机负控，以及parent/R3/E6。各最终候选按F32落盘回读，四个拟合臂都改变全部147参数词。

| 拟合臂 | 实际F32后J | 全177平均ΔV independent / learned | 负root I / L | validation决定 |
|---|---:|---:|---:|---|
| raw ridge | 0.02816489499 | −0.0912366954 / −0.0981583487 | 91 / 93 | 拒绝 |
| raw Adam1000 | 0.02816726824 | −0.0900491227 / −0.0969352689 | 91 / 93 | 拒绝 |
| aligned ridge | 0.02988350085 | −0.1013334302 / −0.1090284149 | 106 / 106 | 拒绝 |
| aligned Adam1000 | 0.02988878406 | −0.1018390262 / −0.1097143237 | 106 / 106 | 拒绝 |

J只在同一target内比较。闭式解确实更低，但raw Adam的平均策略价值略好；aligned闭式略好于aligned Adam，两者仍全部退化。六个随机臂的双law平均变化全部为负，全部保留；不能把“比随机损坏小”记为能力提升。

四臂都通过完整196维旧中心R4球，却违反原46,686项保护、Fraction外盒、validation任意状态双law价值地板和结构谓词。raw各12坐标、aligned各17坐标越过外盒。required-path违规计数为0，不能把结构类别失败写成已发现每一种子检查都失败。选择器冻结parent，此后无重选；parent本身仍有原guard小幅失败，并且不是相对R3的全状态占优，no-op不清除旧缺陷。

### 10.1 失败机制和可达空间

在validation的五个继续动作类型切换世界中，四臂双law的实际价值全部下降；raw组分别贡献validation均值总下降的约71.0%/73.1%。aligned还把两个root从终止a4改为restricted oracle最优集合中的a1，却分别降低根价值0.06、0.07。Q†假设未来实现最优后继值，实际模型却执行自己修改后的后继策略，因此正确的root动作标签不足以保证整条路径改进。

保存训练Phi的精确方差分解表明，raw/aligned相同Phi目标冲突下界分别为3.7890×10⁻⁴/1.1530×10⁻⁴，几乎全部来自跨law数值标签差异。同law方差项仅约2.0351×10⁻³⁴/2.2627×10⁻³⁴；总下界也仅占相应ridge J的1.3453%/0.38585%。本次不能把失败主要归因为状态表示信息丢失。三套Phi数值rank均49，仍不证明共享头可以精确实现所有目标。

与数值标签冲突分开，493个world-state的两law restricted最优动作集合确实不相交。这排除了在这些状态上同时达到两个单law逐状态最优值，不排除共同安全改进。全177的平均单law上界V†−Vparent仍为0.1148552546/0.1096381376，显著不同于单319世界的2⁻⁵⁷根空间。上界忽略共享147参数可实现性和全部保护条件，不是已实现收益。

### 10.2 独立核验、成本与报告恢复

独立核对覆盖40个源码冻结文件、147个候选冻结文件、5,664个audit冻结文件、1,000,792行保存score的argmax，以及6,004,752项保存状态值配对；352张精确聚合与2×2表一致。机制投影另读已保存输出，新增0 fit/Actor/DP，未改变选择。

科学进程CPU340.057555秒、wall343.781365秒。原进程在完成fit、validation、audit和所选parent完整Actor绑定后，仅在汇总Fraction字符串时触发Python4,300十进制位限制，returncode=1和原失败文件保留。单独报告恢复复制5份输入、以有界50,000位调用未改的summarize，CPU3.516491578秒，0 fit/Actor/DP；恢复RESULT SHA为 `466c45fde485d0f7be024ca466619328ba028a356ca475c2edc4ba4180bea14f`。这不是一次无错误的原进程，也不是重跑科学实验。

四个拟合候选平均调用次数也全部增加。在相同非负每调用价格、非负离线摊销下，平均净效用进一步降低。费用价格和生产owner尚未注册，研究价值与实际交易NDU仍须分别报告。

### 10.3 最新已保存主线结果：全Q规划仍须同时过尾部风险门

本轮另行读取19:33 UTC保存的 `Hepta_WSP_Research_and_Implementation_20261221_0b80_ZH.md` v0，文件SHA为 `69682fcdda725fd9ac377574fc6b700179958043db282e2c9ec1ef5f1aef5c68`。下述为该研究线已完成的结果，本进程没有重复运行或将其计入本轮算力。

该线对完整241已曝光世界采用允许checkpoint和公开历史构造联合终点/continuation规划joint-C。平均根值相对E6在learned/independent上提高约0.123505/0.128018，independent仍有859个负状态，两个law各70根CVaR95恶化。另一次事先冻结的新64确认，均值提高约0.126905/0.126523，但independent出现两个负OOD根、300个负状态，CVaR各21根恶化。四种语义候选的完整质量门均拒绝。该方法使用完整有限图，不能写成原4324网络的静态权重补丁。

一个原PMF案例解释了均值与尾部的分离：答错概率从0.356966降到0.176315，累计任务费从0.05增到0.17；均值0.236068升至0.477370，CVaR95损失却从1.05升至1.17。最差5%均落于失败原子，降低错误频率没有抵消该尾部原子中的费用增加。该线对保存PMF的独立Fraction公式核对证明本例所有非零全回合混合概率仍使尾部恶化；这不等于排除权重插值或逐状态风险规划。[原始精确案例](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/f53bcaba29b65087c9fcf2f8fc4faba33a0ffd95/research/wsp_risk_control_planning_20261221_0b80)。

同一报告已实际完成正式v8标量选择器和隔离80B F32 safetensors的原生MCP patch/restore；可信server-side质量注册、F64整模型owner及生产原子采用仍未完成。本研究的F64 owner增强应复用这些已经存在的事务能力，补足证据身份、驻留epoch和强制质量绑定。[最新主线报告](https://chatgpt.com/library?file_id=libfile_fde3_f-d21db38cf018819199fc94770663c8b8_8da960a3c0b48191a74898256d846263&account_id=personal)。

## 11. 发布、保留与剩余问题

研究分支为 `research/wsp_execution_20261221_bbec`。新源码在fit前以495b37bf发布；原生求解为412ba314；完整Tiny7复跑结果及精确CSV字节为9fa1ee94。此前d1166d6、cfbc173、05a3b3f、9530426、1042b7d分别保存原生行、WSP复现、聚合、实际桥接及原始观察投影。

执行环境中断后已经恢复。完整新Tiny7私有包38,823,482B、582成员，CRC及文件SHA全部通过，完成评价后的版本；此前评价前45候选冻结也已保留。原源码与原逐行输出未恢复，独立复跑没有被标记成原件。新原生ridge证据包1,667,737B、759成员；实际桥接24,544,151B；原生行9,781,419B；区间聚合重跑2,408,004B；Pocket4实际审计2,620,101B，均已保存。

新增HIA49完整包为1,665,841B、560成员；177世界Q147完整恢复包为197,727,404B、8,096成员，所有成员CRC与SHA核对后已保存Library。Q147首次压缩在执行器失联时中断，181,025,866B不完整ZIP留存；恢复只重新打包既有内容，没有科学重跑。

此处原全状态/根/尾部不退化门是各研究协议的明确验收条件，不等同于用户NDU的通用定义。后续新目标需显式注册UtilityProfile、贡献轴、风险上限、价格与owner，不可把未知成本填零，也不回改旧失败。

尚缺的是当前Laya的独立新encoder干预结果与未来行情；跨世界质量和完整保护同时通过的新编辑；已实现研究F64 owner与生产worker驻留版本、NDU定价及正式工具注册的整合。已有固定F32线性头的guarded patch/失败自动恢复、代码slot CAS，以及本轮28案例通过的完整F64研究owner，应复用其实际能力。涵盖Agent、采集、失败及验证的可比较总成本仍须补齐。已知失败没有因no-op或数值实现通过而重新被认定合格。

自动审批曾拒绝直接更新默认main，后续持续发布到研究分支，没有绕过该拒绝。本轮未创建定时续研任务，也未把长计算作业当成主动研究时长；不声称已经连续完成20小时或全部原目标闭合。

