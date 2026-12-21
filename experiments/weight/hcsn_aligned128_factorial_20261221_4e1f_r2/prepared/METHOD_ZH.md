# Aligned HCSN 七组完整 128 格开发集因子研究（仅准备）

## 科学问题和固定范围

固定 raw 与已经训练并完成上层通道对齐的 teacher，按七组参数完整交换全部 2^7=128 个组合，定位单组增添、单组缺失不能揭示的多组共同适配。所有组合在任何新数值评价前固定，不按标签挑选组合。不修改此前官方测试的 14 臂名单，不读取已经曝光的官方测试。此项仅使用此前反复曝光的 1495 个开发样本，不是新 holdout，不形成生产准入。

teacher 有原训练成本。此项零新训练/梯度/RNG，不能把 teacher 的能力称为无上游训练所得。固定七组分区是本次参数干预的约定，不等于七个自然独立机制；bias、gain、links、initial 共同改变状态动力学，readout/offset 依赖其特征坐标。

## 完整参数与 arm 编码

原 HCSNQ001 文件 1526 B，198 B header 和166个F64参数。bit g 为1取 aligned teacher 原参数字，否则取 raw 原参数字。没有插值、拟合或新数值参数。

| bit | 组 | 参数半开区间 | 字数 |
|---|---|---|---:|
|0|input|[0,20)|20|
|1|cell bias|[20,28)|8|
|2|gain logits|[28,44)|16|
|3|links|[44,68)|24|
|4|initial|[68,76)|8|
|5|readout|[76,156)|80|
|6|offset|[156,166)|10|

完整 mask 0..127。body=mask&31；四个头为 body、body+32、body+64、body+96。全部128原件已由纯字节复制生成并记录 SHA；128个整文件身份互异。runtime 将再次逐组验证原词、真实 decode/encode 各128次，并输出全128个实际候选字节。不把赋值次数当成实际变化次数。

## 12 个已存 body 和 20 个新增 body

已存编号为 **0,1,2,4,8,15,16,23,27,29,30,31**。新增固定编号为 **3,5,6,7,9,10,11,12,13,14,17,18,19,20,21,22,24,25,26,28**。`CACHE_MAPPING.private.json` 每项绑定源模型、源缓存 SHA/槽、目标完整mask及806字节动态部分身份。`ARM_ROSTER.json` 完整列出128臂及对应body。

| body | 来源 | 原缓存槽 | 对应完整mask | 特征处理 |
|---:|---|---:|---:|---|
|0|原16格 raw|0|0|原8词|
|1|原16格 add_input|2|1|原8词|
|2|aligned10 add_cell_bias|0|2|原8词|
|4|aligned10 add_gain_logits|1|4|原8词|
|8|aligned10 add_links|2|8|原8词|
|15|aligned10 leave_initial|8|111|原8词|
|16|aligned10 add_initial|3|16|原8词|
|23|aligned10 leave_links|7|119|原8词|
|27|aligned10 leave_gain_logits|6|123|原8词|
|29|aligned10 leave_cell_bias|5|125|原8词|
|30|原16格 leave_input|9|126|上层2/3置换的8词重排|
|31|已合格 aligned teacher|0|127|原8词|

11项源模型全166词直接等于目标mask。body30则在完整166词置换后等于mask126，不只是比76个动态词。准备阶段已逐字核对这些关系、3缓存全部SHA/格式/label顺序、原输入一致；没有计算任何logit/指标、没有decode模型。

## body30 的精确特征重排论证与限制

固定 cell map 为 [0,1,2,3,4,5,7,6]，feature map 为 [0,1,3,2,4,5,7,6]。upper2/3互换保留所有 lower 权重/归约顺序。initial_state 每cell独立执行同一 sigmoid/deposit 运算；step 中每upper读取自己的旧状态、自己的参数以及按原 lower0..3 顺序的旧boundary。phase observations 的 active/age 累加只在本cell内部，law_step 的漂移、扩散、FIFO、reset、escape也逐cell独立。由逐tick归纳，每个被换upper执行同一确定浮点操作序列、只换输出位置；forward 的时间累加也是每upper单独同序累加。因此在同一原程序和数值语义下，8个feature字仅作置换。

这个论证覆盖 full166 source mapping 的 body30；没有把任意不同动态参数的缓存当成同一模型。此前 aligned teacher 已实际核验1495行11960特征词零差，提供同运行配置的旁证，但 **body30 全轨迹没有重跑**，也没有保存可作全轨迹回读的旧状态。不能把源代码归纳称为新全轨迹实测。

特征求和被重排会改变最终线性头的浮点累加顺序，因此**不宣称原未对齐logits逐字相等**。所有128头按原 Model::forward 的 offset→feature0..7 累加顺序重新计算。body30原头与重排后的头只用固定64eps×(1+|b|+Σ|h_j w_j|)经验误差门，first-index预测差异如有只作为诊断保留，不调整阈值；其他11缓存头要求logit逐字相同。任何缓存语义门失败都在20个新body前终止。

## 一次实际执行的计数与保存

通过缓存门后，仅20个新body各做1495次原完整80tick forward：**29,900 forward，2,392,000 law_step，19,136,000 cell更新**。另外12body复用17,940行特征。20个新body都使用其raw readout/offset的模型做原forward；新头计算的raw版本必须与该原返回logit逐字相同，共299,000词。

缓存语义门执行17,940行头计算；质量阶段128×1495=191,360行头计算；helper共209,300行。原fullforward内部另有29,900行头计算，因此全事件实际线性头计算239,200行。不能只报191,360而省略资格计算或嵌套原头。模型decode/encode各128次，不是128×1495次完整动态forward。

保存全部32body特征（body-major）、全部128逐行10 logits与first-index预测（sample-major、mask升序）、全128模型、分类数/CE/Brier/实际出现类macro recall/混淆矩阵/相对raw与完整teacher的逐对胜负变更。0/127是两个固定端点，既无按结果挑选，也不指定赢家。新body物理门沿用最大质量误差<1e−11、最小概率≥−2e−14及所有数值有限。负质量结果不触发丢弃，只有功能/资源失败终止。

成功固定输出：features 3,063,279 B；logits 15,310,319 B；predictions 192,879 B；原24B journal每forward前后记录，1,435,216 B；128×1526 B模型。发生异常保留所有前缀文件和完成/尝试计数。部分文件header声明计划总shape，只有 COMPLETE+精确extent才可当完整结果；不得补0或补跑。

后续 root 可另对保存 correct-count 表做明确后验的精确 Möbius /7组Shapley分析，本次 worker 不加入此分析、不选择子集、不把样本×arm或state当独立样本数，不画虚构CI。

## 环境、限额与发布门

建议使用原 desktop Rust1.95.0、原完全相同 hcsn_qvi.rs，复用原受限 owner/launcher/bounded_support。只准备，没有新远端启动、compile、forward或score。正式执行前必须 root release、完整源码/输入/运行时前后SHA、Library最终预包、create-only远端stage和实际四工具身份回读。

固定建议：一核 cgroup、1GiB MemoryMax，owner及其reaped children合计CPU≤90s（RLIMIT90/91及cgroup监控），compile wall60s、science wall90s、owner wall180s、unit190s、outer验收205s、h期限230s。继承CPU affinity；不强行绑CPU0。单文件16MiB，总拥有目录64MiB（含输入/源/编译物/日志/结果）；单stream日志1MiB；开始free≥1GiB，期间≥512MiB。任何失败不改名单/门/预算、不自动重试。
