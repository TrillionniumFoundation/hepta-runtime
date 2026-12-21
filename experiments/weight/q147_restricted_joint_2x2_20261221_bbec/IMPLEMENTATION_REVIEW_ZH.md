# Q147 正式实现独立审阅

日期：2026-12-21（America/New_York）。本文件承接 `INDEPENDENT_Q147_DESIGN_REVIEW_ZH.md`，保留设计阶段观察；这里只审阅正式分阶段实现及其资格证据。

## 状态

正在核对 staged source。尚未将草稿代码当作已冻结可执行版本；最终结论以本文件末尾绑定的 protocol/source/qualification 身份为准。独立审阅不改作者源码，不启动真实拟合。

## 已读代码的实质检查

### 数学与构造

- `mathematics.py` 的 restricted action 域保留全部合法 continuation 与最佳 fixed terminal；first-legal 使用严格 `>` 更新，保留最小下标 tie。
- gauge 在 Fraction 中先完成 `t+Q−reward`，`build_sets` 才一次转换为 F64；非法 action 行未纳入拟合。
- 每 action 对合法世界/状态及两 law 的权重与目标式一致。当前 train 的三个 action 均有 16 个合法世界。
- Ridge 与 true-head Adam 使用相同 theta0、phi、权重、lambda 和 bias penalty；Adam 的 weighted SSE 与显式正则没有额外平均除数或 weight decay。
- Raw/aligned 的 phi 与 weight 逐字检查相同；M 与 Cholesky 可跨目标复用，但 RHS 分目标计算。J 的存储前后重新计算使用实际参数差。
- 随机控制只在 Q147 中修改，PCG64 三固定 seed 的方向在 raw/aligned 之间共用，范数来自相应 ridge 实际存储差；后续量化误差不事后修正。

### 当前 epoch 与实际数值路径

- 原 NumpyPolicy 通过原 AST 定义加载，body 的 48 维 tanh 输出在同次实际调用中观察，避免独立重算 H。
- head 回放保持原 4×48 GEMV 后加 bias 的表达式；不使用三行批量 GEMM。父 head 回放与父完整 Actor 输出逐字比较。
- 全部 fixed 输出原词检查包含 0/4/5、Belief、logit、mass 和 bank。候选所有非 Q 字面字段与共同父模型一致。
- 原保存值不作为当前 epoch 的父值；评价使用当前动作和原 raw law，并以独立递归重求值核对原 DP。

### 原保护与分阶段选择

- 原 guard checker 使用 legacy parent196 计算完整 R4，另核原 Fraction outer box；没有把正则中心当作历史中心。
- 原 13,165 active、17,116 constant、16,404 B trust 与完整 norm 条件保留。fixed B 字节身份是复用常量/trust 行的前提。
- 当前 `select_candidate` 参数只接受 16 个 role=validation 的结果。它检查 validation 全状态双 law 值退化、当前实际结构/路径及原数学 guard；train 和145 audit没有作为函数输入。
- 只有四个 FITS 可选，按预定共同价值、实际 patch 范数和臂名排序；没有跨目标 J 排序，零收益正 patch 不会胜过原样父 no-op。
- 原 `Support.paths` 的旧三臂名称仅用于边身份适配；最终每个新臂的路径失败由其实际 actions 重查。适配本身不更改要求动作或正概率路径。

## 已反馈作者的实施细节

1. 早期 `fit_stage` 把共享 Gram/Cholesky 放入 raw ridge 的计时块，而 aligned 复用。需要在成本账本中拆出共有统计，并说明 standalone 方法也需要这项工作，避免把 warm/cache 归属误写成目标差异。
2. `paths` 和 root 统计使用索引0；入口应明确核验原 world.root 为0及 metadata/state extent，而不是只依赖历史命名。
3. 待入口检查 source 完整依赖闭包、每阶段数值 profile、候选与选择冻结、145 audit 进入顺序，以及失败保留。单独阅读 selector 正确不等于全流程已经防止提前读取 audit 值。

## 第二轮源码核对（最终冻结前）

共享统计成本问题已在新 `fit_stage.py` 中解决：`shared_ridge_statistics` 单独构造三个 M 与 Cholesky，raw/aligned 的 `closed_ridge` 只归属各自 RHS/solve；独立运行任一ridge目标臂必须承担该前置工作。新计数名称 `numpy_solves_on_cholesky_factors_49` 也准确反映实际 NumPy 调用，没有声称使用专用三角求解器。Adam实现本身不需要Gram；所有方法共同需要的H/标签与ridge专有统计需分别归属。

新 `prepare_statistics` 对原 Gram 显式对称化后再加 lambda，并保存 raw/canonical Gram 身份及反对称量。`quadratic_diagnostics` 同时重算直接行目标与规范化二次式，报告两条浮点路径差异，未声称逐字相等。该处理兼容原数学目标，实际价值评价仍以重载 F32 候选的原 Actor 动作为准。

`replay_stage.py` 对最终已选候选重跑完整原 Actor，要求 H48 与完整50输出逐字相等；若选择 parent，则复用此前各世界已经执行的完整 parent Actor，并明确新调用数为0。失败只记录失败，不更换赢家。完整177的结构/值下限结果与 selection 分离，报告保留“全177已曝光”“不声称新留出集或交易收益”“不准入生产”的边界。

`evaluate_stage.validation` 只读取 fit/validation 两组并在新145 audit前保存 selection；fit 的值只进入报告。固定原 guard 的 original49 历史信息包含17个 audit世界，这项历史交叉在 selection 中显式标记。`audit` 不调用 selector。其阶段链仍应显式校验 selection 所绑定的候选 freeze，以及最后入口统一校验的 source/profile 身份。

### 合成资格源码覆盖

已读 `qualify.py`，它只读取原 Actor 定义源码，构造独立合成模型和两状态 DAG，不读取真实 checkpoint/world。检查包括规范化 Gram 与求解残差、加权目标有限差分、真实 Adam backward、gauge 修正固定终止分数尺度、first-legal tie、独立递归/occupancy/调用次数、双law数值标签冲突与共同最优动作区别、原完整 Actor 与共享body head逐字一致、实际F32存储、validation全状态退化门与原guard门，以及 `min_l(mean_w ΔV)` 和 `mean_w(min_l ΔV)` 的反例区分。

这些是源码检查得到的覆盖范围；在作者运行资格并冻结源码、协议、输出前，本文件不将其标为“已运行通过”。没有把合成资格当作真实177世界收益证据。

### 必须保留的解释边界

原46,686条件继续使用历史固定 H/参数域合同；它们通过不自动说明当前 epoch 的实际浮点动作逐字不变。新代码另算当前 Actor 和原结构/路径条件，validation16参与准入，145只冻结后报告。这种分层是正确的，报告不得把原数学 guard 通过写成当前 original49 全部实际动作已被保护，直到对应实际回放已检查。

每世界、每law的 expected calls、continuations、task fees 与 root occupancy 都按原有限DAG精确求得，`calls−continuations=1` 和占用值重构均有断言。收益差必须扣除双方路径成本之差；同单次费用c时为 `ΔV−c(N候选−N父)`。尚未注册实际单位价格或离线分摊M，程序保留符号形式，不能从 CPU 秒直接推出经济净收益。

新增 `exact_alias_floor` 的公式为相同 phi 字节组内加权标签方差之和，是实际F64标签/权重所定义的数据项下界。它只约束共享确定性输出拟合数值标签；不同law数值目标不一致并不等于不存在共同最优动作，更不能单独证明Q147价值修复不可能。源码保留了这一区分。

## 第三轮：入口与已执行合成资格

已读取作者实际生成的 `SYNTHETIC_QUALIFICATION.json`：8类检查 PASS，真实 checkpoint/world 读取和真实拟合/价值调用数均为0。记录的整个进程CPU为5.088856655秒，资格函数墙钟为2.455512999秒；二者起点不同，不作速度比。它绑定9个本轮源码文件以及 Python 3.12.16、NumPy 2.3.5、Torch 2.5.1+cpu、单线程 BLAS/OpenMP 和相关二进制SHA。

先前实施反馈已闭合：`Assets.world` 明确核root=0和state/mask/manifest长度；selection绑定候选freeze、validation成本及全部开发期原始产物；audit进入前逐一核对这些字节；当前epoch另断言FE_TONEAREST；CPU/墙钟限制信号转换为异常以留存失败。完整入口每阶段前检查源闭包和root复核文件，并把当前数值profile与合成资格、真实fit初始profile逐项比较，阶段末再查一次。

源码的自动执行边界正确：`qualify`只做合成检查，`freeze`只保存源码身份，真实阶段要求另行明确的研究执行准入文件。root可依据本轮已有授权生成该执行文件，无需因此增加面向用户的权限询问。真实 fit 尚未由本独立审阅者启动。

最终正式协议、方法说明和SOURCE_FROZEN尚需完成最后身份核验；本节记录的合成资格结果不能代替那个最终绑定。

成本报告还需保留一项限制：目前完整stage/whole-call计时覆盖全部工作，但部分存储、IO和诊断没有逐臂子计时，应作为未分摊阶段余项报告。两个 `closed_ridge` / `same_J_true_head_Adam` 求解块能比较规定求解过程，不能单独证明完整端到端速度差；通用特征/标签、ridge统计、独立方法必要工作和实验专有审计开销应明确区分。这是报告边界，不阻止固定协议的科学执行。

## 最终执行前结论：可以按冻结协议运行

正式 `PROTOCOL_FROZEN.json`、`METHOD_FOR_REVIEW_ZH.md`、`SOURCE_FROZEN.json` 与8类合成资格现已齐备。我已独立核验40个冻结成员、共7,594,842字节；9个当前源码与资格记录逐字绑定一致；10个原Actor/值核/guard编译等源依赖与原资产receipt一致。该检查没有import本轮study模块，没有执行真实拟合或177世界评价。完整机器可读核验见 `IMPLEMENTATION_REVIEW_BINDINGS.json`。

| 文件 | 字节数 | SHA-256 |
|---|---:|---|
| SOURCE_FROZEN.json | 5,971 | 8d5993133de1b3cb04c64d59bea849613988e132724f0014d81f327c440185d9 |
| PROTOCOL_FROZEN.json | 15,917 | e12a075d83543d7c861c911949d9f9196cc649c6d1b5926bc1ee68fc35aa3be5 |
| METHOD_FOR_REVIEW_ZH.md | 8,170 | cb436b0cbc0a2340b57f3d4d6cade81fabdc2896009358ad86b29ad2901e6cda |
| SYNTHETIC_QUALIFICATION.json | 4,241 | 310eb3e0c8651f952b05cdd883c9ce8b52cac3ed1ed53597361d6d081ae565a9 |

协议的三个原模型、固定种子、lambda的F64词、Adam参数、177个唯一case及逐role有序ID/状态/合法行统计均与已审代码/资产一致。方法说明明确承认全部已曝光、历史17个audit世界保护交叉、当前epoch改变、正则中心与legacy域中心不同、F32实际差、跨target不以J排序、通用/专有/未分摊成本区分。没有发现要求修改冻结算法的剩余阻塞。

建议root据本轮既有授权，绑定上述source/protocol SHA与场所优先证据后执行固定阶段：fit16并冻结全部10新端点、validation16选择并冻结、145已曝光面板审计、选中模型完整Actor回放。保留全部失败，不静默重试或增加lambda/steps/seed；若真实执行发现异常，应保存该事件后另行说明，不能在此freeze下改代码。

这一放行结论只针对预定隔离研究事件的可执行性与比较设计。它不预判收益、完整原生部署、全局NDU最优性或生产准入；实际结果尚待独立核查。本审阅者会继续承担该结果核查，不启动另一轮拟合。
