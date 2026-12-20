# 新 Fresh16 五臂模拟评价：执行前准备

**当前只准备，科学采样、Actor 和 DP 均未启动。** 本事件只评价五个已固定完整模型。原 Fresh16、凸 law 诊断、唯一动作不可达证明及并行三因素归因都属于其他事件；它们不能改变本批名单、目标或参数。

## 固定五臂与精度范围

| 臂 | 完整 gzip checkpoint SHA256 |
|---|---|
| parent | f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd |
| reference | b7a831c5cf7f0e76c0e4cbe87735ca7af134d35451d1aa9ebf9245cf94656870 |
| r3 | 90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff |
| accepted_lp | 326b49f09f9703e3d15744550abaa09258159da21b1cbb47934777b201d49588 |
| f32_q147 | 57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156 |

新点是新稳健内近似 LP 的唯一输出，经 Q147 RN-even F32 舍入后精确提升 F64，并非对旧点再次直接舍入。只读实字检查确认新旧两个 LP 各有147个 Q 字相对 R3 改变，彼此147字也全部不同；Belief49、上游与非 Q 内容均固定 R3。新点147个 Q 字都能精确表示为 F32。**预测仍使用原 NumPy F64 Actor，不宣称全模型 F32 执行或其他字的 F32 资格。**

新点严格资格终态 SHA c63b0baba60161009cb4cd472de1457b080036ceaa31657de9be8362e0846f05 绑定同一候选，并记录未读取旧 Fresh16 结果。旧 LP 原事件失败终态 d8d656ca… 和同一点独立验证成功终态 3fe8efae… 分开保留，前一失败绝不改写。本次不创建候选、拟合、训练或优化参数。

## 原分布、4096 排除集与索引

逐字保留13份原源和4份薄入口依赖。只提取 run_kaggle_holdout.py（SHA841aad7b…）原单提案 public 构造及 validate_public 两条 AST 语句，不执行旧 main、训练或批量生成入口。使用 joint_protocol.json 的原 train_domain/ood_domain、prior distances、六个 choice 调用、费用、失败概率与期限。

每域8个世界。唯一科学熵调用读取131072字节，两个域各4096个16字节 seed 槽，按 big-endian unsigned 解析并要求实际 PCG64。按槽顺序保留各域首8个不在冻结历史中的提案：历史命中拒绝，批内重复保留。绝不补第二份熵、结果后挑世界或失败后替换样本。

4096原账本从 Library 精确恢复：文本 SHA561e7a52…，镜像 SHA741e169f…。实际前4080条字节与旧账本完全相同；原33设计世界覆盖通过固定原回执及前缀中的33个语义签名哈希绑定。旧 Fresh16 的16个完整语义签名逐一核对后已追加。签名排除 id、packets、packet_sha256。只排除有证据的已知曝光，不声称跨所有会话绝对未用。

全局序号0..15用于文件次序；前8个IID、后8个OOD。两个域内 index 均为0..7。proposal slot 为各域0..4095，原 public id 使用 namespace/split/slot。三者在任何 Actor 前一次核验全部16个元数据。完成后的曝光集合为4096加实际唯一新签名，最多4112；批内重复按实际数量保留和报告。

## 固定评价与全部结果

全部16世界先保存，再按原规则枚举状态、按 tick 排序，使用原合法掩码和最小索引 argmax。建立5个原完整 Actor，另1个 parent 数值上下文用于 learned law。每世界建立原 learned/independent 两套 law，各模型各执行一次原 Fraction 精确 DP；原期望费用和终端奖励不改。

主要对比在熵前固定：

1. f32_q147 − accepted_lp：比较两个 Q 点。
2. f32_q147 − parent：整个历史修改链相对原模型。
3. f32_q147 − r3：同一 Belief/上游下的新 Q147 增量。

保留全部5臂相对 parent/reference 的对比，共12个有序对比，含2个自比较零控制。IID/OOD × learned/independent 四端点都报告8个世界的根值、差值均值、胜/平/负、最差和最好差值。全状态报告正/零/负数量、极值、等世界权重的状态均差、按状态加权的描述性均差和动作改变数。所有负值和零值保留。

单位是世界；状态、根子集、相关的两套 law 都不是额外独立样本。没有事后选择对比、置信区间或生产准入。此为新有限模拟世界，不是 Trader 未来真实窗口、交易收益或未知真实 law 保证。本批只评价五个预定候选，不能看结果后调参再继续称为独立验证。

## 调用与资源门

| 项目 | 固定值或硬上限 |
|---|---:|
| 科学熵 | 1次 / 131072字节 |
| 提案 / default_rng | 最多8192 |
| choice | 最多49152 |
| 世界 | 16 |
| 每世界 / 总状态 | 最多5461 / 87376 |
| Actor对象 | 5，另parent law上下文1 |
| Actor预测 | 最多436880 |
| Oracle / law graph | 各32 |
| 精确DP | 160 |
| DP状态更新 | 最多873760 |
| 已声明状态值对比 | 最多2097024，含零自比较 |
| 合计CPU门 | 600秒 |
| supervisor墙钟门 | 900秒 |
| owner等待门 | 930秒，含关闭余量 |
| worker地址空间 / RSS | 4 GiB / 2 GiB |
| 完整科学输出 | 256 MiB |
| 启动剩余空间 | 至少2 GiB |
| CPU / 数值库线程 | 2 / 1 |

使用独立 home 事件根，避免拥满 workspace。复用本轮先前实际 Colab unknown/fence 与 Kaggle HTTP_ERROR 的证据，明确不是新的云 readiness 检查；本次 isolated local executor 仍待 root 审阅放行。当前具名数值 profile 与原 R4 逐字相同：Python ELF、NumPy/SciPy/BLAS/libm/libc、PCG64/Generator/SeedSequence、舍入模式及 affinity；不声称完整 OS/硬件镜像。

owner、supervisor、worker 维持真实父进程和 parent-death guard，意图与输出 create-only。嵌套 child CPU 不能重复相加；owner自身最后写回执前采样明确标注，实际派发还应记录完整 launch→exit 外层成本。任何资源越界或科学失败使整事件不完整，不补跑。

## 冻结和唯一放行

12项人工字典/假 RNG 合同测试及2项新增审阅元数据绑定测试均通过；两次小型准备检查分别留存，原12项未重跑。没有真实采样、forward、DP，也没有重跑旧多项式资格。

源、输入、模型名单、4096覆盖、报告计划和数值 profile 先冻结并存 Library。root 审同一草案及全部 pin；最终协议仅允许更改 status、root_review_pin、execution_environment_selected_by_root、reviewed_draft_pin 四个批准字段。其余字段与被审草案必须一致。

最终协议与 root release 再完整保存 Library，另写 PRELAUNCH_SAVED.json 绑定最终协议及实际保存包，不制造 hash 环。全部执行标记须不存在，持久会话状态先记录唯一 key/派发意图，才允许一次 owner 调用。发生科学启动或 outcome unknown 后，不得换 key、重用准备包或重新采熵；完成或失败立即保存原输出与真实终态。

