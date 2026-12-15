# 已保留 Belief 信息类与最后一步配对诊断

## 当前交付的范围

这是一次待执行的新诊断源。它只读取已完成 new32 实验的原 INPUTS/FORWARD 和公开所有者文件。当前准备阶段没有解码新32数组、运行模型、调用原 oracle、计算 DP、求解优化器或生成参数。所有32世界均已暴露，属于 development cohort。

诊断针对原 A，不能把对 A 的结构观察记作 B35、Q26 或新参数编辑的收益。输入生成者 world.py（SHA256 1845186a0a89185bea691f4d751f0cb0493ade7c020d5a8fdc355e27cfc17b46）确实保留 returned_belief、returned_logit、scores/actions，却只对完整 world 的 mass+bank 拼接字节保存 SHA。故 bank 行状态固定记为 BANK_ROWS_NOT_RETAINED。哈希不能恢复各行 bank[7]，learned posterior 也不自动等于该行 bank。不得因此补跑前向。

## 原源中的两种量

joint_deploy 的 non-GRU 路径先用 duration/drive 表、prior_distance 及成功完成观测更新 mass。horizons=(min(t+1,6),min(t+2,6),6)，每个 horizon 的三个阈值按(-.5,0,.5)排布，因此 bank[7]是该模型对 tick6、阈值0的预测统计量。其物理表可能是近似且带存储/浮点漂移；它不等同真实未知 law 的 posterior，不应先截断或归一化来伪造概率身份。

神经 Belief 是第四个输出 logit 的 sigmoid。共享 H 还读 public43，包括费用、剩余预算、broken/pending 等。在同一模型下，表递推不需要这些字段，网络仍可能响应它们。这个可表达的依赖不等于已经证明其错误；Q 的合法动作、成本确实需要这些信息，不能把这些字段从整个策略删掉。

原 joint_task 的 Oracle.belief/future_mass/posterior 只依赖 tick、成功观测的 due tick/符号及固定物理/观测 law。failure_probability 外生；REPAIR 改 sensor broken 和 charges，不是物理 hidden reset。这里的条件独立只适用于这套固定生成语义，不能推广到真实观测失败依赖 hidden state 的系统。未知固定 law 的混合 posterior 另需 law 后验；两个 oracle 列不能任选一列充作它。

## C_B 的明确构造

键包含固定 A canonical 身份、deadline6、tick、完整 duration/drive/reliability 六项序列、prior_distance，以及有序成功历史 (observation_tick, observation, reliability)。浮点值按完整 binary64 字节编码，保留 signed zero；整数保持类型。保留全部 reliability 是保守细分，未声称得到最大的等价类。

键不含 world/split/seed/law 名称，不含 teacher、reward、value、advantage，也不含 A 的输出。费用、budget、broken、pending、elapsed、read_delay 和 history.source_tick 不进入键。实际历史的 source/due/reliability 合法性仍用原 source-derived validator 检查；排除 source_tick 不表示忽略数据错误。未完成 pending 只表示未来可能取得的信息，不能提前填入成功历史。

这是 B 的信息诊断键，不是完整 Q 的 ObservableView，也不具有动作 mask 一致性的要求。不同 C_B 可有相同 H；相同 C_B 的输出也可能因实际有限算术上下文出现词差异。因此程序分别报告逐词一致、按原词解释成二进有理数后的值一致、精确值范围及其首个极值见证，不用 epsilon 把差异抹掉。

每类对 learned 与 independent teacher 分别报告；不在两 law 之间要求数值相等。neural probability 与 logit 分别统计，有限精度 sigmoid 饱和时 logit 不同而 probability 相同是可能的。类中某 law 的 teacher 精确恒定、neural 变化只称条件诊断结果，不直接命名某一个 nuisance 或某一神经元的因果缺陷。

## WAIT/REPAIR 的完整一跳分解

固定选取所有 tick5、WAIT1 与 REPAIR3 同时合法的原状态。包括原 A 零占用状态；不依据结果选择父节点。对每一固定 law，分别从原边取得非负 binary64 概率、child 和 stored fee。精确转换为 Fraction 后按原有限评价的定义将各行归一化，保留归一化前的原质量及其差异。浮点 mass_error 诊断不替代精确质量。

只检查原 child，不调用 successor 或枚举新状态。检查 tick6、budget、history/pending、elapsed/charges 原操作词以及 broken 的 REPAIR/failure 语义。completion 名称从已经保留的成功历史追加和 due pending 推导，不引入原文件没有保存的事件字段。

令每个 action 的 normalized 权重为 p_a,k，原 A 在 child 的合法 first-index 终端动作为 u_a,k。定义

    R_a = sum_k p_a,k * stored_terminal_reward(child_a,k, u_a,k)
    F_a = sum_k p_a,k * stored_fee_a,k
    Delta_Q = (R_REPAIR - R_WAIT) - (F_REPAIR - F_WAIT).

tick6 无合法 continuation，故这是一跳代数分解，不是新 DP。即使两 action 的 completion 权重不完全一致，这个各自边上的分解仍有效；不能把它改写成同一个 p 的因果配对。

只有正质量 completion 支持与精确 normalized 质量相同、child 的 C_B 相同且完整状态差异只在 charges/broken 时，才输出 PAIRED_COMMON_COMPLETION。此时逐对 reward/fee 差乘共同 p 的总和必须与上式逐项相等。零质量原边保留在私有证据，不把其浮点零推广为真实 CTMC 无支持。未通过配对条件的父节点保留 UNRESOLVED_COMMON_COMPLETION，禁止 epsilon 对齐、丢弃或换父节点。

原 A 在 tick6 只能按原 mask 从 STOP0、SUBMIT0=4、SUBMIT1=5 选择。p=.5 的原词平局先选 STOP，不能默认任意提交。即使 teacher 相等，neural p 也可能使配对子状态选择不同终端动作。因而不能提前删除 reward 差；只有记录的 reward 差为0且新增 stored fee 非负，才得到这对动作的 primary 不增结论。一般情况直接报告 Delta_Q 的精确符号。

费用采用原边 stored fee。它等于原浮点 child charges-parent charges 的词，未必等于两个词按精确有理数相减；差额 eta 单列。若以后做 terminal-charge 风险，不能再次减 stored fee，本轮不评价新分布、LPM 或 CVaR。

公开汇总是原父节点和正质量 branch 的未加占用权重计数/最大绝对差。不是64根 NDU 收益，不是新的政策或参数候选，也无显著性/泛化结论。所有原配对行保留私有证书。

## 与未来 B49 可修复性问题的分隔

未来可用另行绑定的 local H49 构造同类差分 D；bias 列恒为0。Db=0 是精确参考 affine logit 不变的必要充分条件。若 hidden48 列存在非零48阶有理 minor，则 rank48，故精确不变性只能让 hidden 系数全0、保留常数 bias。奇素数上的非零 determinant 可证明有理 minor 非零，因为 dyadic 分母在奇素数域可逆。

这不是当前程序的一部分。它需要独立 H 输入、固定成对规则、模数/预算及完整精确证书。模p为零不证明有理 rank<48；SVD 阈值也不是证书。满秩不排除量化/饱和后的 probability 相等或允许 epsilon 的不变性，不自动证明部署 NDU 不可修复。把 bank[7]接入 terminal score 属于新结构，不是旧 Q147/B49 支持内的参数编辑成功。

## 引用与信任边界

- 根合同：TrillionniumFoundation/hepta-runtime，commit33e737a1996219f1a822e214e1cddf2308ce0b6e，examples/wsp_observable_head_realization_v1/belief_invariance_contract_v1/THEOREM_AND_DIAGNOSTIC.zh-CN.md。
- 原部署/任务源：hepta-private-ci commit5669aa349fde9eb0b6692dbfaa55a1b9897f6e69；全部源 SHA 与 immutable blob 见 BELIEF_INFORMATION_CONTRACT.json。
- 原 actor 选择器是 run_compile.actual_policy_class，从已固定 joint_deploy AST 加载原 NumpyPolicy，而非 frozen reference 的另一套缩放 readout。
- 原 law_graph 写入 posterior、terminal_rewards、edges、probability_sum_error_max；本次不调用该函数。
- 原 whole ZIP/member SHA 与所有者来源由 INPUT_PINS 绑定。诊断对这些原记录做检查，不声称独立重新验证其生成时的原始 CTMC、BLAS 或真实环境。
