# Retained readout 的数学合同

## 三种明确的对象

本次主策略来自实际 binary64 运算：对每个世界固定同一 H，先 contiguous(H[:,:48]) @ W_Q.T，再加 b_Q。仅替换动作 1、2、3 的 score；动作 0、4、5 的原保留 score 逐词不变。三臂使用相同运算和 batch shape。mask 内相等时选原始动作索引最小者。

另用 Fraction 计算 exact-real dot：q*_{s,a}=sum_{j=0}^{48}F(H_sj)F(theta_aj)。终端分数仍为 F(stored score)。它与观测 binary64 score 是不同对象，不把后者叫实数点积。

第三个对象是给定离散策略在固定 normalized 图下的 exact value。它由精确 Fraction Bellman 计算；并非又一次神经网络 forward。

不读取原 85 维输入，不重算表示、W1、tanh、Belief 或状态生成；这些门、原完整 numerical profile 和生产采用始终 NOT_RUN/false。即使 outside-Q 权重不变，也不能替代实际 full-forward/H 审计。

## 首 tie 与可检查的事后误差证书

对本次每个输出定义 e_a=|F(observed score_a)-q*_a|。这是精确事后差异，无须假定 BLAS reduction tree、FMA 或 FTZ 语义，但只能说明这一实际输出，不能保证未来运行。

若 exact-real 胜者为 a，竞争者 b 的 gap g=q*_a-q*_b：

- a<b 时，g>=e_a+e_b 足够，因为 observed gap>=0，a 在 tie 中先出现。
- a>b 时，必须 g>e_a+e_b，才能避免 tie 被 b 抢走。

证明就是 observed gap>=g-e_a-e_b。代码同时直接核观测 score 的 Fraction first argmax 与 NumPy argmax 相同。充分误差条件未过不意味着策略不同，实际 action-vector identity 独立报告。

没有可靠的运算树和舍入模式前提，因此不发布解析 IEEE/GEMV a priori 误差界。只发布每个实际输出的 exact posterior discrepancy 和其有限顺序证书。

主 Bellman 只评估观测 binary64 策略。若 entire exact-real action vector 与它相同，可按同策略定理复用其价值；否则 exact-real 策略价值为 NOT_EVALUATED，不增加 DP。

## 固定 law Bellman 及保持定理

每条 legal continuation row 使用 p_bar_e=F(raw p_e)/sum F(raw p)，fee 保留 F(stored fee)。raw row mass 不必逐字等于 1。源码验证有限 DAG、child>state、tick+1、非负 p/fee、正 row mass，并逐项重建原 normalized point graph 和摘要。

给定完整固定策略 pi：

- terminal: V(s)=F(stored reward(s,pi(s)))
- continuation: V(s)=sum_e p_bar_e*(V(child_e)-F(stored fee_e))

这仅是 fit53 terminal reward 减 fee 的加性期望特例。不是一般 Neural Differential Utility、非线性 utility/clipping、未知 law 或真实市场收益证明。

同策略保持：若两策略在世界的全部状态逐项相同，则每个固定 law 的 V 逐项相同。终端相同；逆拓扑归纳时相同子价值、p 和 fee 给出相同父价值。实现也核验相同 action vectors 的三臂对具有完全相同的价值向量。因此同策略只增大 margin 不会凭空增加这套有限图的收益。

四组是 2 world ×2 fixed law。每候选要求全部 2,008 个 V_candidate−V_A>=0，且本次 A replay policy 与原保留 A 相同。于是对这些图下任意预定初始状态分布、以及一次性选 law 的混合，价值差均非负，因为它是非负差的非负加权和。此保证不覆盖第三种 law、新状态或运行中按节点切 law。

根目标为四个 root delta 等权平均。strict improvement 还要求该平均>0；等于0的 plateau 不称提升。LP−PG 的四根差只作比较，不选候选、不反馈 optimizer。

风险摘要在每个 world 根先得到两个完整固定-law V，再取 min；绝不在 Bellman 每个节点重新取不同 law，所以不是 rectangular 鲁棒递推。CVaR、payoff distribution、raw-word DP、旧 float DP 和 occupancy 不执行。

## 预算与公平范围

仅 2×2×3=12 次 normalized Bellman traversal，6,024 次 state update；6 次最后层 matrix product，3,012 次逐态策略比较，9,036 个 exact Q dots。没有新训练、求解、参数修改、seed 或 new32 访问。

两个优化器原输入/目标/约束相同。LP 原进程的 JSON 失败保留；独立 continuation 从唯一 RAW/MARGINALS 验证并首次生成 checkpoint，不把 exit1 改成功。Phase2 绑定 continuation 的 source/protocol/request/旧 output-seal 和原 PG 的唯一 artifact，且 additional LP/PG 必须为0。新 certificate 和首次序列化耗时必须计入端到端成本。

all-state/root 目标在原 paired run 前已提出；最后接线在已知序列化失败后完成，不能倒写为原完整实现预注册。此 1,004 状态 cohort 已曝光，信息对称不等于新的无泄漏 holdout。原 A replay 若与保留策略不同仍输出所定义的比较，但有限旧 cohort gate 不通过。

## 固定依据

原合同：
https://github.com/TrillionniumFoundation/hepta-runtime/blob/6739845064fa5f7718ba3a45b039b1dc19ed22e9/examples/wsp32_snapshot_margin_validation/PROTOCOL_FROZEN.json

finite_value.py 本机只读核验 14270 B，SHA 4f889c30d1b09b3c33c30f3ba5d2d2bf0998fc03d8a233a658a89813bac9883c。LOCAL_SOURCE_BINDING 自报来源 d44203fde01204bad3f7db15653630e21a967f1a；本次核了本机字节，没额外远程核 Git 对象。只调用 validate_graph/outgoing/values(normalized)/vector_report/transitions；原四臂 compare、occupancy、calibration 不调用。旧模块资格不冒充 Phase2 已执行通过。
