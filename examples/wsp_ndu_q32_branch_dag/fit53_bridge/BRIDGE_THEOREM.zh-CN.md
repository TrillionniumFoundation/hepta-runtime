# fit53 固定 law 图到 Q32 分支内核：桥接定理与结构核查

状态：纯数学推导及已有源码/公开 JSON 审阅。新图解码、图生成、DP、模型、solver、编译、native 调用均为 0。本文不修改冻结内核、资格容差、旧结果或原有参数。

## 1. 真实图已能放入 1024 版内核

四份已完成的 WORLD 报告给出以下实际标量计数。每状态恒有 STOP、SUBMIT_0、SUBMIT_1 三个终止动作，因此总动作行数为 3n 加已报告的 continuation_rows；这只是 ABI 结构计算，不是重新枚举图。

| 图组 | n | 继续动作行 | 全部动作行 A | 边 E | ABI 输入 / 输出字节 |
|---|---:|---:|---:|---:|---:|
| IID / learned | 459 | 380 | 1757 | 512 | 79152 / 7368 |
| IID / independent | 459 | 380 | 1757 | 512 | 79152 / 7368 |
| OOD / learned | 545 | 396 | 2031 | 616 | 92336 / 8744 |

均满足 n≤1024、A≤4096、E≤8192。固定动作字典只有六项；原 outcomes 在无到期观测时返回一条边，到期时返回失败及两个二元观测分支，故每个继续动作至多三条边，远小于内核每动作 64 边限制。实际摘要和冻结加载器证明子节点严格靠后，且 tick 每次加一。deadline=6，所以任意状态至多再发生六次继续转移。不需要切块或人为边界价值。[S1–S4]

奖励不能未经变换直接塞入内核。它的物理上限是 1/4，而源终端收益允许 [-1,1]；已有 IID Q26 最大状态价值 1233318000999321/2251799813685248 已大于 1/4，在费用非负、概率归一化的图上意味着存在超过 1/4 的终端收益。必须明示统一价值单位缩放。[S1]

## 2. 先固定所计算的价值对象

对某个完整固定 law，保留图的 Bellman 行为：

\[
V_i^\pi=R_{i,\pi(i)}+\sum_e p_{i,\pi(i),e}(V_{j(e)}^\pi-f_{i,\pi(i),e}).
\]

STOP 的 R=0、边为空；两个提交动作的 R 为该 law 已存储的预期终端收益、边为空；继续动作 R=0。其 p 是保留的精确逐行归一化 point-law 概率，f 是原 binary64 费用词的精确 Fraction。模型预测的 Continuation Q 或 ±(2p_model−1) 只决定旧策略动作，不能替代环境奖励。[S2–S5]

每个 law 固定覆盖整条轨迹。不得把 learned 与 independent 的边逐状态拼接，不得用逐节点最坏 law 代替既定全局 law，也不得把两套 law 的最优动作各自写回同一套模型参数。

适配器只折叠原有逐边费用：

\[
b_{ia}=R_{ia}-\sum_e p_{iae}f_{iae}.
\]

于是同一个值严格等于 b+ΣpV。费用折叠使用原目标 p，不能偷偷换成量化后的 g/2^32；否则会多出一项费用变化。STOP 不再支付已发生费用，提交也不重复扣除累计 charges。

### 单一固定缩放

四个图、全部动作及固定/最大化模式统一用 s=1/4：

\[
\widetilde V=sV,\quad \widetilde b=sb.
\]

只改变内核价值单位，不改变模型权重、输出分数、策略或任务费用。缩放不得按候选表现调整；结果一律除以 s 恢复原单位。

准入时精确核每个终端 |R|≤1、每条费用 0≤f≤1/4。已有公开日程的名义单步最大费用为 IID 0.12625、OOD 0.24，留有余量，但本轮没有重读私有逐边费用，最终仍须通过原词门。此门成立时继续 b∈[-1/4,0]，所有 |sb|≤1/4，最近整数编码不会越过内核 raw 奖励上限 2^30。

## 3. Q32 量化须显式保持质量

令 S=2^32。继续行的精确目标概率 p_e≥0、Σp_e=1。使用一次固定的最大余数分配：

1. k_e=floor(Sp_e)，R=S−Σk_e。
2. 按 Sp_e−k_e 从大到小排列，平局用保留的原边序号。
3. 前 R 条边各加一，得到 g_e。

于是 Σg_e=S，每条误差绝对值小于 1/S，整行 L1 误差 δ≤3/S。不删除零词边，不合并重复后继，不改变边序；这些操作会改变 native 逐边舍入路径。终止动作仍无边。

奖励编码是 k^r=round_to_nearest_even(Ssb)，所以
\[
|\rho-sb|\le1/(2S),\qquad \rho=k^r/S.
\]

原 raw probability words 的质量不必恰为一。适配器必须先证明 snapshot 中 normalized_point_graph 确为各 raw 词除以其正总质量，随后编码该已声明的归一化对象。禁止把质量不足当成无费用的 STOP、丢弃为零值死亡分支，或把质量大于一直接写入内核。

原始 raw-word 最大质量偏差已保留：

| 图组 | 最大原始行质量偏差 |
|---|---|
| IID / learned | 1221/72057594037927936 |
| IID / independent | 69/72057594037927936 |
| OOD / learned | 3479/36028797018963968 |
| OOD / independent | 137/36028797018963968 |

这说明“raw 词”“归一化点图”“Q32 存储图”是三个分别有身份的对象。[S1]

## 4. 从 native 整数回执到原单位区间

### 4.1 同存储图误差

以下桥接定理以实现忠实于已证明的整数递推为条件。固定 image 身份、有限资格与 ABI 收据是实施证据，不能单独冒称编译器对所有输入的通用正确性证明。

令 W_i 为未来已绑定固定资格、且实现下述递推的内核返回的 raw 整数，Z_i 为相同 Q32 概率与奖励上的理想实数值。沿用已审的全局边数定理：

\[
|W_i-SZ_i|\le T_i/2\le E/2.
\]

T_i 是 i 以后所有动作行的剩余边数，包含被 mask 的行和零词边。该结论没有假定动作排序完全保持。

本适配另有六 tick、每继续动作最多三条边的源级条件。按剩余继续步数 h_i≤6 归纳，每步本地 product 误差至多 3/2 raw，概率质量为一，因此进一步有：

\[
|W_i-SZ_i|\le\kappa_i,\quad
\kappa_i=\min(T_i/2,3h_i/2)\le9.
\]

这是一项桥接推论，不把原内核登记的 2^-17 通用资格门追改为更严格的已执行门。本轮没有运行该门或重做资格。[K1][K2]

### 4.2 奖励与转移量化误差

源终端收益在 [-1,1]、每步费用≤1/4、至多六步，故每个固定策略和无限制合法动作最优值均满足 |V_i|≤M=5/2。该界对全部状态有效，不依赖其根占据率。

原目标和 Q32 存储 Bellman 算子相减；固定策略为单行动作集合，最大化模式用 max 的非扩张性。单步差至多奖励误差加 sMδ，再加子值误差的概率加权。终止行贡献一次奖励量化，任一路径最多 h 次继续，得到：

\[
\left|\frac{W_i}{sS}-V_i\right|
\le \frac{\kappa_i+(h_i+1)/2}{sS}+h_iM\delta.
\]

使用统一 h≤6、δ≤3/S、s=1/4、κ≤9：

\[
\boxed{\left|\frac{4W_i}{S}-V_i\right|\le\frac{95}{S}.}
\]

所以一个通过身份/ABI/内核资格的整数回执直接给出所有状态的有理区间：

\[
L_i=\frac{4W_i-95}{S},\qquad U_i=\frac{4W_i+95}{S}.
\]

此统一界约为 2.22e−8 原单位。它包含 native 舍入、奖励量化及概率量化；单独引用 E/2 会遗漏后两项。95/S 是源级最坏界，不是本轮测得的实际误差，也不包含真实环境模型误差。

上述证明同时适用于固定旧策略与每个固定 law 的无限制合法动作最大化。对最大化回执所选的整数行策略 π_W，W 也满足它自己的 rounded 固定策略递推，因此在原归一化图上：
\[
0\le V_i^*-V_i^{\pi_W}\le190/S.
\]
这只约束可按状态任意选行的 relaxed 策略，不证明 Hepta 权重能实现 π_W。

### 4.3 First-tie 与原策略

固定 A、Q26、B35、Q26+B35 时，读取已保留完整 forward 的动作数组；不从 native 值重新选它们。每个状态只 mask-in 该动作，但保留全部原合法行和边，以维持相同 framing 和可核计数。

最大化模式将原合法动作全部 mask-in，行按原动作 ID 0…5 排序。native first-row tie 因而对应这些量化行上的原 ID 顺序。但量化可能制造或消除理想图的平局，不能声称它与原理想最优动作或 F64 argmax 逐状态相同。上述区间与 relaxed regret 不需要此动作一致性。

## 5. 与 stored fee、raw words、旧 F64 和 NDU 的衔接

### 5.1 累计 charges

已有四臂核对：
\[
f_e=C_{j(e)}-C_i+\eta_e
\]
中的 C、f 均指存储词的精确值。IID 的 max |η|=3/288230376151711744，OOD 为零。由于归一化图有限终止，charges 沿路径望远镜相消。[S1][S3]

以“从当前状态开始的未来费用”为口径的 charge 效用为
\[
J_i^\pi=E[R_T-(C_T-C_i)]
       =V_i^\pi+E\sum\eta_e,
\]
因此其区间为 [L_i−h_iη_max,U_i+h_iη_max]。
若指标使用绝对总费用 E[R_T−C_T]，再整体减去当前 C_i；源根 C_0=0。既不能无条件删掉 η，也不能用某个候选的根占据去免除其他受保护状态的检查。

### 5.2 未归一化 raw words

设每行 raw 总质量 m，ε=max|m−1|，p=w/m。raw-word 递推不是概率占据，不能直接套用 terminal mass=1 或 charges 望远镜期望身份。一个不重新做值 DP 的通用误差上界是：

\[
D_h=(M+F_{\max})((1+\epsilon)^h-1),\quad
M=5/2,\;F_{\max}=1/4.
\]

证明：将原归一化值代入 raw 行，本地差≤ε(M+Fmax)，子误差传播质量≤1+ε，至多 h 层。故 raw exact 值落在 [L_i−D_h,U_i+D_h]。该式也适用于同一动作集合的 relaxed max；它没有把 raw 权重解释成新的概率 law。

### 5.3 旧 binary64 DP

四个固定臂的 WORLD 报告已有逐全状态的精确最大差字段：

- raw_word_vs_normalized_max_exact；
- original_binary64_vs_exact_raw_max_exact。

固定同一 arm/图/状态序/原运行身份时，可用两项保留最大差扩大 [L,U]，包住该次已记录的 F64 DP 输出，无须重算 F64 DP。该历史比较界不能转移给新的 relaxed policy、其他 profile 或新的权重。最大化模式不声称新 F64 执行证明。[S3]

### 5.4 真正的原始 NDU

上面的可认证对象是 fit53 当前有限任务的 frozen-law 效用特例。latent First-Passage/Reset、decoder、learned/independent CTMC 近似已经折入固定图；此适配不重做这些算子。独立 law 原源码本身声明是有限空间 CTMC，而非精确 Brownian 环境。[S5]

若要把区间提升为真实 NDU 区间，必须另外给出目标环境相对该固定有限图的奖励、费用、转移与状态覆盖误差证明，并将其统一误差 Δ_law 加到两端。目前没有这项证据，不能把 native 整数正确直接写成真实交易价值证明。

四个 law 分开最大化得到的是共同权重问题的放松上界：对任意能实现的共同 θ，V_l^{πθ}≤U_l^*，所以固定非负加权总目标的上界为 Σ_l w_l U_l^*。下界只能来自同一个已验证、可实现的共同策略，例如保留的 Q26；不能把四个 π_l^* 拼成一个已可行模型。已有跨 law 冲突也不会被数值内核消除。

## 6. 源码语义必须保留

| 项目 | 适配规则 |
|---|---|
| STOP | 动作 0，无边、即时奖励 0；不把舍弃质量重命名为 STOP |
| WAIT / READ / REPAIR | 动作 1/2/3，原边与原费用；每边 tick+1 |
| 提交双通道 | 动作 4/5，固定 target_tick=6 的 law 终端奖励；不能读模型估计当奖励 |
| READ | 观测在 completion/due boundary 发生，不能改成请求时刻 |
| REPAIR | 修复观测渠道 broken 状态；不是 latent 神经元 Reset |
| latent First-Passage / Reset | 已含于冻结 law 的概率；不新增回到早期 tick 的边 |
| 原状态集 | 保留 IID459、OOD545 全部状态，含根零占据状态 |
| source 保护 | 对全部原保护状态逐点比较；候选 occupancy 仅可作解释 |
| law | 每条轨迹固定一种；不作 rectangular 状态拼接 |
| 缩放 | 仅统一价值单位 s=1/4，不修改 head、score 或候选尺度 |

零误差容忍的非退化准入还存在一个实质限制：即便 true delta=0，两个有宽度区间也可能重叠。没有严格单侧界时应报 UNRESOLVED，不能把 95/S 当作允许负收益的门限。旧臂的精确缓存可单独证明已知相等，或使用严格的同策略后继闭包恒等证书；这不是新 native 零误差声明。

## 7. 结构与实施阻塞表

| 项目 | 当前结论 | 后续门 |
|---|---|---|
| n/A/E 容量 | 四图均满足；无需分块 | 对保留原图逐计数读回必须吻合 |
| 动作/边度数、拓扑、六步时域 | 原源与已完成摘要支持 | 原词解析再核，不重排图来通过 |
| 原单位奖励≤1/4 | 不成立，不能直塞 | 固定 s=1/4；每个原奖励/费用精确准入 |
| 概率质量 | 原 raw 不全为一 | 绑定既有 normalized 图；固定最大余数 Q32 |
| native 编译/资格 | 当前桥接不声称已通过 | 单独完成原1024版 build/78call资格并绑 image SHA |
| 实际 adapter 词与误差证书 | 尚未生成 | 根审具体源码/最终协议后唯一运行 |
| 旧四臂完整策略身份 | 已有缓存与 full-forward 链 | 只读原 actions/values；0新checkpoint/forward |
| 逐状态保护的零差边界 | 区间可不充分 | UNRESOLVED；不得放宽门或按 occupancy 删状态 |
| 同一权重跨 law 可实现性 | 四个独立 max 不证明 | 本阶段只上界，不安装新的行策略 |
| 真实 law / 一般 NDU | 无新增环境误差证书 | 单列 Δ_law；当前不作真实收益主张 |

后续固定计划见 ADAPTER_PLAN_DRAFT.json：四图 × 四个已保留策略加一个 relaxed-max，共最多20次 native。只读取保留 GRAPH/VALUES/公开回执，不读 checkpoint、H、scores NPZ，不重新做 Fraction/F64 DP、占据或模型前向。该计划尚不允许执行，也不增设运输框架。

## 证据

- [S1] Runtime b1c0d7465aafdfbd703511a4a3ac5396744a89b8，examples/wsp_q26_b35_four_arm_validation/evidence/v4_actual/evidence/WORLD_{0,1}_{learned,independent}.json；四个逐文件身份见 STRUCTURE_SUMMARY.json。
- [S2] Runtime a582e14c19c6e4def93d2705e9318ed5d5b7fdad，examples/wsp_belief_policy_cells/fixed_q26_affine_ray/input_graphs.py、input_binding.py、finite_objective.py、PROTOCOL_FROZEN.json。仅审源，没有调用加载器。
- [S3] Runtime c29d01e247cd0574f51d4f37eb75700bc816420a，examples/wsp_q26_b35_four_arm_validation/finite_value.py，SHA 4f889c30d1b09b3c33c30f3ba5d2d2bf0998fc03d8a233a658a89813bac9883c。
- [S4] Runtime 0bfce6fa40371d28adb6ab98288328a9e6ce95ff，fresh_law_audit/run_audit.py SHA a6f4fb24c706c989ae716a95a619b032b7bb3f08840dd41cea48492fe0012821；FRESH_SCHEDULES.json SHA 693884325fe31018df8b78816dbecb757a0bd3ab20481ccb646b5d87f991e5de。
- [S5] hepta-private-ci 5669aa349fde9eb0b6692dbfaa55a1b9897f6e69，tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_task.py、joint_law.py、run_head_edit.py；对应 SHA 51139ba57004f2a5d69381af2f781b3717404318f122d8b6bec8416004efffa5、2e7f19a2534567e31370eea24dec096a309e4db4aa42770efbf544bed84bcf65、fe0681ef732b660db0b195bda21cf9ab40b0d6cd8b7fe0c69ade7b9e67198b6f。
- [K1] 1024版 SOURCE_PROTOCOL SHA c39c33ca21440f7cd611bd90efcbe3561831a04aec138ab167470a139168b9b2；api.py SHA 3d3a8cf1992a6e72c2b4dcdc9cab31d19a21783e70cde97806c04038436c99e5。
- [K2] tightened same-stored-graph theorem blob 53460dc968f8e6f0002789b6f6df069a2d6db3d0，SHA 7ac77eeec1e95f56be444bf4ebb14da2080d0012d21c86154272914250e2fc17。

这些结论来自源级证明与保留的标量摘要，不是本轮新执行结果。AST v1 的资源字段拒绝史、ELF 16 MiB 上限缺陷及 v2 的实际 AST 回执分别保留。本桥接没有重新导入、编译或执行这些源，也不改变这些历史记录。
