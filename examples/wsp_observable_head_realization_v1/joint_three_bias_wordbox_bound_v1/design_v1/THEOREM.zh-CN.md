# 三个 Q bias 的 binary64 词盒：有限域联合上界与可审剪枝

## 1. 现在已有一个真实有限域界

本包没有运行新模型、矩阵乘法、DP、优化器、原生核或世界生成。它把既有完整证据用于一个更明确的联合优化问题，并给出可执行的精确词运算和非递归证书接口。三个 bias 共同变化，不再限制为三条坐标轴的并集；也不加入旧的 T5 外动作保持或全状态不下降等额外充分条件。当前冻结 fresh12 不发生变化。

固定旧 32 世界、每世界分别固定的两个 law、原合法动作、逐边 fee 及精确归一化转移，目标为 64 个根的等权 primary reward−fees 均值 J。原 head-free64 已证上界 U 约为 0.307590032460391469。该上界放宽所有观察和参数约束，因此对任意输出这些图内合法动作的共同三 bias 策略都成立；不依赖 hidden、BLAS 或本包未来的 pre-bias 捕获。

既有实际 AXIS1 已在同一目标通过完整 Actor 与五个冻结门。其唯一 READ bias 编辑实际增量为 −96541551871737311/9223372036854775808，绝对值小于 R=1/16，其余参数保持 A。因此它属于下述三维盒。实际 J 为约 0.191423864855176317，给风险可行下界 L。现有证据已经推出：

L ≤ max_{b∈D，原弱风险保护通过} J(b) ≤ U，

U−L 约为 0.116166167605215151。完整约分 Fraction 保留在 EXISTING_BOUND_LINK.json；这不是把小数当证明。它是 incumbent 尚可能改进量的上界，不证明该宽上界可由共同 bias 达到，也不是已知最优值与 AXIS1 的精确差值。

本次只读旧 RESULTS，逐字 SHA 验证后核对了两实验的 64 个 A 根 Fraction 完全相同，重组 AXIS1 的 64 根均值并核其已报告 ΔJ 和 12 个分组变化符号。没有重算风险分布或 Bellman；完整模型、风险原件和图身份的权威验证继承已完成的根审。A 根数值相同本身不是图身份证明，图/fee/law/source 的共同来源仍必须沿原不可变输入证据绑定。

## 2. 被优化的实际参数域

令原 A 的 b2[0:3] 三个有限 binary64 存储词为 bA。域 D 是每轴满足 |value(w_j)−value(bA_j)|≤1/16 的所有有限 binary64 词的笛卡尔积。只有这三个实际词可变；w1、w2、b1、b2[3]、representation、confusion、tables、校准和状态输入全部固定。实际序列化必须按目标词重建，而非先加一个实数 delta 再假定结果相同。

+0 和 −0 是两个不同词，均保留；在 first-index 数值比较中二者相等。NaN 和 ±∞ bias 不属于域。所有整数 key 以十进制字符串运输，不能经 JavaScript Number 或 JSON 浮点数。R=1/16 是实际值的闭盒，不是无半径约束的整轴或整个网络。

采用有序词 key：负数 key=bitwise_not(word)，非负数 key=word XOR 2^63。有限区间为 [0x0010000000000000,0xffefffffffffffff]。数值随 key 单调不降，−0/+0 相邻。以精确 Fraction 在此有限整数区间作 lower_bound/upper_bound 得到每个半径闭区间，自动包含应当保留的两种零。

二分只在整数 key 上进行：m=floor((lo+hi)/2)，左右为 [lo,m] 与 [m+1,hi]。两子域非空、互斥且并集恰为父域。不存在浮点 midpoint 丢失端点、无进展循环或漏掉 tie singleton 的问题。

## 3. 为什么必须捕获真实 t

原 NumpyPolicy.predict 的结构为：

out = w2 @ tanh(w1 @ features + b1) + b2

其中第二次 MatMult 的四个实际 binary64 结果记为 t；本任务只改变随后相加的前三个 bias。动作 1/2/3 的分数是该程序实际执行的加法结果，动作 0 为 STOP，动作 4/5 来自原第四输出的 sigmoid/终端计算。

绝不能用已存 q−b 猜 t。舍入后的加法不可逆：例如 RNE(1+2^-53)=1，而用该结果减去 2^-53 得到 1−2^-53，并不恢复原 pre-bias 1。这是数学反例，不是本包新数值实验。已有精确 H·θ 的理想线性分数或 A-score anchored 模型也不能替代实际 t。

本包默认的精确模型是“已捕获 t 的 RNE readout”：q_j(b)=RNE_binary64(t_j+b_j)，渐进下溢，禁止未建模的 FTZ/DAZ、扩展精度二次舍入或非 RNE 加法。原所有固定终端 score 使用捕获的实际返回词，不用理想 sigmoid 重算。需要先核整盒六个可变端点的加法均有限；失败时拒绝整个证明合同，不能悄悄删掉发生溢出的词。

源代码的无数据依赖说明 b2 不被上游读取；它不自动证明不同 JSON 重建、内存布局或 BLAS dispatch 会在所有候选上产生同一个 t。有限已知候选的逐词复验也只证明这些点。原 NumPy 全盒结论需要额外的固定执行实现前提或全盒数值外包；第 9 节将它与 captured-t 模型严格分开。

## 4. 每个状态的可能动作集合：严格 first-index 条件

对词盒 B 与某状态 s，分别求每个合法动作的分数下界 l_a 和上界 h_a。可变动作的端点是 RNE(t_j+b_lo/hi)，固定动作上下界为同一存储值。RNE 是实数序上的单调映射，故端点构成完整外包。分数可以为负，不取绝对值替换比较。

定义：
P_s(B) = {a legal : h_a>l_b 对每个 b<a；且 h_a≥l_b 对每个 b>a}。

这首先是任何实际 first-index winner 必须满足的条件：较早索引若与 a 相等就会赢，所以早索引竞争必须严格越过；较晚索引允许相等。

在本包精确 captured-t 的独立三 bias 模型里，该条件还是单状态的充分条件。若 a 为可变动作，将它的独占 bias 取该轴上端点，将其他可变动作取各自下端点；固定动作不变。所有比较同时成立，故 a 确实为 first-index winner。若 a 固定，将全部可变轴取下端点即可。这里用到“一种可变动作仅依赖一个不同的 bias 坐标”；不能把证明推广到共享同一参数的多个任意 affine score。

充分性仅是单状态。不同状态各自的端点见证可能互相冲突；不同 world 亦然。后面的 Bellman 上界有意放宽这些一致性限制，不把可能动作标签冒称共同权重候选。

全盒每状态 P 非空。收缩 B 使各状态 P 只会缩小。singleton 的 P 恰为唯一的 first-index 动作；若一个非 singleton 盒在全部状态的 P 也均为 singleton，整盒策略恒定，可以按策略直接关闭该盒，而无需枚举其中每个词。

## 5. 固定 law 的 Bellman 上界

对每条原 world-law DAG，先从原存储概率词 p_k 精确构造 P_k=p_k/Σp。继续动作即时奖励为 −ΣP_k fee_k；终端动作奖励为原 terminal_reward 词，STOP 为 0。每条边必须严格指向后继拓扑节点，所有原合法动作及零概率边都经过范围验证。这里不使用未经归一化的 raw law，也不把 legacy posterior−charges 风险对象代替 primary reward−fees。

对固定盒 B，定义逆序 recurrence：

U_s(B)=max_{a∈P_s(B)} [r_sa + Σ_k P_sak U_child(k)(B)]。

最后的全局上界是 U(B)=(1/64)Σ_world,law U_root(B)。这是各图已知 law、完整状态可独立择动作的 evaluator 放松。它不把 law 身份送入可部署模型。

证明：任一共同 bias b∈B 的真实动作 π_b(s)∈P_s(B)。从叶节点向根归纳；归一化 P 非负，若所有后继 V^b≤U，则
V^b_s = r_sπ + ΣP V^b_child ≤ r_sπ + ΣP U_child ≤ U_s。
不要求收益为正，也不要求初始分布覆盖所有状态。平均 64 个根得 J(b)≤U(B)。同一证明适用于风险可行参数的任意子集，故无需把 CVaR 写成普通 Bellman reward。

新的上界计算每盒最多 64 次明确计数的 oracle DP；它不是梯度、Q147 求解或模型前向。一个独立 verifier 不必再求第二次 DP：给定完成的 U 向量，逐条验证 U_s≥r_sa+ΣP U_child 对所有 P_s(B) 动作即可。若每状态还存在一个相等的最大项，则证明这是该放松问题的精确最优向量。纯不等式 supersolution 已足以安全剪枝。

证书必须绑定完整原图、全部状态顺序、mask、fee、raw 概率词、归一化约定、各盒 P、完整值向量和根权重。只填一个“upper=…”或几个摘要相等不构成上界证明。bound_certificate.py 将这些代数条件与文件/owner 身份适配分开；后者尚未执行或伪造。

## 6. 可行下界、剪枝与可审 gap

一个真实下界须来自域内同一个完整参数三元组，并以其唯一共同策略计算同一目标。对风险受约束问题，它还须通过已冻结的四组 primary mean、四组 lower-CVaR5%、四组 ES0 保护合同。evidence_complete 是来源门；严格 mean gain 是接受条件，不通过它改变比较对象。

先以允许无改动的弱保护集合定义非空可行域，A 是其中基准。优化后另检查 J>J_A。这样不会把“基准可行”误说成已经找到严格增益。当前 AXIS1 有真实严格增益和风险通过，可作为本有限旧域的实际 incumbent。对新 captured-t 模型借用其 lower，还必须先证明这个点的全部动作与已保留 actual Actor 动作相同；否则只能将它作为原 NumPy 域 lower，不能混进另一个模型。

若盒上界 U(B)≤已证可行 L，则该盒不可能改善 incumbent，可删去。未删除叶盒保持完整覆盖尚可能改善的域。二分时，两个孩子在新的 bound 未完成之前都继承父 upper；只在两孩子范围与来源都持久化后才提交 parent→children 的替换。任何中断可退回此前完整覆盖，而非把未计算的区域消失掉。

设 active frontier 为 F，所有已剪枝区域均证 U≤L，则
L ≤ J* ≤ max(L,max_{B∈F} U(B))。
右端减 L 是可审的剩余改进上界。预算耗尽必须输出这个非负 gap 及完整 frontier，不能把最后访问的盒、找到的最好点或三个单轴结果写成联合全局最优。

若 frontier 清空或全部 upper≤L，可证有限域最优值为 L。整数词域有限，因此不设实际预算时，完整枚举最终可到 singleton；但风险约束下还必须有每个待排 singleton/恒策略盒的风险可行或不可行证书。只有 primary upper 而没有风险证据时，不能宣称枚举自动给出了风险约束最优值。本版 API 只允许经 upper≤L 的剪枝，未实现风险不可行剪枝。

## 7. 失败与结束状态不混淆

- SOURCE_ONLY_UNEXECUTED：本包当前状态；没有真实 pre-bias 输入、数值资格、oracle 或 B&B 执行。
- ADMISSION_REJECTED：原件、全盒有限性、舍入环境或图范围不满足；没有可用的新盒结论，仍可保留原 head-free 全域界。
- CERTIFIED_GAP_BUDGET_STOP：已完成的树覆盖全部域，未完成节点使用父上界；报告 incumbent、全局 upper、gap、资源实际计数和完整 frontier。
- FINITE_DOMAIN_OPTIMUM_CERTIFIED：完整覆盖且 upper=lower；必须同时写 model_scope 和 feasibility_scope，不能省略 captured-t/原 Actor 或风险限定。
- FAILED_OR_INDETERMINATE：实际 child 未回收、证书不完整或持久化失败；不发布新最优性。保留旧来源、部分文件、实际调用上界，不用新 key 重跑同一未知作业。

checkpoint 必须保存全部树节点、精确 key、原始 Fraction、绑定身份和已完成 oracle 计数。以一次 create-only record 加独立完整 receipt 提交覆盖变化；不覆盖旧 checkpoint。内核函数不会替 host 实现这些持久化与权限条件。

本包 verifier 检查二分区间完全覆盖、无重复/循环/断开的节点、每个 bound 来源及 prune 关系。它只接受由完整代数复核产生的 checked_bounds；将外部 JSON 的 PASS 布尔直接填入该参数不满足接口合同。

## 8. 固定的首个有限预算接口

为使下一次研究可证伪，本版接口上限固定如下，但本包没有执行授权或已物化 request：

- 旧域 32 世界、64 固定 law 图，15,066 个独立状态输入、30,132 个 law-state；不加入新 seed/图/fresh12。
- 最多 31 次新的盒 upper batch，每 batch 最多 64 次 oracle DP；合计最多 1,984 次明确计数的新 DP、934,092 个 state update、3,514,594 个合法动作项、1,007,066 个原边项。实际可能动作过滤可使计数更低，不能抹掉已启动计数。
- 最多 31 次 integer split、63 个树节点、32 个 frontier 叶；新 bound 未完成的孩子继承父界。选择最大 upper 的 frontier，等 upper 时用固定 node-id 次序；最长整数 key 宽度作 split，等宽选较低轴。
- 初始 bound 可复用完整已审 head-free64 向量；复用不是新的 64 次 DP。新 incumbent 只使用预先绑定的 A/AXIS1 实际证据，并对新模型域做动作对齐；首个上界试验生成、编码、训练或执行新候选的预算为 0。
- 独立 verifier 最多复核上述 31×64 份完成证书，仅代入已存向量，不求第二次 DP；其费用单列。完整价值向量保持私有，公开根 upper/gap/计数/摘要。每件输出上限 16MiB、总输出 256MiB；超过时停止收紧并保留此前覆盖，不能丢证书后称成功。不得把完整尾分布扫描藏入“0 DP”。
- 拟单 CPU/1GiB，science270 秒、CPU240/241、alarm285、owner295+5、managed至少360；这是接口预设，最终平台准入须由根节点绑定。超时不更改盒、目标、候选、seed 或调用上限。

这些上限不是有限域全部枚举可完成的保证。参数词数量极大，预算结束仍有 gap 是合法且有信息量的结果。来源读数、t 捕获、纯资格、upper 生产、独立 verifier、任何未来 actual forward/风险必须分阶段单独计数，不合并冒充一次免费优化。

## 9. 从 captured-t 向原 NumPy Actor 的最小证明义务

存在三条诚实路线，不能用一个模型的 lower 与另一个模型的 upper 拼接：

1. **受控 readout 模型。** 固定捕获 t 与终端词，使用已资格的指定 RNE 实现。这里本包的单状态 possible-action 条件为充要，singleton 上界精确。它是明确的新受控执行语义，不声称原 NumPy 全程序已被证明等价。
2. **原 Actor 的执行不变性。** 对全部盒内词，证明非 bias buffer 的内容、形状/stride/dtype、对应 MatMult 实现与舍入路径不依赖 bias；加法为同一 IEEE RNE；固定 b2[3] 的终端/representation 数值不变。源码的数据依赖、binary/lib/profile pin、单线程和同一次 in-place bias 修改可以缩小义务，但单次捕获或原点全词对齐不能单独完成此全盒证明。
3. **原 Actor 的全盒区间外包。** 给每状态每个可变 score 和固定终端的全盒有效区间，覆盖 MatMult、bias 加法及实现变化。用相同早索引严格/晚索引弱条件计算外层 possible set；此时仅主张必要性，仍有 sound Bellman upper。若区间到 singleton 仍不收敛，不能承诺 finite enumeration 的零 gap；必须保留数值不确定性。

原点捕获最小一次操作应在原 MatMult 表达式的第二项结果处插入只读保存，不能替换计算为 exact H·θ、循环点积或 q−b。每状态保存 t4（实际 pre-bias）、out4、原六 scores、p/logit、mask、H49/representation 的已有摘要/必要对照和实际环境。原 A 完整返回必须与已存原件逐词一致，所有捕获行有固定状态顺序与来源哈希。t4 本体 15,066×4×8=482,112 B；本包没有运行这次捕获。

随后以 exact addition 对原 A/AXIS1 已存输出进行只读算术对照只验证这些点。若发生不一致，必须保留并拒绝相应 equivalence，不能改用 stored-score anchor、挑掉状态或重选候选。允许进一步建立保守全盒外包，但要明确新前提与更宽 upper。

## 10. 与一般 NDU、风险和真实泛化的边界

本证明是固定有限图、固定每轨迹 law、加性期望 reward−fees 的联合参数优化。law 可在不同 evaluator 中分别已知只作为上界放松；实际参数仍必须共同使用。它不是每步 adversary 切 law 的 rectangular robust Bellman，更不是一般非加性 Neural Differential Utility 或未知真实市场的全局最优。

CVaR5% 与 ES0 使用原 legacy posterior−charges 终端分布及先混 16 根的合同。primary Bellman upper 不证明这些风险门。当前真实 AXIS1 的风险证据使它可作旧域 lower；新可行性证书不得偷换为仅期望收益，也不得把新 joint 候选加入已冻结 fresh12。

参考三轴 2,938 regions 是三条线并集；本包域是三维词盒。二者相互提供已验证 incumbent，但线内最优不等于联合最优。已完成 old32 的上界/下界也不是新 holdout 结果。源码与证明形成一个可检查的下一步接口，没有声称 GPT 已自主发现最优电路或整个生产栈已 HIA 化。
