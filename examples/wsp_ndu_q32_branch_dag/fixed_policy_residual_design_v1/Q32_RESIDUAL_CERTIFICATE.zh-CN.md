# Q32 固定策略值：残差、量化与单类标签变更

状态：数学与固定源码审阅。0私有图/模型数组读取，0 H/provider、native、DP、solver、forward、编译、候选或ref更新。192与66调用均待单独冻结；不改旧核、适配器、资格或结果。

## 1. 根残差定理成立，但H须包含终止回报状态

令K=2^32，S为统一原单位缩放因子，u=V/S；V是原normalized point law的保留exact fixed-policy value。packet奖励b_q=R/K，系数q_e=g_e/K，逐行残差
\[
\delta_i=b_{q,i}+\sum_e q_eu_{j(e)}-u_i.
\]
固定策略矩阵Q严格上三角、非负、行和≤1。量化packet的理想实数值z满足z=b_q+Qz，故
\[
z-u=N_Q\delta,\quad N_Q=(I-Q)^{-1}=I+Q+\cdots+Q^{n-1}.
\]
最长路径含H个状态时，N_Q每行质量≤H，因此
\[
\|z-u\|_\infty\le H\|\delta\|_\infty.
\]
H数当前状态和最后零边回报状态。只数边会漏终端奖励量化：单终端图边数0，但δ可以非零。tick0..6且每边tick+1给H≤7、continuation最多6步。这里必须是逐边验证的DAG层；若First-Passage/Reset会重置物理tick，不能直接使用6−tick，须另证严格递减rank或退回一般n界。

旧核对同一packet的整数输出W只保证
\[
\|W/K-z\|_\infty\le2^{-17}=1/131072.
\]
总界为
\[
\boxed{\|SW/K-V\|_\infty
 \le S(H\|\delta\|_\infty+2^{-17}).}
\]
第一项是输入映射/量化证书，第二项才是旧kernel rounding bound。两者不可混称。

## 2. 固定策略和ABI

API n≤1024、总动作≤4096、总边≤8192、每状态≤16动作、每动作≤64边；reward_raw绝对值≤2^30，edge weight为0..K整数，行质量≤K。所有masked行、不可达状态也验证。Python bool不能替代要求的int。

目标镜像SHA318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5，entry wspndu_q32dag_f10。恢复和78-call资格来自根/peer既有证据；本件未重读ELF/转录，未来仍须绑定其实际身份。

A/LP/PG×32×2=192次固定policy评估。每个(world,arm)动作来自冻结实际完整forward和原first-legal first-tie；两个law用同一动作向量，不准从teacher V或native argmax重选。law整条轨迹固定。

最小API复用：保留原合法行顺序，每状态恰一行legal=1；其他行0。所有源状态沿旧adapter编码为native nonterminal、reserved terminal word=0。STOP/submit是零边动作，reward来自stored terminal_rewards。输出choice是全局flattened row，须映射回0..5并核冻结动作。若改用native terminal flag，choice=NO_ACTION，不能混同源STOP。恰一合法行消除了本轮理想argmax问题，但不替代原NN的F64策略证据。

## 3. 费用、floor和固定S=16

原raw概率先取F64存储词的Fraction，再精确归一化P_e=w_e/Σw。continuation
\[
V_i=\sum_eP_e(V_j-fee_e),\quad b_i=-\sum_eP_e fee_e.
\]
终止行b_i是stored terminal reward。STOP0不再减累计charges；submit不从posterior重算理想均值。fee必须是stored fee，不把charges差的eta抹掉。

新量化
\[
g_e=\lfloor KP_e\rfloor,\quad q_e=g_e/K,\quad R_i=RN_{even}(Kb_i/S).
\]
全部用Fraction/整数，保留重复child、零权边、原边序。q≤P、Σq≤1；缺失质量进未来值0的隐式0⊥。即时b仍用原P折费，不按q重折，不补terminal回报或免费reset。

旧weights()是largest remainder且质量恰1，部分q>P；不能原封调用却宣称floor。通用δ定理仍适用任一有效substochastic q，但第6节的occupancy支配专需q≤P。

最新66提案固定S=16：所有masked/unmasked原合法行先核|b|≤4，再核RN后|R|≤2^30。失败就拒绝，不clamp、不自动换S或按arm/收益调尺度。缩回原单位也用Fraction。负值与负半格均按ties-even。

非空normalized行有
\[
\mu=1-\sum q=(K-\sum\lfloor KP\rfloor)/K\le(m-1)/K.
\]
分子为整数且小于m。零边终止不是“量化丢失了1概率”，应单独处理。floor不意味着低估价值：q<p乘负V会提高该项。

## 4. 原值身份与残差门

逐(world,law,arm)绑定完整状态顺序、mask、raw图四键、父本/候选、实际forward/action SHA及全部normalized V字符串/vector SHA。A来自旧32原档，LP/PG来自本次固定候选原档；不用旧1004、另一law或root标量替代。

在保留V上检查
\[
b_i+\sum_eP_eV_j-V_i=0.
\]
严格前向DAG上全行零残差唯一确定V，无需倒序重求V；这些单行算术必须计数。使用保留root occupancy时另核
\[
d_P(i)-1[i=0]-\sum_{k,e:j(e)=i}d_P(k)P_e=0.
\]
传递保留d_P(k)，不是求新d。每个arm用自己的d，不能把A的d用于LP/PG。66方案缺候选V/d时采用第7节，不伪造输入。

δ还可交叉核对为
\[
\delta_i=e_{r,i}+\sum_e(q_e-P_e)u_j,\quad
e_{r,i}=R_i/K-b_i/S.
\]
要求原Bellman残差0。边质量损失乘实际保留u，不能忽略负值或拿旧kernel界代替。

## 5. 更紧的全状态证书：只做有限层统计，不新增价值DP

每层t定义
\[
l_t=\min(0,\min_{tick(i)=t}\delta_i),\quad
r_t=\max(0,\max_{tick(i)=t}\delta_i).
\]
Q路径每tick至多访问一次，subprobability质量≤1，因此
\[
L_i=\delta_i+\sum_{t>tick(i)}l_t
\le z_i-u_i\le
U_i=\delta_i+\sum_{t>tick(i)}r_t.
\]
缺失质量和提前停止要求min/max包含0；否则会错误强迫后续正残差必发生。若选中行无正权边，直接L_i=U_i=δ_i。仅需单行δ和七层后缀统计，不重算V。

原生每个乘积的物理误差≤1/(2K)。g=0或K时恰为整数，误差0。令m_i°是选中行中0<g<K的边数（重复边分别计），ν_i=m_i°/(2K)。整数加法在旧核范围内精确，奖励R已存整数，不再计奖励转换误差。可用
\[
\kappa_i\le\min\left(
2^{-17},\,
\frac{\sum_{j\ge i}m_j^\circ}{2K},\,
\nu_i+\sum_{t>tick(i)}\max_{tick(j)=t}\nu_j
\right).
\]
无正权边时κ_i=0。第二项是固定策略的边数后缀界；第三项用已验证tick，不需新递推。它们是额外源级数学证书，不回写旧资格称曾执行更紧测试。保守统一tick界为6·64/(2K)=192/K，比按1024状态给的2^-17紧。

由此原单位的可靠区间为
\[
V_i\in\left[
S(W_i/K-U_i-\kappa_i),\
S(W_i/K-L_i+\kappa_i)
\right].
\]
所有变量都是精确有理数。已保留exact V应逐态落在区间内；越界就是证据/编码/内核失败，不调参重跑。若改用反向E_i=|δ_i|+ΣqE_j传播可以更紧，但它是新增误差递推，必须另计，不能称0 DP；本最小路线不要求它。

## 6. 可选根证书：复用原occupancy，不求量化occupancy

仅floor满足0≤Q≤P，于是有限非负逆矩阵N_Q≤N_P；量化root occupancy d_Q≤原d_P。故
\[
\sum_i d_P(i)\min(\delta_i,0)
\le (z-u)_0\le
\sum_i d_P(i)\max(\delta_i,0).
\]
原生根舍入还可用κ_0≤Σ_i d_P(i)ν_i，与第5节界取交。不能直接把Σd_Pδ当精确误差，因为精确表达用d_Q。

进一步，令B_j≥|(z-u)_j|来自第5节，不需求新值。resolvent恒等式给
\[
N_P-N_Q=N_P(P-Q)N_Q.
\]
因此以c=Σd_Pδ为中心，
\[
|(z-u)_0-c|
\le R_0:=\sum_i d_P(i)\sum_e(P_e-q_e)B_{j(e)}.
\]
这个二阶校正使用已保留d_P、δ和行差；只作加乘求和。可与前述根上下界相交，若交集空必须失败。它不适用于旧largest-remainder的q可能大于P，也不适用于借错arm的occupancy。

## 7. 缺候选V时：固定S=16的保守显式包络

66提案中候选只改变一个antichain类别，完整候选V尚未保存。仍可在不求候选V的情况下给统一误差界。假设每个原合法动作折叠奖励及零边reward满足|b|/S≤1/4，tick0..6且每边+1，原continuation P normalized，m≤M=64，floor保留边。

若还可continuation h步，则对任意固定策略
\[
|V_i/S|\le(h+1)/4.
\]
输入量化误差E_h满足
\[
E_0\le1/(2K),\quad
E_h\le1/(2K)+E_{h-1}+(M-1)h/(4K).
\]
所以
\[
E_h\le\frac{h+1}{2K}+
\frac{(M-1)h(h+1)}{8K}.
\]
原生舍入≤Mh/(2K)。合并得到原单位半径
\[
\boxed{B_h(S,M)=S\left[
\frac{h+1}{2K}+
\frac{(M-1)h(h+1)}{8K}+
\frac{Mh}{2K}\right].}
\]
h=6、M=64、S=16时，
\[
B_6=\frac{8420}{K}
=\frac{2105}{2^{30}}.
\]
这里纯代数常数不是新数值实验；没有对真实输入计算任何E或δ。零边选中行直接用奖励量化界S/(2K)，native舍入0；若奖励恰可表示，半径进一步为0。

该包络不借用旧95/K。它仅要求已声明的h、M、原scaled reward域，不要求每边fee≤1/4或每行≤3边。它覆盖候选原normalized fixed-policy value，即使候选V未知。实际仍须在任何native调用之前核所有私有行、奖励域、floor和完整packet。单看公开结构计数不够。

## 8. 66调用可行路线与整数单调保持定理

最新提案是64个A图，加仅在一个世界两个law中改变标签的2图，共66次。其余62个候选图只有在原policy/action向量、源P/b、编码映射和最终packet均与A一致时复用A回执；须明记62次结果复用，不能算128次native。候选只是冻结标签程序，不是新Q权重模型。

若保留全合法行，则两改变packet应仅翻转该状态两行的legal word；reward、coefficient、edge、顺序、其他mask、header全不变。逐字支持检查防止“只改标签”的叙述与真实packet不符。所有source states仍保留，不按candidate occupancy筛选。

令W_A为基线整数输出。对antichain中每个被改状态i，原动作a、新动作b，使用已存W_A的child词做唯一局部算术：
\[
D_i^{int}=R_{ib}+\sum_{e\in b}RN_{even}(g_eW_{A,j}/K)-W_{A,i}.
\]
若全部D_i^{int}≥0，则改变标签后的整数值W_C在全部状态满足W_C≥W_A。

证明：antichain后继不再遇到改动，故这些后继值逐字不变，改动状态的差恰为D_i^int。其余状态的行未变；对非负g，x↦RN_even(gx/K)单调非降（负x也成立），整数加法在既有无溢出范围内保持有符号顺序。倒序归纳得全部状态非降。masked行不参与选值，仍须验证输入合法。

上述非降的充分归纳甚至不要求antichain：只要每个改变行在W_A上≥W_A，单调有限DAG也给全态非降；antichain使改动节点的差恰等于该局部式。不能据此把多类改动的原root差也写成baseline occupancy的简单和。

RNE单调性不保证严格性；正局部差可在祖先乘法中被舍入吞掉。因此严格root增益要看实际整数差或下面区间，不可从“有正局部差且原occupancy>0”直接推出native root严格增加。原权威antichain证书给出的实数root差是另一条证据，不能冒充整数核已返回结果。

建议固定66调用全量测量、保留局部门成败，不因门失败隐藏已冻结的两个候选图，也不换标签/S。若门成立而实际任意整数状态值下降，或改动状态的差不等于该局部式，就是实现/身份/算术失败。局部RN验证是新增有界算术（每改变行最多64乘积），不是第二个完整DP；要单列次数。

## 9. 配对区间与零差边界

对未知候选V，用第7节B_h。原A既可用同一保守界，也可用已保留V残差的更紧界。若观测原单位整数差为
\[
\widehat\Delta_i=S(W_{C,i}-W_{A,i})/K,
\]
则
\[
\Delta_i^{source}\in[\widehat\Delta_i-B_{C,i}-B_{A,i},
                   \widehat\Delta_i+B_{C,i}+B_{A,i}].
\]
用第5节非对称区间时，直接做candidate interval减A interval。

- lower>0：该区间单独认证严格正增益。
- lower≥0：该区间单独认证非降。
- upper<0：该区间单独认证下降。
- 其余：UNRESOLVED；不能把区间跨0写成native零差证明。

“整数图全态非降”“原exact antichain标签全态非降”“真实F64模型实现此标签”是三项不同状态。前两项分别依靠上述单调定理与原优势证书；第三项仍未证明。原exact delta=0可另列，但不能改写不确定区间的分类。

66方案没有候选完整V，因此不能报告“候选全向量exact V containment实际通过”。候选根可由已核单antichain证书的A根值加Σd_A·adv得到，再核两个根的区间；其他状态只依靠统一量化定理、原antichain非降证明及整数单调性，不偷做或假造候选DP。

全packet量化相同并不独自证明原实数图相同；量化可能合并不同源值。62图零差复用要绑定量化前的P/b和同policy。改变图内可按原拓扑证明未受改动可达影响的状态值相同，但那是显式结构证明，不把比较rounded packet当替代。

原四组均值目标中，每个world-law根权重1/64。聚合区间按这些非负权重求和；66方案的62个严格同源图差为0，只有两组配对区间贡献误差，不为已证明相同图重复加全图半径。根聚合正增益也不代替每个source state的保护。

## 10. raw、normalized、F64与一般NDU的边界

本证书主对象是精确归一化stored point law。literal raw-word图可能行质量≠1；不能把floor(raw probability)直接当本合同的q，也不能套用normalized occupancy支配。通用δ恒等式可以拿任意已证明的目标向量u作比较，但若改成raw V，就必须重声明即时项、目标身份和所有误差；“归一化误差”不是凭空消失。

如要延伸到同一已存arm/profile的旧F64 value-DP，必须另有可信且逐字绑定的|V_F64−V_raw|和|V_raw−V_normalized|界并明确加宽。那仍只是该value算术，不是NN forward或first-tie的F64等价证明。没有相应证据时保持NOT_EVALUATED。

原graph fee、reward、policy/law identity均由host精确适配层证明；HIA执行有界整数DAG递推。当前不是全HIA目标解释器、全局规划器、未知law最优性、真实利润、CVaR或自动adoption。

## 11. 允许的下一步与不混淆的成本

192路线等待新LP/PG完整V原件；66路线是独立替代提案，尚未被此文冻结或执行。共同前置门是完整成员身份、raw四键、合法mask/action、topology/tick、原折费、S=16域、floor与缺失质量、所有masked行、packet/row映射、镜像/API/原资格及唯一执行身份。

若采用192路线，最多192个native调用、90,396个返回状态；原V/flow残差和δ的单行算术单列。若采用66路线，64个A调用覆盖30,132状态值，另2个改变图覆盖2n_changed状态值；62个候选结果复用单列。A的δ证书可做，候选没有V时只用保守包络和局部整数门，不求候选V。任何更紧E递推、新完整DP或新模型/H都必须单独列预算；本件一项也未执行。

来源：
- https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/api.py
- https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/contract.py
- https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/EDGE_COUNT_ERROR_BOUND.md
- https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/fit53_adapter_v1/encode.py
- https://github.com/TrillionniumFoundation/hepta-runtime/blob/d44203fde01204bad3f7db15653630e21a967f1a/examples/wsp_ndu_q32_branch_dag/fit53_adapter_v1/measure.py
