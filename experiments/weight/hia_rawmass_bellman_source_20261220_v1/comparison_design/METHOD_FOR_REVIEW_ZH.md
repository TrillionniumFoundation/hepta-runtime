# 原始 Fraction 与原始质量未归一化的 Bellman 原生桥：两种明确区分的合同

状态：纯数学与源码接口准备；0 新矩阵、0 值递推、0 原生/编译、0 参考求值。本目录不修改已通过的 F64 secant32 源、ELF 或资格。

## 1. 实际来源与要验证的表达式

原一步核 frozen_value_core.py，4912 B，SHA256 b98f3c44bbb181f348d9e25e593ad2d160afbfb6a9ccd1af3d6e3c328e4e1314。它对 action 0/4/5 返回该行该动作的保存 reward；对 action 1/2/3 使用完整边集
T(W)_s = sum_j P_j (W_child(j) - fee_j)。
fee 是逐边量，不能未经证明合并成一个共同 fee。prepare_law 先将原有限 F64 mass m_j 精确转为 Fraction，M=sum m_j>0，再令 P_j=m_j/M。原生桥必须绑定原 law、动作、mask、行与 child/tick 身份；opaque digest 相等不替代这些来源核验。

新实际观察（仅容量线索，待根独立核）：归一化 Fraction 分子 max 794 bit、分母 max 806 bit，实际最大 degree 3、单世界最多1035状态。观察文件 OBSERVED_RATIONAL_CAPACITY.json，688 B / 08539658f9c9ede9dd0a5d26297976072e8ecb31b4723bb1318e7c4cc76964d6。它不覆盖 Fraction 内部未约分临时整数，也不是全参数定理。下文分别给出中间整数的解析界，不将 806 bit 冒称全部操作都适合1024 bit。

## 2. 合同 A：完整原始 Fraction 残差

给定精确原字有理数 W_s=n_s/d_s，逐边 P_j=p_j/q_j、W_j=v_j/e_j、fee_j=f_j/g_j，所有分母严格正。P、fee 非负；W 可以负。终端奖励可有符号。

每行提供不可信正整数 D 及正 cofactor；内核验证：
d_s k_s=D；
continuation: q_j e_j k_vj=D 且 q_j g_j k_fj=D；
terminal: d_reward k_reward=D。
无需 D 最小、无需原生 gcd/一般有理除法。所有等式用完整无截断整数乘法核对；容量不足显式拒绝，不许丢高 limb。

对 continuation，精确计算
Z=-n_s k_s + sum_j p_j v_j k_vj - sum_j p_j f_j k_fj。
对 terminal，Z=n_reward k_reward - n_s k_s。
于是 Z/D=T(W)_s-W_s。负 W 的全部符号都保留。continuation 还检查完整归一化：
sum_j p_j e_j k_vj = D，
因为每项恰为 D P_j。它检查被提供的 P 的归一化，不能独自证明这些 P 来自原 mass；原 producer/完整 law 身份仍属于 host 资格。

完整固定 DAG 的全部行满足 Z>=0，则 W<=V_pi（逆拓扑归纳）。保存 exact V 直接代入可验证 Bellman 等式 Z=0；这不是一次新的 V 递推。保护门 W>=floor 用完整有理交叉乘积 n_s*d_floor-n_floor*d_s 的符号；strict/non-strict 在输入合同预先固定。全部行覆盖、保护集、正权目标及真实来源必须另行合格。局部行通过不设置 NDU 或 production 标志。

### A 的解析容量

若所有输入分子至多794 bit，分母至多806 bit，degree<=3，则一个始终存在的、可由 host 给出并被 native 验证的 D 是：
terminal: d_s*d_reward；
continuation: d_s * product_j(q_j*e_j) * product_j(q_j*g_j)。
其 bit_length<=806*(1+4*degree)<=10478。cofactor 不超过 D。残差有至多2*degree+1<=7个有符号项，因此 magnitude bit_length<=10478+2*794+ceil(log2 7)=12069。
这个粗界明确覆盖未约分中间和；不依赖 Python Fraction 自动约分。可候选配置 atom13个u64=832bit、natural164个u64=10496bit、workspace189个u64=12096bit，但该配置尚未冻结或实施资格。内核必须先验证实际每个 numerator/denominator 的794/806界，不能只验证13 limbs非溢出；否则应用更宽的832bit公式。
一般 d<=64 并不自动适用上述窄容量。超实际窄 profile 的 row 必须拒绝；不能丢边或修改归一化。更小 LCM witness 可以降低 I/O，但实际构造/位宽和成本需要独立一次准备合同；本阶段未计算任何 D/cofactor。

## 3. 合同 B：原始 mass × F64 值势，精确乘积与符号

这是另一个显式 profile，不是将原 V 舍入后称原始 Fraction 等式通过。输入 W 是明确给定的有限 F64 值势；mass/fee/reward 是原保存 F64 原字。由于 M>0，
W_s<=sum_j(m_j/M)(W_j-fee_j)
当且仅当
sum_j m_j*(W_j-fee_j-W_s)>=0。
不计算或舍入 P_j，不用逐项概率下界，也不要求 W>=0。

令 G=2^1074。每个有限 F64 z 都有唯一整数 I(z)=G*z，|I|<=U=(2^53-1)2^2045<2^2098。
continuation 的精确有符号整数为
Z_B=sum_j I(m_j) I(W_j)-I(m_j) I(fee_j)-I(m_j) I(W_s)。
它除以 G^2 就是上式。degree<=64 时最多192项，每项绝对值<U^2<2^4196，因此 |Z_B|<192*2^4196<2^4204。66个u64 magnitude limb=4224bit加独立sign足够，不能复用旧34-limb当作已覆盖乘积。
每个 F64 乘积可由最多53×53bit significand乘积（106bit）再精确左移得到；无需一般有理除法。primitive仍是新增源与新增资格，旧secant32不替它担保。
m_j>=0且至少一个严格正已等价M>0；fee_j>=0按原producer；负零数值为零。终端可按 Z_B=(I(reward)-I(W_s))*G 进入同一 G^2格。

B 的保护 floor 可以继续是原 Fraction：若 floor=n/d、d>0，则 W_s>=floor iff I(W_s)*d-n*G>=0。输入d<=806bit、|n|<=794bit时，该差<2^2905，仍在66-limb中；实际仍需精确乘法资格。不能仅比较被舍入的F64 floor。整个B配置只处理明确可表示的F64 W；一般dyadic不一定可用一个F64保存。

## 4. 从已保存 V 构造上下值势的条件证明

这是候选 witness 的解析存在性说明，不是本阶段生成数据。对eta=2^-k>0，取整数高度h_s>=0，使每条 continuation 边 h_s>=1+h_child。原tick严格+1且tick<=6时可直接用 h_s=6-tick_s，无需重新求值DP。
W_s=eta*(floor(V_s/eta)-h_s)，U_s=eta*(ceil(V_s/eta)+h_s)。
令 e_s=V_s-eta*floor(V_s/eta)∈[0,eta)。对 continuation，
T(W)_s-W_s=e_s+eta*h_s-sum P_j(e_child+eta*h_child)>0；
终端 W_s<=reward。U 对称满足 U_s>=T(U)_s。故 W<=V<=U。
每侧误差<eta*(h_s+1)，总宽<=eta*(2*h_s+1)。严格不等式来自有限归一化概率及e_child<eta，而非实数误差被忽略。

必须额外核 W/U 的精确 F64 可表示性。eta乘一个任意大整数不自动是F64；禁止调用普通float/RN后仍使用上述原值证明。不能精确表示时，要拒绝该W、选预先允许的精度方案，或引入另一个有独立容量证明的整数dyadic ABI。
即便能精确表示，非dyadic的零真实差通常不能用 W_candidate>=U_baseline 证明。这种“证据不足”不能写成真实值下降。合同A保留了原始 Fraction 的精确零差语义。

## 5. 实现选择与范围

A 直接验原始 Fraction 值/自由W，保持精确等式和零裕度；代价是最多约12069bit的乘加和 common-D witness I/O。B 首先提供原始归一化law下的精确F64下值势门，最大4224bit；更接近现有HIA整数/移位原语，但它是不同的保守witness，不替代A原件等式验收。
建议先审两条ABI及来源关系，再按已有实际容量决定最小资格。没有收到执行授权前，不构造/选择eta、D或新W，不调用参考、发射、编译或native。

目标皆是给定固定动作/law下的验收，不规划全局最优权重。原46686失败无论本桥结果如何仍须保留；source/action/law/whole-policy质量门和生产部署仍独立。