# 共享 observation-fiber 策略的期望 NDU 上界

状态：纯推导，0 solver/graph/array/model；不新增候选或seed，不修改新32协议。

## 1. 定义目标和策略类

共同方向保证失败不等于继续观察没有期望收益。这里单独处理已保存、归一化的有限 DAG 上的可加期望收益。若 NDU 包含其他非线性效用、风险或路径约束，必须先证明等价式或保守包络，不能把均值自动称为完整 NDU。

令 c 为固定 world/law/start 组合，s 为决策节点，a 为合法动作。初始分布 mu_c 总质量1；DAG使每个节点最多访问一次。使用原 normalized point graph 的精确有理 P_c(s,a,t)，不使用未归一化 raw word 代替概率。

STOP/SUBMIT无后继，continuation tick严格增加。f(s)是实际可观察信息，至少应包含可见 tick/mask，使同fiber的合法动作集一致。不能加入实际law、隐状态或evaluator truth。若仅用H却混合不同mask，这已经限制了策略类，不能冒称原masked-policy全体。

## 2. 占用流 MILP

变量 d_c,s≥0 是到达概率，x_c,s,a≥0 是访问并选动作的概率；y_f,a∈{0,1}为所有同fiber状态共同使用的动作。

$$
d_{c,s}=\mu_c(s)+\sum_{u,a}P_c(u,a,s)x_{c,u,a},\qquad
\sum_{a\in A(s)}x_{c,s,a}=d_{c,s},
$$
$$
x_{c,s,a}\le M_{c,s}y_{f(s),a},\qquad
\sum_{a\in A(f)}y_{f,a}=1.
$$

非法动作固定为0。对质量1的DAG过程，M=1安全；初始质量C时可用C。未经证明的经验occupancy不能当M，否则会错误排除策略。更紧M只在证明后使用。

给定策略，把y设为one-hot，沿DAG传播可得可行流。反向，y=0使未选动作x=0，唯一所选动作由和式得到x=d，流守恒唯一恢复该策略的占用。因此整数模型对所声明的确定性可观测策略类精确。

若节点不是控制充分状态，或实际是隐物理状态，该精确性只针对所写memoryless fiber策略。要覆盖历史策略，需展开合法可观测历史DAG或证明Belief统计量充分，不能从变量名称推断。

## 3. 收益及保护门

设 action reward 为r，边费用fee。令

$$
\bar r_{c,s,a}=r_{c,s,a}-\sum_tP_c(s,a,t)\,fee_{c,s,a,t},\qquad
V_c=\sum_{s,a}\bar r_{c,s,a}x_{c,s,a}.
$$

这计算从该start之后的期望增量；过去已付charges若属于目标，作为固定初始常数处理，不能逐步重复扣。

可明确注册：

- 固定非负权重pi的均值：max sum_c pi_c V_c；
- robust最小改善：max t，t≤V_c−V_c^base；
- 全组合不降再增均值：V_c≥V_c^base，max sum pi_c(V_c−V_c^base)。

若旧门要求每个被保护状态value不降，必须给每个start建立流commodity或等价完整价值约束。只从几个root发流不会保护候选下不可达、但旧门仍要求保护的状态。所有commodity共用同一y。

这里不强制不同law的条件terminal方向一致，允许共同策略折中。因此原73即时矛盾或共同方向保证NO都不是本MILP的不可行证书。

## 4. LP relaxation 与共同随机策略不同

将y放松到[0,1]得到整数策略集的超集，最大目标是有效上界。但x≤My没有要求各law同fiber的x/d相同；其分数解可能给不同law不同条件动作比例，不能称作合法共享随机策略。

精确共同随机策略需x_c,s,a=d_c,s*pi_f,a，通常双线性。整数one-hot结构才使上述线性化精确。LP不排除不等于有可执行候选。

反过来，任何按同一fiber分布pi_f随机的合法策略都满足该LP放松：取y=pi，因d≤M便有x=d*pi≤M*y。因此LP也可上界这一共享随机策略类，只是不能把任意LP解反解成该类策略。

再去掉共享约束、每个law独立最优，可得更松上界sum pi_c V_c^(known-law-opt)，这里要求pi非负。本文未运行任何原价值DP或计算该数值。

## 5. 精确弱对偶证书

把任意连续outer relaxation写成

$$
\max c^\top z,\quad Az\le b,\quad Ez=e,\quad l\le z\le u,
$$

l/u均为有限的已证明界。任选lambda≥0、nu自由，令q=c−A^Tlambda−E^Tnu，则

$$
c^\top z\le U=\lambda^\top b+\nu^\top e+
\sum_j\max(q_jl_j,q_ju_j).
$$

证明是把lambda^TAz换成lambda^Tb、等式换成e，再逐坐标最大化残差。对[0,1]变量，最后项为sum max(q_j,0)。

不要求数值乘子驻点；q必须从原精确概率/费用/RHS重算。任何负lambda词都不能直接用；可明确构造非负提案后完整重算。solver状态不等于证书。

U<T排除达到固定目标T；若目标是改善且U≤0，则排除严格正改善。U≥T只是不排除。该outer策略类的排除还覆盖其冻结readout子类，但高上界不证明权重可实现。

本文没有solver、乘子、实例化矩阵或新数值上界。原图恢复前不重算图，不用别的law或候选替代。

## 6. 全状态保护不必盲目复制大量流

对本保留规模，两world总1004状态、每state最多6动作、两law：每world只取一个root时，可用上界d变量2008、x变量12048、y变量6024。这是公式上界，未读取action数组实例化。

若为每个start复制occupancy，规模可能到平方量级。可改用等价的条件Bellman约束（仍是纯MILP推导，没有运行原value DP）：

$$
V_{\ell,s}=\bar r_{\ell,s,a}+\sum_tP_\ell(s,a,t)V_{\ell,t}
\quad\text{当 }y_{f(s),a}=1.
$$

给每V已证明界[L_s,U_s]。残差
D=V_s−rbar_a−sum P V_t
的界为L_s−rbar_a−sum P U_t至U_s−rbar_a−sum P L_t。由此设置上下两个安全big-M，在y=1时强制D=0，在y=0时不错误排除。

DAG保证给定整数policy后这些等式唯一恢复其所有state value。因此可直接加每state保护门，不必为全部start重复流。松弛y仍是upper relaxation；occupancy形式则更方便表示流、终端分布与后续风险。

对原±1/STOP和非负费用，U_s=1安全；L_s=−1−C_remaining_upper(s)安全。C_remaining_upper必须上界原保存fee：可按每tick全部原edge fee的精确最大值求和，或用公开费用运算的严格舍入外包络。不必先解DP；不能从经验轨迹取过小界，也不能把未外包的浮点public费用表达式直接当严格上界。

baseline若只有区间，方向要分清：做可行安全策略的outer上界时，可使用V_candidate≥baseline_lower作为必要放宽；用baseline_upper会额外排除真正安全策略，不能据此宣称原域无解。实际接受候选时则需要candidate_lower≥baseline_upper或更强的配对精确证明。

这些紧缩/替代表达尚未实例化，不增加solver或新32预算。
