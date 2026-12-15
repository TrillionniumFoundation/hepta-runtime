# Ordinal 4：固定实际策略的原生主收益与尾部风险证书

**结论：现有 Q32 branching-DAG ELF 足以完成；最小目标为192次调用：64 primary、64 LPM(τA)、64 ES0。** 只用已完成 Stage B 的 ordinal4 实际动作和原32世界×2固定law。不运行备用候选、不搜索阈值、不改权重、不重建图。本文件为源码审查和数学计划，native/model/DP/solver/compile 均0。

## 1. 已实际绑定什么

独立读取原 Stage B RESULTS（private commit 78736cb7cf5fde48026c6af80d24577075e04a8e；路径 research/wsp_global_root12_20261215_5177_v1/actual_v1/STAGE_B_RESULTS.original.json），105811 B，SHA256 628ed8ca28df9379aa005d6d9470c3c7d557a125e61c0a48f00f8a27bc052360；status COMPLETE_ACTUAL_FIXED_POINTS，accepted_pool_ordinal=4，selected=[4,1]。这里只读取原结果，不重新验证其科学数值。

Ordinal4 checkpoint canonical 384439 B / b1e2e119807edd99dd1d0ab26ad703085cbdc701e2d92e1dd4aa63bef21444e8，gzip162366 B / fefd525e2057242ece9e8dd4eff2774f358d50d88e0f5f35930b7f50d46ded74；axis_action=2，实际delta=−144115188075855871/9223372036854775808。固定此候选，而非重新设置理想−1/64。原计数45198 actual predict、128 value、128 risk是历史Stage B工作，不计作本计划新增。还须完整绑定 ACTUAL_FORWARD、原图、baseline atom、COMPLETE/owner 与既有ELF资格后才能执行。

已有ELF48544 B / SHA318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5，entry wspndu_q32dag_f10。不新build或重复原78/3ABI资格。保留原合法动作行，仅将实际候选行 enabled；因此内核max退化为固定策略求值，不用oracle law选部署动作。

## 2. 原 risk 的精确对象与终端公式

legacy_risk.evaluate 用原stored posterior q、state.charges C（binary64词转精确Fraction），以及逐行精确归一化的原P。STOP终端是确定值−C；SUBMIT1(a5)是+1−C概率q、−1−C概率1−q；SUBMIT0(a4)交换概率。continuation 不再减fee。audit_view.STATE_KEYS包含charges；固定原边tick增加1，tick∈[0,6]，故本图无需新增累计费用状态。若其他图合并了不同charges的node，此结论不适用。

固定τ，g0=(τ+C)+；
g5=q(τ−1+C)+ +(1−q)(τ+1+C)+；
g4=(1−q)(τ−1+C)+ +q(τ+1+C)+。
continuation即时reward严格为0。终端L_i=gπ(i)，继续L_i=ΣPij L_j。有限DAG倒序归纳和条件期望塔式法则证明 L_i=E[(τ−Xabs)+|i,π]。这不需要新的全分布DP。

不能先求终端均值再hinge：±1各半、C=τ=0时正确LPM=1/2，hinge(EY)=0。也不能重复扣费：Y=1,C=3/4时X=1/4、ES0=0；若沿途和终端各扣一次，伪造X=−1/2。

主stored-reward/fee收益V与此风险对象有原代码的精确关系：
E[Xabs|i]=V(i)+η_i+δr_i−C_i。
η为未来各边 stored_fee−(Cchild−Cparent)的期望和；δr为Bernoulli理想终端均值−stored terminal reward的期望。根C0=0。两修正不擅自设零，故CVaR证书不冒充原主收益证书。中间状态 future-incremental payoff为Xabs+C_i，不能把固定根阈值输出称全状态CVaR保护。

## 3. Baseline阈值充分证书与混合顺序

α=1/20。对有限概率分布，F_X(τ)=τ−E[(τ−X)+]/α的左右导数为1−Pr(X<τ)/α、1−Pr(X≤τ)/α。其凹性与导数条件给出
lower-CVaRα(X)=supτ F_X(τ)，
任意Pr(X<τA)≤α≤Pr(X≤τA)的baseline分位点达到A的sup。按原atom排序，固定取最小达到α质量的atom，并精确切分边界质量。

若native给候选L_C(τA)≤U，则
CVaRα(C)≥τA−U/α。
与**exact baseline CVaR或有效上界**比较，不与baseline下界比较。下界>baseline即严格改善，=即非降，未清零为UNRESOLVED。ES0=L(0)；U0≤exact ES0_A即证明非增。

此条件非必要：A恒0，C以1/100取−1、99/100取+1，则真实lower-CVaR5%(C)=3/5>0，而固定τA=0下界=−1/5。不能因未证通过而搜索新τ/尺度/候选。

四组为IID/OOD×learned/independent。每组先混合16个A根分布再取τA,G；该组16个候选图统一用这个τ。LPM混合线性，组上界=ΣUw/16。逐world各取τ然后平均CVaR不等于原Stage B的组混合CVaR。四组CVaR平均也不是全64根混合CVaR，本次不增第五阈值。τ仅由A决定，不看候选margin调整。

## 4. 量化桥接证明

K=2^32，S=16。LPM预条件：所有需要的终端g∈[0,4]，r=g/S，Rmax=max r≤1/4；不满足就停止，不自动rescale。本文尚未读取全图证明此数值前提。终端R=RNE(Kr)，continuation R=0。每条原normalized p编码w=floor(Kp)，重复child不合并。每行Σw≤K，缺失质量落入utility0 cemetery。m≥1时μ=1−Σw/K≤(m−1)/K，因ΣKp为整数K。

分开原实系数LPM、理想量化递推、实际整数输出W：
(1) 原scaled LPM在[0,Rmax]；路径只有一次终端reward，reward量化误差≤1/(2K)；
(2) 每层floor缺质量误差≤(m−1)Rmax/K，最多h层；
(3) 每native product RNE误差≤1/(2K)，每层≤M/(2K)；整数和精确，sub-stochastic传播不放大。
三角不等式与倒序归纳得
|L_i/S−W_i/K|≤[1/2+h((M−1)Rmax+M/2)]/K。
h≤6,M≤64,Rmax≤1/4时统一原单位ε=4592/K。
故L_i∈[max(0,SW_i/K−ε_i),SW_i/K+ε_i]。
按冻结公式使用实际h/M/Rmax仅为确定性收紧，不是搜索。floor会低估正LPM，因此忽略失质量不是保守CVaR下界。CVaR误差放大1/α=20。

原kernel界n≤1024、A≤4096、E≤8192、每state≤16行、每row≤64边、|R|≤2^30、后继严格更大及无溢出证明保持；含masked/unreachable全部行先验证。完整64-bit返回码、input/output SHA与调用计数须记录。固定策略无需证明整数argmax等于ideal最优动作。

## 5. 主收益64次与统一目标

primary仍用原stored terminal reward；continuation b=−Σoriginal-normalized-P*stored_fee，随后才floor转移；不能用floor P折fee。所有|b|≤4且S16为原encoder合同。沿用已有固定策略误差：
input_scaled≤(h+1)/(2K)+63h(h+1)/(8K)，native_scaled≤64h/(2K)；
h=6的原单位统一ε=8420/K=2105/2^30。
primary每步有reward，不能偷用LPM仅一次terminal的4592/K。候选区间减原A exact V；无需新A DP/native。J为64根等权，四组各16根等权，按相同权重汇总区间。原接受合同仅组门和J门，不能推成每根或全状态非降。

192次最多完整输出30132×3=90396个状态值。三种objective分别保留源行与整数包。原native66 label-only策略不能替代actual ordinal4。源action顺序和actual first-tie来自已保留forward；本次不重新运行模型。

## 6. 最小实现、预算与拒绝

薄adapter只新增三objective reward构造、baseline atom分位、interval reporter；沿用原ABI/ELF/loader和合格宿主，不新增transport框架。先冻结原件清单、source和owner再由根节点GO。拟议1CPU/256MiB/CPU30s/科学验收30s/child60s/外90s，input packet总≤80MiB、native output≤5MiB。具体可行预算仍待源封版，不是执行事实。

必须绑定Stage B source/protocol/COMPLETE/owner、candidate canonical/gzip、before/after numeric profile、各world actual actions与原A score gates、原INPUTS/state/mask/posterior/edges、A exact values/root atom、原ELF和ABI资格。A atom≤64×1458=93312，组≤23328项。可读candidate已存风险摘要作独立对照，但不据此选择τ/scale/调用。

任何身份、tick、概率归一化、幅度、计数、合法动作、ABI或时间门失败即停止保留；UNKNOWN只观察原owner，不补跑。0新forward/encoder/graph生成/host value-DP/分布DP/solver/optimizer/compile/patch；host只有明确的有限JSON/Fraction解析、归一化、packet编码、A分位和区间汇总。既有精确Stage B结果不会被本次native未判定覆盖。

这证明原生整数核可接主收益及终端尾部风险，不等于192次已通过、未知真实law保护、泛化、Pocket4真实大模型修复或生产部署。
