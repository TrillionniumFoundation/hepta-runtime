# 配对优势的真实 law 下界：定理与证明

状态：纯数学推导；0新模型/数据解码/DP/solver/native/host调用，未实现HIA。

## 合同

有限DAG采用同一外部状态、时间、合法动作和奖励单位。π0为固定基线，a0=π0(s)。真实即时期望奖励r应已包含动作费用；若费用依赖后继，其期望模型误差也计入εr。真实和估计后继行P、q=Phat都在共同允许支持U_s上为概率分布。U_s必须覆盖真实支持，不能仅取观测到的估计非零支持。加入零值终止态⊥，V0⊥=Vhat⊥=E⊥=0。

TV定义为半L1。设
|r_a−rhat_a|≤εr_a，TV(P_a,q_a)≤εP_a，
e(t)=V0(t)−Vhat(t)，|e(t)|≤E(t)。
所有误差界须同时适用；无需互相独立。V0满足同一真实law下的baseline Bellman等式。

真优势及配对估计量是
\[
g=(r_a-r_{a0})+(P_a-P_{a0})V_0,\quad
\widehat g=(\widehat r_a-\widehat r_{a0})+(q_a-q_{a0})\widehat V.
\]
置
\[
\rho=\min\{1,TV(q_a,q_{a0})+\epsilon^P_a+\epsilon^P_{a0}\},
\quad E_{\max}=\max_{t\in U_s}E(t).
\]
对于不同动作，
\[
\boxed{g\ge\widehat g-\epsilon^r_a-\epsilon^r_{a0}
-(\epsilon^P_a+\epsilon^P_{a0})span_{U_s}(\widehat V)
-2E_{\max}\rho.}
\]

## 完整证明

精确展开
\[
g-\widehat g=(r_a-\widehat r_a)-(r_{a0}-\widehat r_{a0})
+[(P_a-q_a)-(P_{a0}-q_{a0})]\widehat V
+(P_a-P_{a0})e.
\]
第一项≥−εr_a−εr_a0。概率差的正负部分质量均为TV，所以任意有限v满足
|(p−q)v|≤TV(p,q)(max v−min v)。
据此中间项≥−(εP_a+εP_a0)span(Vhat)，这里系数是1，不能混用L1定义。
最后
\[
|(P_a-P_{a0})e|
\le\sum_t|P_a(t)-P_{a0}(t)|E(t)
\le2E_{\max}TV(P_a,P_{a0}).
\]
TV三角不等式及概率行TV≤1给出ρ，证明完成。

a=a0时必须直接按同一真实量恒等相消，g=ghat=0；不能把同一项复制成独立误差区间而制造负罚分。动作身份须包含费用和行为上下文，不是同名opcode。

若实现使用 \(\widetilde g=\widehat r_a+q_a\widehat V-\widehat V(s)\)，则
\[
\widetilde g=\widehat g+\widehat\delta_0(s),\quad
\widehat\delta_0=\widehat r_{a0}+q_{a0}\widehat V-\widehat V(s).
\]
必须减去baseline残差（或其认证上界）。当前状态误差在配对量中相消，不能把拟合残差误称编辑收益。

## 更紧的逐后继误差罚项

给定真实差分d_t=P_a(t)−P_a0(t)，对独立误差盒|e_t|≤E_t，
\[
\inf_e d\cdot e=-\sum_t|d_t|E_t.
\]
取e_t=−E_t sign(d_t)即可达到。若误差有区间[ℓ_t,u_t]，精确盒下界是
Σ_{d_t≥0}d_tℓ_t+Σ_{d_t<0}d_tu_t。
“精确”限于误差盒，不声称盒中每一点满足真实Bellman耦合。

只有TV球时，每行有
l_it=max(0,q_it−ε_i)，u_it=min(1,q_it+ε_i)。
已证明的支持限制可以再收紧，样本中未出现不等于真实概率零。令
c_t=max(u_at−l_0t,u_0t−l_at)。
真实x_t=|P_a(t)−P_a0(t)|满足0≤x_t≤c_t、Σx_t≤2ρ。因此
\[
K=\max\{\sum E_tx_t:0\le x_t\le c_t,\ \sum x_t\le2\rho\}
\le2\rho E_{\max}.
\]
以K替换主式最后罚项不会变弱。按E降序填容量直到总预算用完即可求此包络：任何小E占有质量而大E尚有容量的解都可通过质量交换改善。该排序问题不需要训练。

K是保守外包络；它忽略两概率行的符号/质量耦合，不能把所有可行x都当作真实可达。特别是终止后继E⊥=0时，此界可比统一2E明显紧。
