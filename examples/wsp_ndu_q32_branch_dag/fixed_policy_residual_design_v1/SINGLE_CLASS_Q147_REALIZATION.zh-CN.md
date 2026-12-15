# 单类标签见证到Q147：必须单独关闭的障碍

本件只做静态数学；没有读取H、checkpoint、实际标签数组，没有运行LP/MILP、模型或新实验。新审计已找到strict value-label witness的事实来自根端实际证据；本文不复制其私有状态、收益或数值，也不把标签见证升级为权重候选。

## 1. C一致不等于49维特征可分

固定非Q管线时，三条continuation head各有48个权重和1个bias，共147词。设实际隐藏向量h_s，x_s=(h_s,1)。C是源消费输入的充分相等键；不同C可能有相同或线性依赖的x。只看C不同、A的score hash或某些输出相同，不能推断H是否可分。

完整new32的H若尚未作为同profile、同源、同输入布局的证据保留/独审，必须先闭合这个输入身份。由少数A readout分数重现并不能确定48维H，因为存在nullspace。新生成H或完整forward必须单列成本；本件没有假定已存在或执行它。

同一law/world下的价值标签机会，是策略函数层的机会；Q147可实现性是另一个有限几何问题。第一冻结标签失败，只排除该标签计划在特定H/box中的实现，不能排除其他安全编辑或一般NDU改善。

## 2. 精确first-tie不等于全部弱比较

在理想实数readout中，continuation a∈{1,2,3}的q_a=θ_a·x；0/4/5用固定terminal score。目标action k在原合法mask内应满足
\[
q_k>q_b\ (b<k,\ b合法),\qquad
q_k\ge q_b\ (b>k,\ b合法).
\]
更早下标必须严格胜出。只用全部≥的闭LP可能把应保留REPAIR3的状态做成WAIT1/REPAIR3平局，实际first-tie会选WAIT1，造成标签泄漏。

对REPAIR3→WAIT1的改变，WAIT必须严格超过合法STOP0；对较晚的REPAIR3、SUBMIT等只需≥。其他所有状态仍须实现其原A标签；非法READ不进入比较。目标合法性和固定terminal winner要沿原mask核，不按law或教师值改mask。

有限状态集合中，可以用共同strict surplus γ处理全部严格行：较早竞争者差≥γ，较晚竞争者差≥0。在同一闭box上最大化γ。若存在满足所有严格行的实数解，有限行数给一个正的共同γ；反之γ>0给strict first-tie解。γ=0不能作为成功。该数学等价仅针对固定实数H/readout、精确数据和盒域，不能把浮点求解器的near-zero当证书。

## 3. 两个可以先检查的非分离证据

### 相同特征的冲突

若两个状态的完整x词相同，WAIT与REPAIR在两者都合法，目标却分别要求WAIT1与REPAIR3，那么理想readout要求同一个差d(x)=q_WAIT-q_REPAIR同时≥0和<0，不可能。

若还绑定同一实际数值执行与相同对应row输入、布局和归约路径，机器score词也必相同，此时冲突是实际F64的必要障碍。仅“差不多的H”或不同mask不能这样推断。

### 凸包冲突

假定待改特征x*位于必须保留REPAIR3且WAIT1合法的特征集凸包：
\[
x_*=\sum_j\lambda_jx_j,\quad\lambda_j\ge0,\quad\sum_j\lambda_j=1.
\]
原保留标签要求d(x_j)<0，而目标WAIT要求d(x*)≥0；仿射性给d(x*)=Σλd(x_j)<0，矛盾。一个经精确核验的λ就是不依赖训练的理想head非分离证书。

这个凸包证书不自动排除机器舍入形成的细小非线性差异。若要声称真实F64不可行，必须把允许的输出误差包络纳入必要outer条件。也不能把“保护所有旧pairwise margin不下降”的更强域失败泛化为标签保持域失败。

## 4. F64误差必须锚定正确线性对象

理想线性对象应使用新实际存储head词和绑定H词的exact dot：q_a^R=ΣF(θ_a,j)F(h_s,j)+F(bias)。若改用原actual rounded score加x·δ，二者还相差原readout舍入误差；不能把这个偏置默默当零。使用这种增量锚时，要显式保留基线误差，并覆盖candidate error−baseline error。

若已证明每行实际score落在I_a=[q_a^R−E_a,q_a^R+E_a]，一个充分机器标签证书是
\[
\inf I_k>\sup I_b\ (b<k),\qquad
\inf I_k\ge\sup I_b\ (b>k).
\]
等价的pair error E_pair=E_k+E_b，给inner充分约束：较早竞争者差≥E_pair+τ（τ>0），较晚差≥E_pair。actual F64成功的必要outer比较只有差≥−E_pair；它是宽松必要条件，不是充分label gate。

E不能随便写成γ49。必须绑定实际点积/加bias语义、FMA/归约顺序范围、rounding mode、overflow/subnormal/FTZ假设及整个许可weight box。条件不足时应标UNRESOLVED或用实际完整forward复核，不声称无条件IEEE保证。非Q管线和B词不变也须是实际证明，不能只凭“计划只编辑Q”推定。

参数落盘本身会round：规划δ与stored θnew−θold可能不同。最终证书必须使用实际147词、expected-old、精确支持、完整canonical/nonQ身份；gzip原字节恢复仍由既有事务层负责。不能把理想solver点直接当真实候选。

## 5. 最小可判别的后续路线（未执行）

1. 固定同一个标签见证、原全状态集、同父本、147支持/原box、完整H证据和terminal score词；不因一个标签失败就在未登记预算下扫其余机会。
2. 先核相同完整特征/共同合法对冲突。不同C不是“肯定可分”证据。
3. 固定标签只需147维线性可行性/strict-surplus问题，不必先做全局MILP或梯度训练。采用有数值语义依据的inner保护；独立核原exact RHS、实际stored词、全部不等式和box。signed γ不保证LP可行，因为非严格目标行也可能冲突；数值infeasible不是精确不可能证书。
4. 合格词候选才进入另行冻结的完整实际F64动作核验。全部状态精确匹配标签后，原antichain的finite normalized value定理可直接转移，不必为同policy重求V。它仍不是fresh holdout或未知law风险证明。
5. 权重实现、风险、生产adoption分开保留状态。Q32算术通过不能填充空门。

这给出“先判断值机会能否由既定权重域实现，再付完整forward成本”的顺序；本轮一步数据/数值工作都未执行。

## 6. 状态增广下界不能扩大

C内标签一致避开当前消费输入的直接矛盾。H冲突可能只是表示/head容量不足，不证明缺少新外部信息。若完整决策编码（含mask等可用输入）相同却必须输出不同确定性动作，则该冲突族至少需要两个可区别编码，即至少一位区别信息；这不保证现有架构能算出它，也不保证一位能在147词/范数box内实现全部约束。

有限集上增加一个精确合法C指标特征，配合自由新head系数可隔离该类，但改变表示/支持，且有记忆化/泛化限制；它不能作“原Q147已修复”的证据。

## 7. 与outer规划的衔接

固定H、源graph和期望值目标下，shared action binaries、必要score比较、精确Bellman等式和all-state保护可构成更宽outer；实际F64复核候选提供lower。本件只说明score门方向，不把尚未完整审阅的big-M、value界、全MILP上界证书或upper−lower gap当成已证明/执行。

后续须核E_pair覆盖整box与实际存储/基线锚；共同C对所有许可候选的执行语义一致；全部big-M覆盖原normalized价值和合法行。LP浮点“最优”或量化图upper不能越级称真实全局最优。

固定actor来源：
https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_deploy.py
SHA c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26。实际H/候选仍有独立身份门。
