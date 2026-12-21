# Q147：受限 DP、分数对齐与多 law 安全改进

日期：2026-12-21（America/New_York）  
范围：保留的 joint-policy-v1 研究 Actor。  
状态：**数学和后续拟合协议设计；另已完成一个已曝光 train 世界的精确上界诊断。未拟合、未创建新权重候选、未执行新 test、未修改原模型/世界/guard。**

## 1. 主要结论与既有工作的区别

固定 body 和 B49 时，把全动作 oracle 的 continuation Q* 直接拟合到 Q147，不能保证恢复 oracle 策略。B49 固定了 STOP 和两个提交动作的排序；应先求固定终止排序的受限最优值，再将 continuation Q 平移到实际固定分数的标尺。

本轮先做的单世界诊断表明：old33_08_train_07 的两条 law 在根处都满足 V*=V†，而 V†−Vparent 严格等于 2^-57，约 6.9389e−18。它不是精确零，但这个世界的根部收益空间非常小。其他状态仍存在可改善上界，不能外推成全部 Q147 或全部177世界无收益空间。详见第11节。

已独立读取主分支 fcfd1cc52e9846bf068a4a0627ecb6e83c40423d 的以下四个文件：[P1]

- research/wsp_action_support_ceiling_20261221_0b80/README.zh.md
- research/wsp_action_support_ceiling_20261221_0b80/analyze.py
- research/wsp_action_support_ceiling_20261221_0b80/RESULT.json
- research/wsp_action_support_ceiling_20261221_0b80/NDU_Endpoint_Rewire_Proof_and_Error_Bounds_ZH.md

原上界程序使用 allowed={E6父动作}∪(S∩合法动作)，研究非负 continuation 分数增量；只计算 ordinal 66、75、90、104、112 五个 exposed128 世界。父动作是 continuation 时，此域不能重新选择原来较低的固定 terminal。本文允许任意有符号 Q147 编辑，放松集合为全部合法 continuation 加最佳固定 terminal。因此

\[
U_{\mathrm{continuation}\uparrow}\le V^\dagger\le V^*.
\]

原上界中的负 R3 floor 不能直接排除通过降低 continuation 分数修复。本文单世界不在旧五世界中；并未重复旧上界当作新实验。Endpoint A/B 直接重选提交方向或改写终止分数，属于不同编辑范围。本稿不把已有动作集合 DP 思想称为新算法；新增的是范围区分、固定终止分数对齐、严格条件及具体诊断。

## 2. 实际参数与数值语义

保留 Actor 使用43维公开特征、33维质量分布和9维预测 bank，合成85维输入：

\[
h(s)=\tanh(W_1x(s)+b_1)\in\mathbb R^{48},\quad
\phi(s)=[h(s);1]\in\mathbb R^{49}.
\]

三个可编辑输出为 \(q_a=\phi^\top\theta_a\)，a=1,2,3，共147参数。第四个 head 输出是固定 Belief logit b，产生

\[
p=\sigma(b),\quad q_0=0,\quad q_4=1-2p,\quad q_5=2p-1.
\]

固定下标0、4、5，editable下标1、2、3。原合法 argmax 相等时取最小下标。[S1–S3]

实际 Actor 的数组与运算是F64；Q147以F32存储并精确lift到F64。不能描述为完整F32推理。实数线性目标、F32存储和原F64执行必须分别核验。

| 模型 | 完整gzip SHA-256 |
|---|---|
| 父模型 family_base_checkpoint | 563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86 |
| reference_r3_checkpoint | 90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff |
| 已保留e6候选 checkpoint | e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4 |

本轮绑定并检查三模型全部非Q字面字段相同，缓存H48相同，所有固定输出原字相同。三者的保存完整Actor输出来自已完成bridge，已重新按原mask/tie检查保存动作。本轮没有重跑Actor。

## 3. law、奖励与双方proper

定义 \(Q_\ell(s,a;V)=r_\ell(s,a)+P_\ell(s,a)V\)。continuation即时奖励是原边费用的负期望；终止动作无后继、使用保存的terminal reward。原prepare_law将存储F64数精确转换成有理数，并按每行原概率和归一化。[S2]

原世界要求child索引严格增加且tick增加1，tick为0至6。因此全部合法策略均在有限步内结束，含起点最多7次Actor决策。这里的exact只针对存储数值合同，不证明现实金融law完全正确。

推广到循环NDU时，每条law均须满足：

- 父策略π0 proper且具有有限值V0；
- 候选π proper；
- \(\rho(P_{\pi,\ell})<1\)等条件保证
  \(N_{\pi,\ell}=(I-P_{\pi,\ell})^{-1}=\sum_{k\ge0}P_{\pi,\ell}^k\)存在且非负。

仅父策略proper不够。反例：单状态父动作立即终止得1；候选零奖励自循环概率1。用父值计算候选优势为0，但候选不能获得终止奖励，I−P不可逆。

## 4. 固定终止排序的上界

令

\[
\bar a(s)=\arg\max_{a\in\{0,4,5\}\cap\mathcal A(s)}q_a(s),
\quad t(s)=q_{\bar a(s)}(s)
\]

并保留最小下标tie。任意Q147编辑若最终选择终止动作，只能选bar a：另一个终止动作若分数更低或在等值时下标更大，都不可能战胜不变的bar a。

故定义受限动作集合

\[
\mathcal A^\dagger(s)=
(\{1,2,3\}\cap\mathcal A(s))\cup\{\bar a(s)\}.
\]

对每条law反向计算

\[
Q^\dagger_\ell(s,a)=\sum_{s'}p_\ell(s'|s,a)
[V^\dagger_\ell(s')-f_\ell(s,a,s')],
\]

\[
V^\dagger_\ell(s)=\max\{r_\ell(s,\bar a(s)),
\max_{a\in\{1,2,3\}\cap\mathcal A(s)}Q^\dagger_\ell(s,a)\}.
\]

任意实际Q147策略的动作属于这个集合。DAG反向归纳给出

\[
V^{\pi_\theta}_\ell\le V^\dagger_\ell\le V^*_\ell.
\]

这是放松共享参数限制的状态级上界，不是共享147参数的可实现性证书。deadline无合法continuation时，Q147完全不能改动作。

损失分解

\[
V^*_\ell-V^{\pi_\theta}_\ell
=(V^*_\ell-V^\dagger_\ell)+(V^\dagger_\ell-V^{\pi_\theta}_\ell)
\]

分别对应固定终止排序限制，以及共享表示、拟合、存储和执行的剩余损失。

## 5. 分数对齐目标及证明

对合法continuation定义

\[
\boxed{T^\dagger_\ell(s,a)
=t(s)+Q^\dagger_\ell(s,a)-r_\ell(s,\bar a(s)).}
\]

于是

\[
T^\dagger_\ell(s,a)-T^\dagger_\ell(s,b)
=Q^\dagger_\ell(s,a)-Q^\dagger_\ell(s,b),
\]

\[
T^\dagger_\ell(s,a)-t(s)
=Q^\dagger_\ell(s,a)-r_\ell(s,\bar a(s)).
\]

**条件命题。** 若实际三个合法continuation输出恰等于T†，固定输出、mask、tie不变，则原Actor在全部状态取得该law的V†。

证明：给所有受限动作的真实Q同时加上 \(t-r_\ell(s,\bar a)\)，终止分数变为t，continuation分数变为T†，最优动作集合不变。其他固定terminal不能战胜bar a。原tie选择的仍是最优动作；沿DAG归纳即得值相等。证毕。

这是固定终止分数锚定的score gauge，不授权修改Belief。实际ridge近似、F32落盘和F64算术不满足精确标签时，必须实际验证，不能从MSE降低推导策略价值提高。

可选的一次策略改进目标为
\(T^{\pi_0}_\ell=t+Q^{\pi_0}_\ell-r_\ell(s,\bar a)\)。
单law精确实现、双方proper时，受限贪心动作不劣于父动作，可用下一节恒等式证明不退化。本轮不追加未冻结的多轮policy iteration。

## 6. 双law：Q数值冲突不等于动作冲突

原43维公开特征没有评估law标识；同一H、mask与固定分数只能产生一个实际动作。两law不能各自选择一份参数再冒充一个模型。

完全相同φ且同一动作均合法的组g，对标签Y有

\[
\inf_u\max_{i\in g}|u-Y_i|
\ge(\max_iY_i-\min_iY_i)/2,
\]

\[
\inf_u\sum_{i\in g}w_i(u-Y_i)^2
=\sum_{i\in g}w_i(Y_i-\bar Y_g)^2.
\]

历史约0.048的跨law目标半径只能证明对应两份数值标签不能同时精确拟合，不能证明共同最优动作不存在；旧半径也不能直接套到新T†。

定义受限最优动作集合
\(O^\dagger_\ell(s)=\arg\max_{a\in\mathcal A^\dagger(s)}Q^\dagger_\ell(s,a)\)，其中bar a的Q为终止奖励。在原DAG上，每个状态的两law集合交集非空，当且仅当存在一个确定状态表策略在两law的全部状态同时受限最优。正向逐状态选交集，反向由该策略的Bellman最优等式得到。仅要求root最优是更弱要求，不能混称。

即使交集处处非空，也不保证共享线性θ可实现这些动作。检查策略冲突必须纳入合法mask；同H不同mask未必冲突。单law同H目标一致或特征唯一，也不等于全局线性可分。

## 7. 多law安全改进的充分条件

固定共同父策略π0。每条law用该父策略自己的值 \(V_{0,\ell}\)，定义

\[
\delta_\ell(s,a)
=r_\ell(s,a)+P_\ell(s,a)V_{0,\ell}-V_{0,\ell}(s).
\]

在同一奖励/费用口径下，父Bellman等式给出
\(\delta_\ell(s,\pi_0(s))=0\)。令

\[
S(s)=\{a\in\mathcal A^\dagger(s):\delta_\ell(s,a)\ge0\ \forall\ell\}.
\]

当前父策略属于受限Actor范围，所以S含父动作，非空。

**充分条件命题。** 双方在每条law均proper，奖励/费用口径一致，候选每状态选S内动作，则每条law逐状态价值不低于父策略。

证明：

\[
(I-P_{\pi,\ell})(V_{\pi,\ell}-V_{0,\ell})
=r_{\pi,\ell}+P_{\pi,\ell}V_{0,\ell}-V_{0,\ell}
=\delta_{\pi,\ell},
\]

所以

\[
\boxed{\Delta V_\ell
=(I-P_{\pi,\ell})^{-1}\delta_{\pi,\ell}
=\sum_{k\ge0}P_{\pi,\ell}^{\,k}\delta_{\pi,\ell}\ge0.}
\]

非负矩阵与非负向量相乘逐项非负。每条law分别证明即可。

root严格改善还需要候选占用分布对正优势状态赋予正质量：
\(\Delta V_\ell(s_0)=\sum_s d_{\pi,\ell}(s_0,s)\delta_\ell(s,\pi(s))\)。
不可达正优势不能产生严格根收益。

该条件充分但非必要，也不是全局robust NDU最优性：负局部父优势可能由后续正变化补偿。S与原严格目标、保护路径、参数域、R4相交后仍可能为空。不能混用R3的优势与e6的值。

**成本例外：** 若新模型调用比父模型贵，即使选父动作，成本化优势也可能为负，成本化S不一定包含父动作。no-op是保留父模型及其费用，不是用更昂贵的新模型模仿父动作。

## 8. 把安全动作编译成Q147线性margin

先固定目标动作 \(a_s\in S(s)\)。设editable分数
\(L_a=\phi^\top\theta_a\)，fixed分数为 \(L_a=c_a(s)\)。

原最小下标tie的精确条件：

\[
L_{a_s}>L_b\quad(b<a_s),\qquad
L_{a_s}\ge L_b\quad(b>a_s),
\]

只比较合法b。用预定margin \(m_{sb}\) 写成闭约束：较小下标竞争者要求m>0，较大下标可用m=0。固定正margin是保守内近似，其不可行不证明原任意严格不等式系统不可行。

| 赢家 / 竞争者 | 线性条件 |
|---|---|
| editable / editable | \(\phi^\top(\theta_{a_s}-\theta_b)\ge m_{sb}\) |
| editable / fixed | \(\phi^\top\theta_{a_s}\ge c_b+m_{sb}\) |
| fixed / editable | \(\phi^\top\theta_b\le c_{a_s}-m_{sb}\) |
| fixed / fixed | \(c_{a_s}-c_b\ge m_{sb}\)，纯常量检查 |

错误指定一个本来输给固定terminal的目标，必须被常量比较拒绝。不能改变fixed通道去掩盖不可实现性。

若各实际score与理想线性score的误差界为e，则充分条件为
\(L_{a_s}-L_b\ge e_{a_s}+e_b+m_{sb}\)。
误差界必须覆盖存储和实际算术；经验最大误差不是形式统一界。最终仍用原Actor核验实际动作。

固定目标动作表后是一个共享线性/凸可行性问题；允许每状态任选安全动作则是多个多面体的并集。一个表、一个margin内域或一个保守求解器不可行，不能排除全部安全策略。原46,686保护、Fraction外盒和full196 R4仍分别适用。本轮未执行这个额外margin求解器。

## 9. 后续联合拟合冻结协议草案

这一协议尚未执行。2026-12-21 已恢复并核对全部177世界、原H48及原46,686项保护合同；正式可执行协议与源码须独立资格、交root审阅后才拟合。不能用单世界的训练量替代跨世界研究。

### 9.1 数据、基线和选择

复用manifest原世界级划分：old33/train 16世界拟合，old33/validation 16世界选择，余下145世界做冻结后固定审计。全部177世界已暴露，不能称新盲测；Fresh6不读取；禁止随机拆状态行。世界是配对统计单位，同DAG状态不是独立重复样本。

当前单世界在train16之内，不因本轮观察提高它的权重。参考臂固定为真实父、R3和e6，完整SHA见第2节。

主要消融严格为2×2：

| 目标 | 闭式ridge | 同目标Adam |
|---|---|---|
| 未平移的受限Q† | restricted_raw_ridge | restricted_raw_adam |
| 平移后的T† | restricted_aligned_ridge | restricted_aligned_adam |

两组都用受限oracle，避免同时改变oracle动作集合和gauge。V*只作上界诊断。两个ridge端点各配3个固定seed的F64 patch方向范数匹配随机控制，seed为20261221、20261222、20261223。使用NumPy Generator(PCG64(seed))生成147个标准正态值，再按相应ridge落盘后的actual patch范数归一化；两个target复用同seed方向。随机控制再次RN32后的实际范数偏差另报，不事后调整seed或补偿。这样是4拟合端点、6随机控制、3历史基线。只有4个拟合臂参与候选选择；随机臂和R3/e6只作对照，父模型提供原样no-op。

原保护支撑覆盖original49：16个train、16个validation及17个当前audit世界（old33_00_old_00和16个fresh5_exposed16，共7,508状态）。这些是历史固定保护信息，属于候选准入信息；不能声称145个审计世界完全未参与历史构造或选择。其余128个审计世界也早已曝光。本轮禁止读取Fresh6和Fresh64作调参。

### 9.2 同目标二次损失

每个动作只纳入合法行。令n_wa为世界w动作a的合法状态数，M_a为n_wa>0的拟合世界数。两law等权，世界等权，世界内合法状态等权：

\[
\omega_{w\ell sa}=1/(2M_an_{wa}).
\]

每动作总数据权重为1。禁止把非法Q填0纳入训练。令D_a=θ_a−θ0,a：

\[
J(D)=\frac12\sum_{a,w,\ell,s}\omega_{w\ell sa}
[\phi^\top(\theta_{0,a}+D_a)-Y_\ell(s,a)]^2+
\frac\lambda2\sum_a\|D_a\|_2^2.
\]

Y分别为raw Q†和aligned T†。固定λ=10^-3，偏置参与正则，不标准化H、不添加law输入、不改变body。分别计算三个mask对应的Gram：

\[
G_a=\sum\omega\phi\phi^\top,\quad
b_a=\sum\omega\phi(Y-\phi^\top\theta_{0,a}),\quad
D_a=(G_a+\lambda I)^{-1}b_a.
\]

用Cholesky解方程，不显式求逆；失败保留，不事后改λ。保存方程残差、条件数、数值rank。每action的M49=G_a+λI、两个target的b49以及父Q147与实际F32端点独立落盘并纳入全局freeze，供同一参数的原生49×49实现资格；native不新增候选或使用审计挑选。exact Fraction目标与一次转换后的F64拟合目标分别绑定。数值rank不是精确不可行证明。

Adam使用同一H、mask、目标、权重、正则和D=0初态；Torch F64，full-batch真实autograd 1000步，lr=.01、betas=(.9,.999)、eps=1e-8，无额外weight decay。保留初态和1000步，不用审计集选步数。冻结body缓存可共享；若改成Gram二次型Adam，必须标为二次求解器比较，不冒充神经head反向传播。同目标不等于等算力，实际成本分别报告。

### 9.3 存储与原Actor检查

\[
\hat\theta=\operatorname{RN32}(\theta_0+D),\quad
D_{\rm actual}=\operatorname{F64lift}(\hat\theta)-\theta_0.
\]

必须重新读取存储词，显式重算J。原实数闭式最优性不直接属于量化后的候选；Adam落盘J偶尔较小也不违反实数最优性定理。

保留原4×48 head形状，检查所有非Q字面字段、H48、B49、fixed分数、mass和bank。历史缓存来自Python3.14/NumPy2.4.6，当前CPU是Python3.12/NumPy2.3.5；正式实验绑定同一当前数值epoch。每个role实际运行父Actor一次body并观察同次H48，所有臂在这一H上执行原顺序完整4×48 GEMV、固定mask和最小index tie。parent/R3/e6也重新计算当前头、动作和双law DP。旧H和旧值只作单列漂移对照，不能新候选减旧缓存值。选中候选另作完整原Actor回放；一致后才绑定其质量。不得拿3行批量GEMM代替原路径。

正则中心θ0固定为family父checkpoint SHA256 563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86。历史R4和Fraction外盒的legacy parent196中心另外从原SHARED_PARAMETERS.f64le绑定，两者不同。R4必须检验||θ0,Q+D_actual−c_Q,legacy||²+||B_fixed−c_B,legacy||²≤16，不能写成||D||≤4。完整46,686原谓词、原外盒、实际当前epoch原动作保护均保留；原数学合同通过不自动成为当前Actor或NDU证明。

候选全部落盘、源/统计/成本全部绑定后才能验证选择；selection再冻结后才审计余145世界。原保护和两law相对父策略全部状态不退化作为验证准入，R3/e6差值全量另报。多个合格端点先比较min_l(mean_validation_world ΔV_l)，再比较两law均值，再选更小actual patch平方范数，最后固定臂名；均值与范数以精确Fraction比较。这里不是mean_world(min_l ΔV_l)。跨raw/aligned不使用J排序，因为目标和双law不可约残差常数不同；J仅在同target内比较两种求解方法。no-op的两个收益排序量均为0、patch范数0；没有优于no-op的合格端点则保留父模型及原有状态，父已有失败不会因no-op重新通过。

所有失败臂保存，不事后增加λ、训练步数、seed或放宽原guard。输出必须包括完整负root/负状态、原保护失败、原参数域/R4、动作变化、两种价值gap、逐世界值和费用。MSE提升、native数值通过、保护通过和实际价值提升是不同证据。

## 10. NDU：双方在线路径成本和离线成本

设候选与父每次调用费用分别为kθ和k0，且已注册为同一效用单位。原世界的动作/延迟费用已经包含，不能重复扣。定义

\[
C_{\theta,\ell}^{online}(s)
=\mathbb E_{\pi_\theta,\ell,s}\sum_t k_\theta(S_t,A_t).
\]

一般净变化应为

\[
\boxed{\Delta V_\ell^{net}
=V_{\theta,\ell}-V_{0,\ell}
-C_{\theta,\ell}^{online}+C_{0,\ell}^{online}.}
\]

同结构不等于同调用次数。若双方每次调用费都为c，则成本差为c(Nθ−N0)。只有c特指候选每次调用的额外费用时，才可用旧bridge的ΔV(c)=ΔV(0)−cNθ。

一次离线费用Coffline可按预定M个部署episode分摊Coffline/M。M或CPU到效用换算未知时报告符号/阈值，不能填0；root分摊也不能自动套到任意起始状态。

成本化安全优势应使用父净值：

\[
\delta_{\theta,\ell}^{net}(s,a)=
[r_\ell(s,a)-k_\theta(s,a)]
+P_\ell(s,a)V_{0,\ell}^{net}-V_{0,\ell}^{net}(s).
\]

proper下ΔVnet=Nπδnet仍成立。但父动作在新模型下的优势为k0−kθ，不一定为0；这就是第7节非空保证的费用例外。

离线账本需含恢复/核验、H获取、DP标签、Gram、求解/训练、存储读取、完整Actor、验证/审计及失败回滚。共享费用单列；比较单个方法全成本时不能把标签和特征费用从闭式一侧删除。

## 11. 已执行的319状态诊断

本次为已曝光train世界old33_08_train_07，不是新test。world SHA：
f9f118b5931dd7f1e57854c8b02893d08b9fe9657cd6a95c60bc84fc6b67206f。

先冻结协议、源码和22个输入，共1,521,709字节，再执行。真实父/R3/e6使用保存的完整Actor输出和值，不新跑模型；全部原mask/tie、非Q字段、H48和fixed输出原字经过核对。原prepare_law绑定两law，分别计算full与restricted两个oracle。另一个独立实现直接从原始raw_laws构建Fraction边，以递归固定策略求值，不调用原value core。

| 指标 | independent | learned |
|---|---:|---:|
| 父/R3/e6根值（显示值） | 0.46353639195875257 | 0.4628664269159169 |
| 根V*−V†（精确） | 0 | 0 |
| 根V†−Vparent（精确） | 1/144115188075855872 | 1/144115188075855872 |
| 根可改善上界（显示值） | 6.938893903907228e−18 | 6.938893903907228e−18 |
| Q147 gap正/零/负状态 | 33 / 286 / 0 | 33 / 286 / 0 |
| 最大状态Q147 gap | 0.13790680823916343 | 0.1793601582818456 |
| 固定终止损失正/零/负状态 | 37 / 282 / 0 | 37 / 282 / 0 |
| 196个deadline中固定终止损失>0 | 14 | 14 |
| 最大固定终止损失 | 0.03170132407201831 | 0.0018883865812082679 |
| deadline中的Q147 gap | 全部精确0 | 全部精确0 |

两law的full最优动作集合、restricted最优动作集合，在全部319状态均有非空跨law交集；root交集为动作1。这里只得到状态表共同最优的条件，未证明共享Q147权重可实现。

根值的F64显示数会把2^-57增量隐藏，因此必须保留精确有理数。不能写成“精确排除任意Q147增益”；正确说法是：对这个世界的固定两law，甚至全动作状态级oracle的根部毛收益上界也仅为2^-57。任意大于这个数的每episode新增净成本已超过最大毛空间，但实际成本单位和分摊仍须注册。全部状态的局部收益空间并未消失，177世界结论仍需另评估。

主分析计数：4次max-DP、1276次状态更新、3416个动作评分、1408个边项、3190行原Bellman代入。独立核验：10个固定策略递归、3190个状态值、1276行最优Bellman、3828行策略差分、12个root占用恒等式。Actor/head forward/梯度/新权重/新test均为0。主CPU约0.262194秒，核验CPU约0.118602秒；准备复制CPU约0.026966秒。源码撰写和检索未包含在这些科学CPU数字中。

关键绑定：

- PROTOCOL_FROZEN.json SHA：2079ec38edb561d9c3780e20be82397d857a1029636cb3a2cb0000631ccafcef
- diagnose.py SHA：294dd7c009d3f4e1650495e7c776f07179ed601708c515bcef16149d15353bf3
- verify.py SHA：e563b3c83c72628c71b349d71bca7e7901497543c136451ba33817b25a0e84dc
- RESULT.json SHA：79e6c393cd581bf0b27efd36bccdf3b0e19bd1b1544bbd5825dbefc66e2fbdcd
- EXACT_ROWS.json SHA：332358d545d074f7cc3a4f9e4d66ea0105333e1da12316e6e1a55e7c58288271
- 独立核验状态：INDEPENDENT_EXACT_IDENTITIES_PASS。

原件、源码和结果位于本文件旁的q147_single_world_diagnostic目录；原bridge文件未修改。

## 12. 177世界原件恢复入口

最初native-bridge/private/original/preparation/inputs59只直接包含单世界，但case_manifest列出全部177个world和SHA。后续只读检索找到以下明确Library源：

| 文件 | Library ID | 字节数 |
|---|---|---:|
| Hepta_Q147_Fixed177_Actor_Value_Frozen_Preparation_20261220.private.zip | libfile_fde3_f-5030163fc9808191b66a14ae3462d047_8da960a3c0b48191a74898256d846263 | 9,764,944 |
| Hepta_Fixed177_Complete_Original_Results_20261220.private.tar.xz | libfile_fde3_f-b9618be1c25481918d94bcd48d0fa48c_8da960a3c0b48191a74898256d846263 | 14,585,276 |
| Hepta_Sole_E6_Fixed177_Complete_Original_OUTPUTS_20261220.private.zip | libfile_fde3_f-b3b463228e248191b9cdd24172be2769_8da960a3c0b48191a74898256d846263 | 32,723,568 |
| Hepta_E6_227_Full_Input_Group_Records_20261221.private.zip | libfile_fde3_f-3257a8c39c5881919ddd268bb96858dd_8da960a3c0b48191a74898256d846263 | 19,058,465 |

完整preparation的历史记录SHA为4dccf0cdffcaaf26db8879ddb9fcbf18179da9f9dd8169595cbb5949e2c2a135；内部INPUTS_FROZEN为9,645,767字节，SHA eeebbd0138dba41d2e0d197e66aad6e896e48d393054e8dfa5ef460e8e2a7e67，历史曾核414成员。[S8]

完整结果tar.xz历史SHA为5ac814cec5b5787d5507f1a370073467d17d72f3633a77bd461c3d8ada0fa291；旧逐字节收据核2904项pins、2905个tar成员、101,946,091字节原文件。[S9]

e6完整输出历史SHA为9e88158d8df3ad057a1ebaccff02de5b23053913a139187c275e623b78a3adfe。组键包SHA为68e91d1bf1690bbe5487f4b26f809c37b6aa52384238c13789de5d165b18335e；组键不能替代原世界或完整Actor输出。[S7–S8]

本轮已通过Library官方materialization工具恢复preparation、E6完整输出及Common Compile原保护包到recovery_sources。实际重新核对414项preparation成员、2,488项E6输出manifest成员、56项Common成员；177个原world与case manifest全部SHA一致。完整H48共177文件、29,561,856字节，当前数据角色为train16/5,984状态、validation16/7,100状态、audit145/63,900状态。原46,686保护所需8份shared数据、精确有理合同、原判定源码、原common protocol aec32c81…和完整成功result f24225b2…均已恢复和绑定，不重新编译或选择历史witness。当前恢复总表为Q147_Recovery_Source_Map.private.json；联合实验资产在q147_joint_2x2_preparation/ASSETS_FROZEN.json及补充receipt中。

优先只读核对了601614线程的residual_relu597_preparation_v1和0b80线程的residual_all177/root_aware_edit，再恢复缺失归档；没有修改其他线程文件。恢复旧原件不需要重放旧科学任务。

最新main重新核到11ce5c38852a9186db80ffa31c2b8f8c23655600。root-aware实验使用X85的单ReLU WAIT残差，LP与hinge BP；新增语义重接实验A按bank[7]重选已提交标签，B重接Q4/Q5。两者均非固定B49、同一受限Q†的raw/aligned×ridge/same-J Adam 2×2。本轮不把这些旧/并行方法冒充新复现，也不使用其Fresh64结果调参。[P2–P3]

## 13. 独立自审与运行边界

从假设重新核查，本稿需坚持：

1. 所有差分恒等式用同一父策略，双方每law proper。
2. 安全S含父动作需要同奖励/费用；候选额外成本会破坏非空保证。
3. 数值标签冲突、动作交集和共享参数可实现性分别判断。
4. restricted oracle是上界，不是可部署模型。
5. 2^-57严格为正；显示精度不能把它变成零。
6. 一世界上界不能外推177世界或实际金融收益。
7. raw/aligned消融固定同一受限oracle，隔离score gauge。
8. 一个margin内域或固定动作表不可行不等于全部参数/策略不可行。
9. 理想ridge、实际F32存储、原F64 argmax与exact policy value分层验证。
10. no-op不重新认证原父失败；原保护不会被新MSE取代。
11. 全部177已暴露；Fresh64不得用于调参，Fresh6不读取。
12. 源和资产完成独立冻结并经root审阅之前，不运行联合fit。

已执行的只有第11节明确记录的已曝光世界诊断；后续2×2拟合协议尚未执行。

## 14. 来源与归档索引

- [P1] https://github.com/TrillionniumFoundation/hepta-private-ci/tree/fcfd1cc52e9846bf068a4a0627ecb6e83c40423d/research/wsp_action_support_ceiling_20261221_0b80 。本轮完整读取上述四文件，原文副本在prior_support_ceiling；未重算旧结果。
- [P2] https://github.com/TrillionniumFoundation/hepta-private-ci/tree/fcfd1cc52e9846bf068a4a0627ecb6e83c40423d/research/wsp_root_aware_three_arm_20261221_0b80/root_aware_edit 。已读README、FIT_PROTOCOL、fit.py及DATA_LINKS。
- [P3] https://github.com/TrillionniumFoundation/hepta-private-ci/tree/11ce5c38852a9186db80ffa31c2b8f8c23655600/research/wsp_semantic_endpoint_rewire_20261221_0b80 。已读README、candidates.py及数学合同。
- [S1] original_actor_core__original_actor_core.py，SHA c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26。
- [S2] original_value_core__original_value_core.py，SHA b98f3c44bbb181f348d9e25e593ad2d160afbfb6a9ccd1af3d6e3c328e4e1314。
- [S3] public/source/full_actor_value.py，SHA 5da46bff78f32eea5f583e91d1ec12ed49a6463c8932a1179fa96262be76f02b；actor_definitions_export.json，SHA f23c03afcca03ca9d521f7c580742c77c49d977c97b7ffe2ab7c1ef741b186fc。
- [S4] case_manifest__case_manifest.json，SHA 6ac486cb87540b9792377d1688cb7675ded7c34b18036fff45beff6ed24373d3。
- [S5] Hepta_WSP_Execution_Ledger_20261221_4f65.json，已读历史version4，Library libfile_fde3_f-5b086b1cab78819194023a86868b01e0_8da960a3c0b48191a74898256d846263。
- [S7] Hepta_E6_227_Full_Input_Preflight_20261221_ZH.md，Library libfile_fde3_f-89354ad073d48191959df5aa9aacf446_8da960a3c0b48191a74898256d846263，version1，本轮读完整62行。
- [S8] Hepta_Sole_E6_177_Executor_Replacement_And_Recovery_20261220.private.json，Library libfile_fde3_f-9b4587339ee88191853907fd86f49927_8da960a3c0b48191a74898256d846263，version0，本轮读完整119行。
- [S9] ROOT_FIXED177_COMPLETE_ORIGINALS_BYTE_REVIEW.json，Library libfile_fde3_f-adafa80178488191a115663382546699_8da960a3c0b48191a74898256d846263，version0，本轮读完整28行。




