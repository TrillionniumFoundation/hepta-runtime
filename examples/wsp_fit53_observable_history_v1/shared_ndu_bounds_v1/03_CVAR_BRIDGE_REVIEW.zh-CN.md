# CVaR 数学桥的独立静态审阅

只读根的 [MATH.zh-CN.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/a8137afad2c7653937d5227b43841b24654d7420/examples/wsp_cvar_hia_bridge_v1/MATH.zh-CN.md)，blob268034d840b1e70c87c260bf99e12db9005c2af5。未复跑8个精确反例、4个拒绝资格，未执行tail_math/native或真实graph。在明确假设下未发现数学错误。

## 阈值和原子

对0<alpha≤1，

$$
\phi_\pi(\eta)=\eta-\alpha^{-1}E_\pi[(\eta-Y)_+],\qquad
C_\alpha(\pi)=\max_\eta\phi_\pi(\eta).
$$

左/右导数分别为1−P(Y<eta)/alpha和1−P(Y≤eta)/alpha，故P(Y<eta)≤alpha≤P(Y≤eta)给最大点。边界原子应切分所需质量，不能用简单E[Y|Y≤VaR]代替。

单个eta只给完整CVaR下界；单个phi的上界也不是完整CVaR上界，除非证明阈值最优或完整覆盖。

## 混合law与逐law风险

law按固定pi在episode起点抽取后不变，sum pi=1，混合风险需要共同eta：

$$
C_\alpha^{mix}(\pi)
=\max_\eta\sum_l\pi_l\phi_{\pi,l}(\eta)
\le\sum_l\pi_l C_{\alpha,l}(\pi).
$$

理由是max(sum)≤sum(max)。再最大化共享policy，仍有混合最优≤共享policy的平均逐law风险最优≤各law独立最优的加权和。

右侧是合法的较松上界，不是真实混合CVaR。比较改善时baseline也须保持同一目标：候选平均逐law上界减baseline平均逐lawCVaR，未必是混合改善上界，因为减去的baseline可能偏大。

若目标正式定义为平均或robust逐law CVaR，各law独立eta合法；eta是分析阈值，policy的y仍共享。但不能无说明换成混合目标。

## HIA误差式

若w/S近似sigma*H、误差绝对值≤E，则

$$
\eta+\frac{w/S-E}{\alpha\sigma}
\le\phi(\eta)\le
\eta+\frac{w/S+E}{\alpha\sigma}.
$$

式子正确，误差放大1/(alpha*sigma)。对g=floor(Sq)，将误差分解成(g/S)*子误差+(q−g/S)*原真实子值+逐边舍入，可得原文递推；B=sigma*M必须真约束原缩放短缺。逐边舍入项还依赖绑定ABI的舍入及无溢出前提。

本审阅未重核image/ABI或真实witness，不能称新native资格。左端可作完整CVaR下界；右端仅上界该phi。原桥保留global_CVaR_upper=null是正确边界。

## 一阈值的安全不降门

若baseline的eta0已被证明满足分位条件，则phi_base(eta0)=C_alpha(base)。证明candidate的phi(eta0)≥该完整baseline风险，足以保证candidate CVaR不降，无需证明eta0对candidate最优。

只有两个phi下界时，比较其大小不足以证明CVaR不降。一般应要求candidate单阈值下界≥baseline完整CVaR上界。此为后续充分门推导，不修改旧门或新32协议。

0资格复跑、0真实数据、0solver/native/model；尚无新风险数值。
