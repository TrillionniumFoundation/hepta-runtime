# 独立数学审阅：保护子空间闭式解与末端接线

状态：PASS_CONDITIONAL_MATHEMATICAL_SCOPE。审阅仅为证明与源码逐字阅读；无新数组扫描、资格、rank、solver、forward、DP或候选。

## 1. 保护子空间的 ridge 公式

已全文阅读 root report 第4节：commit d3b0c8c390acca23ffd27479396ae88b1b885a24，examples/wsp_latest_method_record_audit_20261215/REPORT.zh-CN.md，blob bd0b864dfd67913ee99c1be89be6ab5df5a483ef，10556 B，SHA256 173a8f12ff36db78f1cfffc3b6b914a21ca9a8b6ba83b95fc04ef3d49fc3f6da。

令 P∈R^(m×d)，K∈R^(n×d)，Δ∈R^(d×r)，V∈R^(n×r)。取 U 为 ker(P) 的正交基，N=UUᵀ=I−P⁺P。可行 Δ 唯一写为 UZ，原问题变为

    min_Z ||(KU)Z−V||²_F + λ||Z||²_F, λ>0。

其严格凸正规方程给
Z=((KU)ᵀ(KU)+λI)⁻¹(KU)ᵀV
 =(KU)ᵀ((KU)(KU)ᵀ+λI)⁻¹V。
乘U即得 root 的 Δ*=NKᵀ(KNKᵀ+λI)⁻¹V。因为G=KNKᵀ半正定，G+λI正定，秩亏的P或K不构成反例。

残差 KΔ*−V=−λ(G+λI)⁻¹V 正确。λ=0时 range(G)=range(KU)，故精确可达等价于(I−GG⁺)V=0；可达时 NKᵀG⁺V 是保护子空间中的最小Frobenius范数解。λ=0一般不能继续用普通inverse或声称唯一解。

## 2. 中心在 b_A 的 Belief 公式

对于 min_{Db=0} ||Kb−y||²+λ||b−b_A||²，N应是ker(D)的正交投影。任意可行b有

    ||b−b_A||²=||b−Nb_A||²+||(I−N)b_A||²。

令b=Nb_A+u、u∈ker(D)，对上一公式代入目标y−KNb_A，得到
b*=Nb_A+NKᵀ(KNKᵀ+λI)⁻¹(y−KNb_A)，与root一致。

必须区分Db=0与D(b−b_A)=0：如果父b_A本身不满足不变性，后者只保持其既有类内变化，不能修成前者。N必须是正交投影；若bias不惩罚、样本加权或罚矩阵不同，需重新推导，不能套此式。

这是固定H、精确实数、平方拟合的全局唯一解。它不自动保持first-index、CE/Brier、收益、风险或原F64词；实际实现应解线性方程而非显式形成逆。

## 3. 末端反链与FSD

已读 root terminal theorem：commit b9db01727e7bd7b0398f2a8823910129eee426e2，blob ef40801eb333ce287717252efa12cefda44ddfb8，5702 B，SHA256 0ccdf91f37ea6c9961485348a5acf6a5d06a84329ee5f5940ee57cd89ad94fd6。

候选在tick6反链T外动作保持A时，任何路径在到T前的动作及转移一致，因此每law的进入占用不变。完整原存储reward的差乘原占用即可给根primary差；若原reward先经过F64舍入，不能将其等同于精确2p−1而省掉词误差。

对于同一条件状态、同一前缀费用c、非STOP方向翻转，净结算为±1−c。若原正确率q≤1/2，新正确率1−q≥q，CDF只在两原子之间降低，所以FSD成立。相同前缀/到达测度混合保持FSD，进而保护所有单调效用和全部lower-tail CVaR。严格均值增加还需正占用且q<1/2。若前缀费用不是状态的充分统计量，须对同一联合进入测度M(s,c)条件化，不可只混合状态边际。

STOP相对共同已付费用是确定−c；减去该共同平移后才是0。从非正均值赌注到STOP的递增凹占优可用Jensen。STOP到非确定提交的均值改善不保证极端尾部改善。纯翻转定理也不覆盖提前提交而改变前缀的全时刻臂。

## 4. 原risk.py的准确范围

原风险源码 6476 B，SHA256 1fee1a7f472339d983850c0491a9a06d469c691ae293fa1e9e3974ea982e6266。它确实以stored posterior的correct质量构造+1−current与−1−current两点Bernoulli，STOP为−current；不是把posterior均值放为单原子。它再沿原normalized edges混合，并检查

    risk_mean = stored_reward_and_fee_value + fee_eta + reward_roundoff − current。

因此可在两条冻结posterior-law下使用上述条件分布定理，但仍不是未知真实环境Y的经验证结算分布。原计算中的费用累计词、逐边stored fee及reward舍入修正必须完整保留，不能把修正项删掉后声称精确相等。

## 5. 本次不作的经验结论

没有声称D满秩，或bank[7]更接近teacher；没有运行两臂或承诺收益。全部原32场景为已暴露development。上述证明说明应该测什么和怎样证伪，不把来源假设改写成实验成功。
