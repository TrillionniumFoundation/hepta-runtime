# 可移植性证明义务：从平台数值包围到原生 margin 门

本文给出一个**条件性推导**：如果获得了来源明确、已证明覆盖目标平台的 H、terminal/logit 与机器运算误差区间，如何用现有 WSP28 单行内核验证同一个实际参数修改。本文没有获得这些误差界，没有实现全网络区间 forward，也没有运行新模型。

WSP30 的观察 SHA 不同只证明字节身份不同；**SHA 不提供任何 \(\varepsilon\)、ULP 上限或误差分布**。版本、CPU 或 libc 的差异也不能替代数值误差证书。以下方法不能绕过原 WSP28/WSP29 的身份门：若改用新平台区间，必须单独冻结新协议，并保留原失败与旧 expected SHA。

相关现有契约见 [WSP28 integration](../wsp28_native_affine_margin/INTEGRATION_PROTOCOL_FROZEN.json)、[整数域](../wsp28_native_affine_margin/contract.py)、[区间参考](../wsp28_native_affine_margin/reference.py)、[原比较/完整 forward 门](../wsp28_native_affine_margin/vendor/run_margin.py)。

## 1. 先固定对象，再谈误差

对一个原状态 i，令合法 target 为 t、竞争动作为 j。target 来自原冻结动作表及 action map，不能在观察新 H 后重新挑选。以下前提必须单独核对：

- 母本与候选的序列化身份、Q147 支持、B 及其它参数未变；
- 实际修改始终为存储字的精确差
  \(\delta=\operatorname{Fraction}(\theta_{\rm new})-\operatorname{Fraction}(\theta_{\rm old})\)，不是先浮点相减再转 Fraction；
- 状态对应、mask、动作编号与最小索引 argmax 语义保持一致；
- 全部需比较的分数有限；NaN/Inf 不属于此证明域；
- 平台集合、输入状态集合、数值执行路径和区间来源已声明。

若状态枚举或 mask 本身不同，必须先证明对应关系；单纯给 H 增加误差区间不能自动修复状态合同。

## 2. 同一个 H 决定 A 与 b

令 \(h\in\mathbb R^{49}\) 表示 augmented hidden48+bias，最后坐标为 1。Q 动作集合 \(E=\{1,2,3\}\)，母本行是 \(\theta^0_a\)。定义参考分数

\[
s_a(h,\tau)=
\begin{cases}
(\theta^0_a+\delta_a)^\top h,&a\in E,\\
\tau_a,&a\in\{0,4,5\}.
\end{cases}
\]

STOP 的 \(\tau_0=0\)。两个 submit 的 \(\tau_a\) 依赖未改写的 B 与平台 hidden，**B 参数不改不等于 terminal 数值跨平台不变**。

令 \(\delta\) 按三个 Q 行拼为 147 维。对比较 t−j，A 在竞争 Q 块放 \(+h\)，在 target Q 块放 \(-h\)，其它块为零；b 使用母本 Q 的精确点积及相应 terminal 值：

\[
b=
\bigl[\mathbf1_{t\in E}(\theta_t^0)^\top h+
      \mathbf1_{t\notin E}\tau_t\bigr]
-
\bigl[\mathbf1_{j\in E}(\theta_j^0)^\top h+
      \mathbf1_{j\notin E}\tau_j\bigr].
\]

于是参考 margin 精确满足

\[
M^{\rm ref}_{tj}=s_t-s_j=b(h,\tau)-A(h)\delta.
\]

这里 A、b、terminal、不同动作的 H 都有关联。把它们包进独立区间的笛卡尔积是**扩大真可达集合的外包**，不是宣称实际变量相互独立。只要每次真实执行对应的同一组 A、b、\(\delta\) 都在该外包中，得到的下界仍可靠；失败可能只是区间过宽。

例如两个 Q 相比时，可先用共同 h 合并
\((\theta^0_t+\delta_t-\theta^0_j-\delta_j)^\top h\)，以保存抵消关系。若先分别包围 b 与 Aδ，通常更保守，但并不因此失去 soundness。不能将独立箱体的最坏角点解释成真实网络一定能到达的状态，也不能由拒绝推出该编辑不可达。

## 3. 构造区间包围的责任在宿主

若已经证明 \(h_k\in[\underline h_k,\overline h_k]\)，可用存储的精确 \(\theta^0\) 做有理区间点积，构造 b 的包围。A 的各坐标为对应 h、其相反数或零；负号必须交换区间两端。

固定 \(\delta_k\) 自身是精确有理数，理论上为单点；编码到 Q29 时再向外取整。所有中间运算须用精确有理运算或已证明 outward rounding，不能把 NumPy 的 nearest 舍入结果直接标成上下界。

terminal 可以采取两种一致的记账方式：

1. **直接包围实际机器 terminal 分数** \(\widehat\tau_a\)。将该机器值包围放进 b，此后 terminal 的附加误差记为零。
2. **包围理想 terminal 函数** \(\tau_a\)，另给机器实现相对它的误差区间。该误差在最终 score 门中计入。

不能混用这两种定义而漏计，或对同一误差重复计数。

无论哪一种，H 的包围需要覆盖实际 represent、forecast、hidden 计算的作用；仅证明最后一次点积的误差并不等于已经证明 H 的包围。

## 4. 接入现有 WSP28 区间 ABI

令 \(P=2^{29}\)、\(D=2^{58}=P^2\)。对每个已证明区间，宿主向外编码：

\[
\underline a^{\,q}=\frac{\lfloor P\underline a\rfloor}{P},
\quad
\overline a^{\,q}=\frac{\lceil P\overline a\rceil}{P},
\]

\[
\underline d^{\,q}=\frac{\lfloor P\delta\rfloor}{P},
\quad
\overline d^{\,q}=\frac{\lceil P\delta\rceil}{P},
\quad
\underline b^{\,q}=\frac{\lfloor D\underline b\rfloor}{D},
\quad
\overline b^{\,q}=\frac{\lceil D\overline b\rceil}{D}.
\]

内核原有整数域要求 n≤147、全部编码 A 端点在 [-1,1]、delta 端点在 [-1/16,1/16]、b 与输入 margin 在 [-16,16]。超域必须拒绝，不能截断、饱和或把原始区间裁小来换取通过。只有事先独立证明真实值也落在某已知域中时，取两个真实外包的交集才合法。

内核计算各项四个端点乘积的 min/max：

\[
L=\underline b^{\,q}
-\sum_k\max_{a\in\{\underline a_k^{\,q},\overline a_k^{\,q}\},
             d\in\{\underline d_k^{\,q},\overline d_k^{\,q}\}}ad,
\]

\[
U=\overline b^{\,q}
-\sum_k\min_{a\in\{\underline a_k^{\,q},\overline a_k^{\,q}\},
             d\in\{\underline d_k^{\,q},\overline d_k^{\,q}\}}ad.
\]

所有乘积和输出都精确位于 Q58 网格。在原已资格化整数语义与合法 ABI 输入下，有
\(L\le M^{\rm ref}_{tj}\le U\)。原溢出证明仍适用：
单项整数绝对值≤\(2^{54}\)，
结果绝对值≤\((256+147)2^{54}<2^{63}\)。
扩大输入区间宽度不改变此证明，但不得扩大端点域。

令 \(w(I)\) 表示区间宽度。当前域内可用

\[
w([L,U])\le w(B^q)+
 \sum_k\left(w(D_k^q)+\frac1{16}w(A_k^q)\right).
\]

该式利用 \(|a|\le1,|d|\le1/16\)；它是保守宽度界。原 WSP28 “所有输入是点值的最小向外编码”宽度结论不能直接套到已经含平台不确定性的宽区间。应记录本次实际输入宽度和输出宽度，而不是继续写原点值的约 \(2.91\times10^{-7}\) 作为统一误差上限。

## 5. 把机器 forward 误差加到 gate，而非掩盖在容差里

对每个动作，声明与第 2 节参考分数一致的机器误差：

\[
\widehat s_a=s_a+e_a,\qquad
e_a\in[\underline e_a,\overline e_a].
\]

若 b 中 terminal 已经是实际机器值包围，则相应 terminal 的 e=0。Q 的 e 必须针对**候选存储行** \(\theta^0+\delta\) 的实际点积+bias 执行，不能直接使用母本 head 的误差代替。

于是机器 margin 满足

\[
\widehat s_t-\widehat s_j
\ge L+\underline e_t-\overline e_j.
\]

若要求机器 margin 至少 \(\gamma\)，只需原生下界满足

\[
L\ge c,\qquad
c=\gamma-\underline e_t+\overline e_j.
\]

可以将 \(c\) 向上编码为原内核的输入 margin：

\[
M_{\ge}=\frac{\lceil Dc\rceil}{D}.
\]

在对称误差 \(|e_a|\le\varepsilon_a\) 情形，c 就是
\(\gamma+\varepsilon_t+\varepsilon_j\)。
这些 epsilon 必须来自证明，不能由一次 observation 差值、经验 tolerance 或包版本猜出。

原 WSP28 对 1500 条 editable 比较的理想门 \(2^{-16}\)，与原完整机器 forward 的门 \(2^{-17}\)，是两个不同要求。若下一协议要同时保留两者，需要同时证明
\(L\ge2^{-16}\) 与
\(L+\underline e_t-\overline e_j\ge2^{-17}\)，不能把二者混写为同一个 margin。其 native margin 可取两个必要下界要求的最大值再向上编码，仍须通过输入域检查。

## 6. 严格/弱 tie 按原动作索引执行

原 argmax 取最小合法索引。因此 target t 胜过竞争 j 的充要逐对条件是：

- \(j<t\)：要求 \(\widehat s_t-\widehat s_j>0\)；
- \(j>t\)：允许 \(\widehat s_t-\widehat s_j\ge0\)。

不能对所有 fixed terminal 行擅自附加统一正 margin，也不能把严格不等式改成≥0。若只要求原 tie 规则，令
\(c_0=\overline e_j-\underline e_t\)。由于 L 在 Q58 网格上：

\[
M_{\rm weak}=\frac{\lceil Dc_0\rceil}{D},
\qquad
M_{\rm strict}=\frac{\lfloor Dc_0\rfloor+1}{D}.
\]

原内核的 \(L\ge M\) 比较即可分别给弱/严格充分证据。这不是新增经验 epsilon；strict 使用“严格大于 c0 的下一个网格点”。极小真实正 margin 可能因区间/网格宽度无法通过，这只能标为未证，不能改成已发生 tie 或不可达。

若已经要求正的机器 margin \(\gamma>0\)，其≥γ证据同时满足严格 tie 条件。所有比较仍须绑定原 mask 与目标/竞争索引。

## 7. B、logit 与全部 1284 条固定比较

本案例原比较分成 1500 条至少含一个 Q 的 editable 行，以及 1284 条仅在 STOP/submit0/submit1 之间的 fixed terminal 行。Q147 的修改对后者没有直接参数项，但新平台 H 的变化会传到 B 的 logit、sigmoid 与 terminal 分数，因此后者不能复用旧平台检查的结论。

对未改写的 Belief 行 \(\beta\)，需要先包围

\[
\widehat\ell\in \sum_k\beta_k[\underline h_k,\overline h_k]+E_B,
\]

其中 \(E_B\) 是该平台实际 B 点积与 bias 执行的已证明误差。再将 logit 区间经 clip、sigmoid 和 terminal 映射向外传播，或直接提供实际机器 terminal 区间。

理想函数 \(\phi(\ell)=2\sigma(\operatorname{clip}(\ell))-1\) 单调且 Lipschitz 常数不超过 1/2，因为 sigmoid 导数≤1/4，clip 是非扩张的。这只控制**理想数学函数对 logit 变化的敏感度**，不证明 np.exp、除法或最后乘减的机器实现误差。

若参考与新平台的机器 terminal 分数分别相对该数学函数有已证明对称误差 \(\eta_{\rm ref},\eta_{\rm new}\)，才可写

\[
|\widehat\tau_{\rm new}-\widehat\tau_{\rm ref}|
\le \tfrac12|\widehat\ell_{\rm new}-\widehat\ell_{\rm ref}|
+\eta_{\rm new}+\eta_{\rm ref}.
\]

不能直接对缓存的机器 terminal 值套用 1/2 Lipschitz 而把两端实现误差当零。用数学函数端点生成有理区间时，也必须有认证的端点包围，不能将普通 math/NumPy 近似输出直接转 Fraction 后称为数学上下界。

对每条 fixed terminal 比较，可令 n=0、b 为 \(\tau_t-\tau_j\) 的已证明区间，再按第 5、6 节设置机器误差和 strict/weak 门。现有 WSP28 内核支持 n=0，因此不需要为了表达该比较而发明假 Q 系数。但**原冻结 integration 没有因此自动执行这 1284 次区间调用**，新增整合仍需单独协议。

STOP=0 可直接使用精确点值；两个 submit 的共同 p/logit 相关性可以保留以收紧区间。若独立外包丢失相关性导致拒绝，不能反过来认定真实比较失败。尤其是原本依靠精确 tie 的 STOP 行，任意小但含双符号的不确定区间都可能无法给出原 tie 证明；不可据此要求修改权重或偷偷改 tie 规则。

## 8. 尚需完成的数值证明

机器误差可以来自已验证的实际运算图、每步正确舍入包围、经验证的函数库界或覆盖声明域的整体区间实现。需要明确包括：

- multiply、add、FMA、归约顺序和 bias 加法；
- rounding mode、subnormal/flush-to-zero、overflow/underflow 与非有限拒绝；
- forecast/conditioning 的分母正下界和归一化误差；
- 实际选用的 tanh、exp/clip/sigmoid 路径；
- 若涉及 independent graph，还包括 ndtr、expm 及概率/费用构造。

本文不给这些环节填写未证明的常数，不假定所有平台数学库都正确舍入，也不把普通 BLAS 误差经验值当全网络保证。CPU flags 与库 hash 是身份和排查证据，不能自行生成上述误差证书。

同一份区间证据应覆盖候选的实际完整执行。若原验收还要求 terminal 存储字与其绑定母本保持相同，或要求完整模型 action/score 的指定序列化身份，仅有区间动作门不足以证明这些更强的逐位性质。

## 9. 动作可移植不等于 NDU 价值可移植

即使全部 1500+1284 条比较都通过，也只是对已声明状态证明了同一固定 target 策略的机器行为。只有原 transition/reward/fee 图、状态关联、基线策略及值的身份也保持，原相应 Fraction 价值/保留证书才可能直接沿用。

若 posterior、transition、reward 或 fee 的平台数值也改变，需要另给其真实包围并重新证明相应策略的价值界，或在独立协议中绑定新的点图重算。不能用 score margin 抵消图身份不匹配，也不能用“动作一样”推导任何未知 law 或线上收益保证。

既有单行 Bellman 区间内核可成为这种新价值证明的一部分，但宿主仍需承担整个 DAG、子状态界、基线、同时改动作的证明条件与域检查；这不在当前 affine-margin 内核的结论范围内。

## 10. 条件性结论

只有以下链条全部成立，才得到本有限状态/声明平台集合上的保守动作证明：

1. 原状态、target、mask、母本和候选存储身份固定；
2. 实际 H/terminal 与候选机器运算被有来源的区间覆盖；
3. A、b、实际 delta 的 outward 编码包含真值且满足原生整数域；
4. 原生下界加上正确记账的机器误差，通过全部 editable 与 fixed terminal 比较；
5. 严格/弱门按原索引规则执行，全部 score 有限。

区间过宽、超域或严格 tie 未证，都应保留为“未证/拒绝”，不能改写成模型不可达，也不能将原失败改写为通过。价值、未知 law、未来数据和生产采用仍是独立义务。

