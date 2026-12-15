# 同标签、同tau的最小半径：独立新问题

## 冻结问题与原负结果

保留原父A、捕获local H49、18,655条原可变比较及22,966个原fixed/fixed通过门。仅iid_00/245目标为WAIT1，其余15,065个标签为A；tau=1/65536不变。原R_actual约0.0625的单次LP及排除证书永久保留。

本次另问：
min rho，
c_i·delta >= tau−m_i，
−rho <= delta_j <= rho（j=1..147），rho>=0。
旧固定box不再是本问题的约束。原Frobenius cap1仍是物理候选门；它没有混入这个线性目标。新rho最优不等于最小L2编辑、NDU全局最优或真实机器最小编辑。

旧证书已独审，由同q/beta可得uniform必要半径
63021060702544251209849406626653804310079515180861737 /
390918651844326151217396291756547081424804139289804800。
这只是必要下界，未取得新的可行点。当前准备阶段0新solver、数组读取、候选或模型。

## 任意非负乘子的原约束下界

令lambda_i>=0，b_i=tau−m_i，q=sum lambda_i c_i，N=sum lambda_i b_i。
任何uniform可行delta均满足
N <= q·delta <= ||q||1 ||delta||infinity。
因此q非零时rho >= max(0,N/||q||1)；lambda无需和为1。源码把所选正乘子精确归一到sum1，仅为表达简便，不改变比值。没有positive质量时只给rho>=0。

q=0且N>0是整个固定参考仿射uniform域的排除证书；q=0且N<=0无此排除。不得把普通HiGHS infeasible状态当作证明。不得因uniform不可行直接排除弱标签或first-index域。

归一后beta=sum mu_i m_i，N=tau−beta。q=0时，beta<0还可排除closed-label域；beta=0且严格first-index行有正乘子则可排除first-index域。beta在0与tau之间时，uniform排除仍不能推出标签排除。

原小box半径证明及新minrho下界均只针对原exact m/c。数值LP的RHS最近F64词及<=1e-12系数移除只作提案；原所有H系数与未舍入m都在证书中恢复。原m逐字复用已经封存的Fraction row table，不重新执行A或重造原图；数据生成来源与文件身份单列，不冒称这次又重算了全部父读出。

## Frobenius必要界

Cauchy给N<=||q||2 ||delta||2。若N>0且||q||2>0，则
||delta||2² >= N²/||q||2²。
精确有理数比较N²>||q||2²即可排除Frobenius cap1内的uniform候选。q=0,N>0按全域uniform排除处理。

对更弱的标签域，beta<0且beta²>||q||2²可排除cap1内closed-label。若beta<=0、beta²=||q||2²且严格支持有正质量，则cap1内first-index也被排除。这些只是本参考仿射域的证书，不涉及全部真实F64执行。源码仅从同一q再作147次平方，不增加第二求解或数据扫描。

## 唯一提案与一次编码

使用同一已固定HiGHS adapter，单h.run、simplex、30秒、全部model/options回读。原18,655行加294个box线性行，共18,949×148；rho列非负无上界，delta列自由。没有第二solver、GET dual ray辅助求解、尺度搜索或目标重选。

仅在原精确证书没有排除所注册uniform/Frobenius域、并有一个有限value_valid点时，编码一次147Q词：父F64加该点的delta，canonical/gzip往返，actual delta=Fraction(newword)−Fraction(oldword)。不clip回旧半径，不改B49或任何非Q字段。

随后用原row table与H验证所有原约束，分别报告first-index与tau门。若uniform成立，actual Linf半径是这个新LP的可行上界，与精确下界之差只称minrho次优性上界；差为0才证明该参考目标精确最优。即使参考几何成立，actual delta范数平方>1也拒绝物理候选。

## 物理前向和结论边界

本程序0完整forward，accepted始终false。几何与Frobenius通过后才可另冻结一次同local M的15,066候选forward，0新A。继续要求H49全部原词、完整mass-bank有序hash、B/logit/terminal词、mask和全部目标action一致；实际score词margin固定sigma=1/131072，不作为推定全域舍入界。

未来前向协议必须显式改为“本次actual radius记录+Frobenius cap1”，不能继续套旧0.0625 box，也不能暗改旧协议。其余tau、sigma、标签、非Q保护和价值转移条件不变。动作表通过后只转移已封存反链/PDI价值证据，不新做DP或声称新留出泛化。

没有全域原NumPy H/terminal恒定性或误差e时，上述必要/充分/不可行均限定reference affine。候选实际完整前向是另一种可直接验证的证据。
