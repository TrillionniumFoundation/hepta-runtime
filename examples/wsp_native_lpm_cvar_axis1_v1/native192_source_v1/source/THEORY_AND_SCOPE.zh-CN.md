# Axis proposal 1：新的固定策略原生 primary/LPM/ES0 证书

## 固定对象与新增工作

对象是已完成完整 Actor 验证的 axis proposal 1：READ bias 原词 bf8480383956717e，gzip 162368 B，SHA256 cce00df90ac3363ba777d1c0cea4491c91a9d64ce0d64ae6bdf580f95e8e17c0；canonical SHA256 84686df0b9716ab436078484f54b2e5da7c273e9201e66574e1cf962f9763ee3。原实际 H 为 1a27ae6211a-10ced-1e343，RESULTS SHA256 2205f4973f15035c21d457689d67fefa1a67ee73dda529fb35d45957ea7bc017；原实际源 commit 5184a2b74c246303ac8f100f60e44f7503f4bf93。

本轮只准备源码，未运行。拟新增恰192次原生 fixed-policy DAG 求值：32个原世界×2条固定law×primary、LPM(tau_A)、ES0三目标；共90396个输出状态值。主机只读原图、原完整 actual actions、原 value/risk/atoms，并作逐行代入/编码/证书算术；0新 forward、hidden capture、checkpoint decode、参数修改、训练、solver、图构造、价值DP、风险分布DP、native build、旧资格重跑。

原B4的既有192个数值结果不是此候选的证书。本包仅复用同一已资格镜像、ABI、固定尺度及一般误差定理；每个新packet、actual action hash、终端目标、native输出和组证书都必须来自 axis1 的原实际记录并重新绑定。

## 实际策略与参考分叉

原axis1有1个状态的actual/reference动作不同。新管线始终读取ACTUAL_FORWARD中的proposal1动作，用原F64 score和原合法mask复核first-index。不得用SELECTED_REFERENCE_ACTIONS替换实际策略，也不得要求二者全相等来掩盖分叉。原根主值恰与参考相同不是逐态策略相等证明。候选0、旧B4和PG4都不参与这次新的native调用。

原执行完整232角色、45198predict、128value和128risk的身份经H终态、owner、原请求/GO、31文件科学源码闭包、profile及原manifest链接认证。本轮必要数值读取为不变的原166角色和新actual103角色；其余原科学执行依赖已发布的受信执行链，不把哈希称为签名或重新证明未重跑的BLAS。

## 三种固定策略packet

K=2^32、S=16、alpha=1/20，全程预先固定。所有动作均用原actual proposal1。终端STOP、SUBMIT4、SUBMIT5成为没有后继的terminal；continuation每状态恰一个合法action，native不在多个动作间优化。每条原完整存储行先用精确Fraction归一化，保留边序和重复child，再逐边floor(Kp)。缺失质量通向价值0的cemetery。所选图仍严格倒序DAG，每边tick加1，剩余h≤6。每row≤64边，state≤1024、actions≤4096、edges≤8192。

primary的瞬时量是原stored terminal reward或负的原归一概率加权stored fee；预测Q从不作为reward。奖励经S缩放后signed nearest-even成Q32整数。检验所有原合法动作折叠reward绝对值≤4，全部A和axis1原V逐行Bellman代入残差必须为0。这是对已有V的代入，不执行新的主机DP。

风险随机变量X是终端posterior Bernoulli±1减完整terminal charges；STOP是单原子−charges。对固定tau，终端LPM目标是各个原子的hinge期望，不是对条件均值取hinge。continuation LPM/ES0即时reward精确0，因为全部费用已计入terminal charge，不能再减edge fee。ES0就是tau=0的LPM。原逐态mean关系V+eta+terminal_reward_roundoff−current_charge，以及stored_fee=terminal_charge−current_charge+eta，必须逐项保持。

## 误差区间

沿用已审的原系数/量化/逐乘RNE统一界。primary第h层的原单位半径为

E_primary(h)=S/K×[(h+1)/2+63h(h+1)/8+64h/2]。

h=6时为8420/K。LPM所有terminal目标必须在[0,4]，continuation0，故无须primary的逐时reward累积项：

E_LPM(h)=S/K×[1/2+h(63/4+64/2)]，

h=6时为4592/K。该式已计入native每条乘积的nearest-even误差，不再重复加旧通用内核界。所有界只针对本次精确归一化stored coefficients及固定策略；不代表未知真实law/市场误差界。

预先定义的精确零规则不依赖已看到的风险margin：terminal g精确0；continuation0且每个原正概率后继也满足零规则，则原实值LPM和native整数值均严格0。倒序布尔归纳在native之前完整计算，事后仍检验输出W=0。原生W=0本身不允许删误差半径。两种LPM共128个布尔归纳、60264行。

## 混合、CVaR与接受范围

每个split/law先将原A的16个完整根分布各按1/16混合，再取最小累计质量达到alpha的原子tau_A。这个threshold对整个组固定，不能改成逐world quantile，也不按候选风险margin调整。

对任意候选分布，lower-CVaR_alpha(X)=sup_tau[tau−E(tau−X)_+/alpha]。因此native给候选LPM组均值上界U_LPM后，
CVaR_axis1 ≥ tau_A−U_LPM/alpha。
将此下界与原A混合分布的精确CVaR比较即可得充分非降证书。tau_A无需为候选最优分位；若界不够，只能UNRESOLVED，不能换tau或重跑。

primary四组均值区间由各16根区间平均，equal64主目标区间为四组再等权平均。严格总主收益下界>0、四组primary下界≥0、四组CVaR下界≥A、四组ES0上界≤A同时成立才给CERTIFIED_FIXED_LAW_AXIS1。执行完成与证书通过独立；允许完整192返回但证书UNRESOLVED。原实际五门结论不被覆盖。

这不是逐状态或每根非降条件，不是三bias联合最优、实际浮点全轴最优、未知law收益、fresh holdout、pocket4 ModernBERT或生产adoption证明。

## 权威和生命周期

复用48544B镜像318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5 / wspndu_q32dag_f10；原78-call和ROG3ABI的完整RESULT/COMPLETE/外部接受绑定仍核验，但均不重跑。当前CPython3.12.16 ELF869ff4...、CPU0沿用原合同。

每个FFI前先持久INTENT，完整uint64返回/未改input/output/证书均保留，未知不重发。所有192packet先完整准备，再唯一顺序调用。60s科学验收、60CPU/512MiB；100s child alarm；旧owner112s TERM/114s KILL/120s reap与150s外层仍原样。任何输入、幅度、路径、字节、预算或返回错误保留部分和失败，不换候选、不改尺度、不加资格。
