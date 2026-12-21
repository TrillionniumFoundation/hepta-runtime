# PRICE W1／ACT0 联合研究：下一步几何与浮点补偿准备

**状态：仅源码、字节绑定与静态合同。新的SVD、Torch前向、候选、拟合、原生调用均为0。** Phase B与既有PRICE F32 apply/undo已经分别完成，不在本包重跑。

## 1. 具体研究目标和数据范围

旧14个唯一终层读出在480条已曝光历史行上都为28/480，而旧训练32拟合后固定的先验/校准输出为193/480。终层CE下降没有产生答案改善。选项固定成分可能压过样本差异，但这不是已经证明的缺陷原因。

本研究只以**原32条PRICE拟合行**定义上游方向，以**原40条ACT行**作为后续行为恢复锚点。480只允许在所有新参数、步数和候选冻结后的独立历史描述中使用，不能进入均值、子空间、半径、alpha、停止点或候选选择。

目标分两层。首先，测量能否以较小的W1改变量削弱训练集的七选项固定均值对比，并同时保留同选项下的样本变化。随后，对一个事先冻结的W1修改，检验能否利用ACT0结构恢复40个锚点的ACT路径。均值抵消不等于状态信息恢复；恢复ACT输出不等于提高收益，不能强迫ACT来制造收益。

选项均值混合了选项文字、位置及该32行的状态分布，不能预设它就是应删除的错误。新几何输出必须同时报告该方向对样本变化的影响。

## 2. 已恢复且逐字核对的原件

| 原包 | 大小 | SHA256 |
|---|---:|---|
| 两族几何完成包 | 4,788,230B | 72f6012c213000ef1f4653cfb279c201833d384e2a4be7f6cd20fd48aed4c81a |
| scorer1 CPU基线完成包 | 8,942,762B | bfa427ba35d9693e518cf97da1c628b9db9844a2fb5b584eae32ecd0b422b838 |

两包内部清单分别199项、1369项，已全SHA/大小核验。几何缓存NPZ SHA为0c29c90f5ac24de35f8d36922d8e5180986c1caa2163a4698b0a34377d43eeab。本次直接复制其中原NPY成员C、mu、mu_bar、WC，没有重新生成、舍入或转码。

CPU基线保存了72行scorer.1 pre-GELU、72行scorer.3输入、72行PRICE logits、40行ACT logits。它**没有保存ACT0预激活或同次CPU四统计向量**。后两者只能在新的获准事件中由原CPU尾图和已保存CPU PRICE logits得到；它们是需要计数的新头运算，不需要encoder，也不允许GELU反演。

完整ACT0为256×772 F32，790,528B，SHA30d572b3ec5c83193523482ce464bf0543f009e94ec5aa273a9ba08a00e82a0a；偏置256 F32，1,024B，SHAc9fafd21b6fe25300b35881a100e2fdd3764370b506ef0de0290e65cc7d7a5b2。原F16字和精确提升绑定均存在。当前原六tensor adapter为94a8a227…的完整9,988B源，新研究不覆盖它或任何线上文件。

## 3. 先审的唯一几何事件：仅保护训练均值

完整可审源位于mu_geometry/source，合同为mu_geometry/CONTRACT.json。它要求独立root release；当前没有release或run目录。

令原32行的七个scorer.1输入为 \(X_{ij}\in\mathbb R^{768}\)，已经是原LayerNorm输出。令
\[
\mu_j=\frac1{32}\sum_iX_{ij},\qquad
\bar\mu=\frac17\sum_j\mu_j,\qquad C_j=\mu_j-\bar\mu.
\]
复用原缓存的上述量及 \(T=W_0C\)。W0按原F32 base、B、A存储字提升到F64构造，scale=1，原LoRA只作用于0..3行。这是明确的理想参数模型，不冒充原未合并F32函数。

移除先前280个ACT PRICE输入的硬表示约束，只保留 \(D\bar\mu=0\)。令
\[
R=(I-P_{\bar\mu})C,\qquad D=-TR^+,\qquad
\text{剩余固定对比}=T-TR^+R.
\]
若均值向量为0，约束为空。精确实数中完全抵消的条件是 \(T=TR^+R\)；实现只报告截断F64残差，不提供精确可行性证明。

仅计划一次实际768×7 SVD，阈值固定为
\(128\epsilon_{64}\max(768,7)\max(\sigma_{\max}(R),\sigma_{\max}(C)_{\rm old})\)。
原C最大奇异值取自已保存结果，不重做C的SVD。保留秩最多6，原280锚点几何不重做。

### 样本变化和选项固定成分分别计量

定义
\[
E_{ij}=X_{ij}-\mu_j,\quad X_{ij}=\bar\mu+C_j+E_{ij}.
\]
输出两个完整二次多项式：
\[
\|T+\alpha DC\|_F^2,\qquad
\|W_0E+\alpha DE\|_F^2.
\]
第二式使用全部224个原32行输入列；第一式乘32才对应整个训练cohort的重复固定对比能量。它们揭示抵消固定成分是否同时大量削弱了样本变化。

这些是**pre-GELU几何能量，不是监督预测信息**。事件不执行GELU、后层或标签评分，不能从能量保持推断答案能力。F64缓存均值的中心残差也保留。

同时输出完整parent中心预算多项式：
\[
\|W_0-W_{\rm parent}+\alpha D\|_F^2=a\alpha^2+b\alpha+c.
\]
本事件不选择alpha，不构造checkpoint，不修改参数；半径字段为null。单位方向不是一次模型候选，也没有“已通过某半径”的结论。

### 人工事实、计数与资源

四个固定坐标事实各需一次SVD：均值正交可达、全部被均值保护、零均值、均值约束产生不可达分量。每个都有手算的残差平方和最小增量平方，**尚未运行**；它们不是重跑原几何的16次人工SVD。

计划总计1次实际SVD、4次人工SVD，0模型图/GELU/ACT0/encoder/标签优化/RNG/梯度/480读取。矩阵乘法记录started/completed；中途未知状态不能计作0。

原本地NumPy2.3.5的203个镜像共65,674,079B，已只用标准库逐SHA与稳定stat核对，全部匹配，没有新NumPy导入。这是字节可用性，不是新数值资格。正式事件仍在前后各完整核验一次，并核单线程、单核、舍入模式及无GPU FD。

预算草案：CPU30/31秒；owner wall60秒、外层90秒；AS1GiB、RSS512MiB周期观测及reaped峰值门；nice至少15、单核。输出8MiB、单项4MiB。worker保留父死亡SIGKILL和独立进程组清理，不宣称cgroup硬RSS限制。计时边界和最终manifest开销单列。

## 4. ACT间接依赖PRICE，原图已经绑定

原common源码SHA为09367ede4c900fba2116e3dfdfe857dce63aa717e773b63f91051a1bc1191e7f。路径为：

PRICE X → 原未合并W1 → 原GELU none → 原未合并W3 → raw softmax → 四统计 → ACT0 → 原GELU none → 原未合并ACT2 → 原温度/弃权研究门。

四统计依次为top1概率、top1−top2、按log(k)归一化的熵、k/255。外部冻结校准器不在原ACT尾图内。

ACT输入是固定encoder pooled的原768个存储词与四统计的拼接。pooled不是七个选项X的均值，也不随W1编辑重新编码。40个锚点固定七个合法选项，第四统计应在实际路径逐字不变。该结构可把理想增量的通用rank≤4进一步收紧到≤3，但不能预先冒称已经测过数值秩。

## 5. 补偿的最弱条件及F32残差

记 \(W_A=[U,V]\)。同一原CPU图产生S0和S'，令
\(X_0=[P;S_0]\)、\(X'=[P;S']\)、\(\Delta S=S'-S_0\)。最小F范数代表为
\[
D_A=-V\Delta S(X')^+,
\quad
(W_A+D_A)X'-W_AX_0=V\Delta S[I-(X')^+X'].
\]
必要充分条件是
\[
V\Delta S=V\Delta S(X')^+X'.
\]
\(\Delta S=\Delta S(X')^+X'\)只是更强的充分条件。X'实数满列秩40则弱条件成立；实际数值秩/条件数尚未计算。

静态核心joint_f32_static/source/act0_compensation_real_draft.py明确实现弱、强两个残差和一个X' SVD入口，当前没有运行。它输出left=−V、right=ΔS(X')⁺，不把已舍入的完整矩阵叫作严格低秩矩阵。

理想目标由实际F32存储字提升到实数后定义，即 \(W_AX_0+b_A\)。真实Torch预激活还有乘加舍入。如果额外加入舍入残差以精确插值实际F32基准，会改变右端及秩，不能借用≤4承诺。后续必须分别保存理论残差、原F32预激活、补偿后F32值、GELU、ACT2和v2差异；失败时不增加秩、不换图或精度补救同一事件。

建议的新F32图为：在原未合并W1输出上加width≤6双Linear分支；在原ACT0 Linear输出上加width4双Linear分支。随后都保留原节点。这样可明确存储因子乘积的实数秩，与dense合并F32舍入区分。这是**新的研究参数族和算术图**，不能继承旧四行rank2、原mask或三层norm_report准入。

## 6. 具体半径与评价提案，尚未批准

为避免看480后调参，向root提交两个独立预算提案：

| 块 | 中心 | 提案相对F范数半径 |
|---|---|---:|
| 全W1研究族 | 原完整effective parent W1 | 0.005 |
| ACT0补偿族 | 原完整ACT0基座W_A | 0.005 |

常量都明确为binary64值0x1.47ae147ae147bp-8，不把字面0.005换成精确1/200，也不添加大矩阵来稀释一个全局分母。该提案尚未获准，实际F32因子存储后的范数还必须单独核验。

alpha提案仅依据W1预算多项式，在[0,1]取最大可行值；若随后ACT0补偿超过自身预算，保留拒绝，不根据质量反复缩步搜索。alpha、两半径、原F32容差、直接与梯度的同空间对照步数，必须在新的数值事件前冻结。本包没有已选alpha或候选。

未来每个固定臂至少报告原32的raw命中、真类margin、类别分布、CE，以及原prior/固定校准路径的明确比较。CE不是唯一端点。为区别样本信号与固定选项成分，可加入每臂一次“七个训练选项均值”头输入，并在真实32 logits上保留31个保频数循环移位标签负对照。均值输入是离开原样本分布的描述性诊断；循环移位不是独立随机置换，不能给有效p值，更不替代未来数据。

ACT只要求在原40锚点恢复已冻结基线和研究门行为，不能强迫ACT或把旧parent_correct当作新PRICE答案正确性。原40全弃权意味着恢复原输出本身不带来严格NDU成本改善。

后续F32事件仍缺最终alpha/预算/完整driver/精确调用数与比较臂名单；该draft明确不可执行。当前审阅对象是几何，既有14读出和F32事务不重跑。

## 7. 保留的来源和失败记录

本包包含两份原完整私包、当前78个geometry输入、3源、原数值镜像清单、静态AST审阅、后续图/输入绑定及未执行draft。Library下载曾因绝对destination在本地参数验证处拒绝；改成官方helper要求的相对路径后完成，原记录保留，无科学调用。一次生成文档的JavaScript语法错误发生在工具派发前，未执行任何源码或数值。

原Phase B：
https://github.com/TrillionniumFoundation/hepta-runtime/tree/b668336c34cf3e861e803c9448a631c3dde533a9/experiments/weight/laya_price_readout_20261220_4e1f/phase_b_fixed14_20261221_r2/completed

既有真实PRICE字级事务：
https://github.com/TrillionniumFoundation/hepta-runtime/tree/16484c163d183367e7430584acd4e6e0a4f6fbc8/experiments/weight/laya_price_readout_20261220_4e1f/existing_direct_native_f32_20261221_r1

原联合理论及目标约定固定在87f6a3b09e6fa32b9376c71a3afc973568bc899b对应研究目录。本文件新增可审下一步合同，不改写历史的未执行状态。

