# 固定单类见证：一次 Q147 uniform-margin LP

## 模型与分数单位

以固定joint_deploy.py（4445B，c91ef40c…8e26）的NumpyPolicy为M。原完整读出为：
out = w2 @ tanh(w1 @ concat(pub,mass,bank)+b1) + b2；
p=原sigmoid(out[3])；
q=[0,out0,out1,out2,1−2p,2p−1]。
三Q分数的尺度为1，没有除以mask数、温度、概率归一化或新score scale。2倍缩放仅在固定terminal分数1−2p/2p−1中。B49及非Q固定，LP直接使用已保存的terminal F64词；不重新算sigmoid。

物理矩阵是4×48 matmul再独立加bias，不能用49维F64 augmented dot冒充。后续几何仅是实数等价式：每合法Q的48个精确dyadic乘积求和，再加父bias。捕获H49最后一列为精确1。只对合法Q做该算术，非合法Q不必计算。

本次H来自已完成local capture，不称旧ROG H同一。capture RESULTS=3df44dda…060d，18-file source seal=48f6f63c…09cfc；64原H/label cache文件已私有Git持久。当前源码准备只读了RESULTS与OUTPUT_MANIFEST元数据，未读H数组或执行碰撞、LP、编码。

## 唯一目标与域

只实现已固定iid_00/state245 REPAIR3→WAIT1；其他15065个目标动作保持A。world/id只定位约束，不能进入头特征。目标不从159个可选类中重选，不读新truth图、reward或做价值DP。

Q147按三行(w2_48,bias)排列；B49和所有非Q canonical字段固定。
R_work=134217727/2147483648；
R_actual=268435455/4294967296；
Frobenius cap=1。
R_actual<1/16，故box已蕴含norm²<147/256<1，无需QP。

每个合法目标y与竞争者j定义原精确margin
m_ij+c_ij·delta = z_y(theta+delta)−z_j(theta+delta)。
Q部分以本地H和父F64词的精确实数表达，不能写成旧rounded-Q+Hdelta。fixed/fixed比较直接按原first-index门：j<y须严格>0，j>y须>=0。

## 注册一个 uniform LP

选择一次有符号uniform max-min，而非前一准备包提出的strict-only-t接口。该选择在任何H数值分析/碰撞/LP之前注册：

max t；
c_i·delta−t>=−m_i，对每一可变合法比较；
|delta|<=R_work；
t<=1，t无下界。

全部可变比较共享同一原score单位的t，不做行尺度归一化。fixed/fixed门独立预检。δ=0且t足够负总是可行，故HiGHS的infeasible/unbounded状态只能触发未决诊断，不能用作标签不可行证明。

uniform实数候选门固定tau=1/65536；未来实际完整forward门固定sigma=1/131072，后者是两个实际返回F64 score词之差的精确有理比较，不是浮点减法的epsilon，也不是HIA区间或NDU收益。tau−sigma没有被冒称已证明的全域舍入误差预算。

uniform margin>0充分保证所有可变比较的first-index标签；它严格强于必要closed-label条件m_i+c_iδ>=0，也可能强于实际first-index可行域。由于晚索引竞争者允许tie，uniform不可行不等于标签不可行。

## 数值LP仅是提案

使用原封存highs_adapter_v2.py（blob06f1d647…82d）、同HiGHS1.8.0 _core SHA7661f5a0…35e；一次h.run，simplex、30秒、模型/选项逐词回读、无Hessian。构造cδ−t>=−m。RHS仅给数值求解器最近F64词；|coef|<=1e-12的非零H系数按固定规则在数值提案中移除，避免HiGHS静默删除。删除数量逐项计数。

没有声称这份数值矩阵是原问题的安全outer/inner。证书必须恢复所有原H系数和未舍入RHS，候选也对原约束验收。因此浮点primal或“optimal”状态不能替代原问题证据。

## 一个解、两个半径上界

取任意非负μ、sum μ=1。定义q=sum μ_i c_i，r=sum μ_i m_i，则
F_R* <= U(R)=min(1,r+R||q||1)。

μ提案取本次正row dual，按数值大小降序、row index打破tie，保留至多1024条后精确归一。此截断只限制证书算术，不改变LP或返回参数点；可能使上界变松；任何子集仍给有效上界，没有正质量则只给t<=1的平凡界。q、r从零以原H/m重建，残差L1不能省。共用同q计算R_work及R_actual两界，没有第二次求解。

U_actual<0时，假设closed-label点存在会得到0<=sum μ(m+cδ)<=r+R_actual||q||1<0，矛盾。这是原实数box上的有理Farkas式排除证书。
0<=U_actual<tau只排除注册uniform tau子域。U_actual>=tau只表示该证书没有排除，不能证明可行。
U_work<0不能替代U_actual<0，因为physical encoded delta允许落在较大的actual box。

所有结论只涉及固定H实数模型。实际IEEE读出具有舍入，且没有覆盖整个box的机器误差外包络；禁止把实数排除直接说成所有F64策略/所有权重修复不可能。源码明确whole_F64_program_infeasibility_proven=false。

## 精确同H充分阻断

在LP前，仅扫描15065个其他点与固定目标比较H49原词、mask和三个fixed-terminal词。三者相同而要求不同标签，则同一实数score向量不可能有两个first-index winner。只取原顺序第一见证，但完成固定全扫描计数；不换目标、不重新分组选择策略。

该证据是足够的exact-real阻断。未发现此类碰撞不证明可分；不同mask/terminal或仅数值接近的H不能按该规则判定。此扫描本身仍是新的分析，当前未执行，须随整个源冻结后唯一GO。

## 一次编码与失败分层

仅当U_actual>=tau且返回一个有限value_valid点时，生成至多一候选。按原规则固定clip到work box，然后逐词执行父F64词+该推荐F64词、序列化JSON/gzip、再读回。不是alpha搜索。无第二个点、尺度或solver。

actual delta=Fraction(读回新词)−Fraction(父词)。全部196词往返、B49词、非Q canonical、actual box及范数门独立检查。随后只用缓存H计算候选精确合法Q，并分别报告全first-index与uniform tau门；失败保留父本，0完整forward。

若actual box有效，L=min(1,全部原可变margin最小值)给实际box signed max-min的下界。须L<=U_actual；U_actual−L只称该实数优化的次优性上界，非NDU最优或最小范数编辑。gap=0才是相应目标的精确最优证据。

## 独立完整候选前向

当前LP程序永远0完整Actor调用。几何通过只输出FULL_FORWARD_PENDING，accepted=false。后续请求必须另冻结、独立计量最多15066次候选原完整Actor，0新A前向；验证H49逐词等于本次local cache，mass-bank有序hash、Belief/logit和terminal词等于A，全部action表恰等于固定见证表，并检验实际score词的sigma门。没有全域误差推理可替代它。

只有这些门通过才能重用既有反链/PDI标签证书：相同两固定law图、相同状态动作表给相同保留价值；不重造truth图、reward、occupancy或value DP。该收益是已暴露cohort上的微小正见证，不改写new32其他失败，不证明新场景/未知law/风险泛化或此前QVI逐行CE门。

## 输入、算量、机器与流程

当前只读捕获两份JSON元数据，H数值读0，碰撞0，solver0，编码0。未来程序复用96个原输入角色及64个cache文件，INPUTS JSON包含两law图对象，诚实计32次INPUTS/64个raw图对象解析，但0图运算。

实际source签名及缓存pins先冻结。读H是新分析，不会在准备阶段偷跑。碰撞最多15065次比较；原/候选精确点积仅对合法Q，最大各2169504个乘积；原始变量行最多75330、148列、CSC最多7457670 entries。单CSC的data+index最坏约85MiB，转换、HiGHS、读回并存，因此注册1GiB AS而非声称512MiB足够。1CPU/120CPU秒/150秒内层/180秒外层；单HiGHS30秒；dual最多1024支持、100352个H乘积；最多1编码，0训练、QP、新seed/模型forward/HIA调用。

数值提案允许在以后明确冻结的其他平台运行，因为最终证书使用原有理对象，并不信任浮点求解器的结论。默认EXECUTION_PROFILE目前绑定已知local文件；云运输必须根节点先明确改封profile/path，不能运行失败后暗换或重复。候选的模型前向仍须回到被捕获的local M及其全部词门。当前没有任何平台派发。

原adapter逐字复用；本次未重跑旧tiny LP或Rust/HIA资格。研究源码不是Runtime Rust CI通过声明。

## 纸面边界例（没有运行）

1. 目标索引1、竞争者2的分数恒等0：标签1正确，uniform正tau却不可行。U=0不能称closed-label不可行。
2. 令R_work<b<R_actual，margin=delta−b：U_work<0而U_actual>0，证明必须用actual半径。
3. x<=1/10时，数值RHS float(0.1)略大于1/10；数值解不自动满足原Fraction约束。
4. m=−epsilon/2,c=epsilon,R=1时，删掉小系数会制造假负结论；原q残差给U=epsilon/2>0。
5. 父词1加推荐2^-54会编码回1；实际delta=0，不是推荐值。原约束必须检查序列化后的差。
6. 同H但mask不同可合法有不同标签；只有本包完整同H/mask/fixed-terminal前提满足才使用碰撞证书。
7. signed t的delta0、t=min(1,min m)−1是实数可行点，普通solver infeasible状态不是定理。

research_review已对uniform弱对偶、两半径和negative-signed-t逻辑作窄数学核，无新增阻断；没有审阅并执行本包数值或当前H。
