# 固定可观测类到 Q147 的物理实现：准备阶段证明与边界

## 1. 对象与已有证据

只使用已选定的第一份单类见证：iid_00、state_index=245、tick=5，REPAIR(3)→WAIT(1)。原私有证书3810字节，SHA39d85ff2fd7ae69692b00df0cb6a80848b650057f2be0ef5d67ecd8190f40f5c。consumed-view SHA为d52c0ec61e0834bb3c88ce9bb1a94b0bc1d7c7875d0adf21c4c5bbea94e4f04f。本轮没有读取原轨迹、重新扫描159个可选类动作或重选目标。

已有证书证明该同tick类为反链：每条延续边使tick增加1，路径至多访问该类一次。保持类外A策略，类内动作在两个固定law下的A优势均非负，故全部保留状态-law价值非降。唯一成员的两law优势原证书均为1080863910568919/36028797018963968。根收益变化为原A占用乘优势；四组等权均值严格为正，约0.000075。这是已有策略表证据，不是本轮新算结果。

它没有证明共享线性头能实现该策略表。state_index不进入模型特征；law标签、真后验、价值、优势、包文件内容也不能作为模型输入。

## 2. 一次完整前向捕获 H

原NumpyPolicy.predict的实际顺序：

    mass, bank, pub = self.represent(public, state)
    out = w2 @ tanh(w1 @ concat(pub, mass, bank) + b1) + b2
    p = original_sigmoid(out[3])
    q = [0, out[0], out[1], out[2], 1-2p, 2p-1]

实际Actor使用原NumPy矩阵运算，并非checked_mm解释器。forward-only依赖仅为三个固定vendor源码选出的legacy_task.public_features、joint_task.public_features，以及joint_deploy的SCHEMA、THRESHOLDS、prior_mass、NumpyPolicy。两个public_features均没有MatMult节点，原研究上下文的checked_mm重写对它们没有数值作用。无需加载原planning、truth_transitions.npz、law图或Oracle。

actor_tap.py在原tanh调用外仅加入NamedExpr，保存传给原w2乘法的同一个ndarray；在原return dict末尾追加引用。原out、p和原返回字段的求值顺序保留。没有第二次represent、tanh、隐藏层或Actor.predict。预设逆变换必须逐AST等同原选中源码。工具化字节码已改变，不能声称原字节码完全不变；引用生命周期可能影响分配行为，因此还须实际逐词复验。

拟议捕获共15066次A.predict，每状态一次。48维H附加精确常数1成为49列，共5905872字节。原物理w2是4×48矩阵乘法，随后单独加bias。把49维增广矩阵做一次dot只在实数中等价，不能冒充原F64运算次序。

旧归档没有H。全部输出词相同，只说明本地此次完整输出等同旧A，并取得本次调用实际使用的H；不能证明H等同从未保存的旧H。4×48读出无法从4个输出唯一反推48维隐藏向量。

## 3. 候选之前的完整门

32个固定world按原顺序读取。15066×6分数、15066个动作、15066对返回Belief/logit必须与旧A逐词相同，并连接原公共分数/动作SHA。不能以质量近似或epsilon代替位一致。

旧FORWARD只保存每world按状态顺序拼接mass词再bank词的总SHA，没有旧逐状态mass/bank数组。因此准确的门是32个完整有序词流hash相同，并检查新返回值维度及有限性。

还需原public/state-order/legal-mask身份、由原consumer派生的legal规则和first-index规则；目标consumed-view的完整canonical字节与私有原证书相同，且仍只含iid_00/245。不能发现不同成员后扩大目标。

任何差异、缺件、超预算或目标身份变化均记录REJECTED_OR_UNRESOLVED_NO_CANDIDATE，保留部分证据。不改margin、换BLAS、换平台或重跑追求PASS。成功仅为FEATURE_CACHE_READY，不产生权重候选。

本地Python3.12.16/NumPy2.3.5/SciPy1.17.0。已核NumPy核心/BLAS文件SHA与旧记录相同，但Python ELF和glibc不同；当前glibc2.41，旧ROG记录2.43。两个native文件相同不等于环境全部相同。完整词门检验的是这个新的本地profile。

## 4. Q147/B49物理映射

每行依次为w2的48个元素和该行b2一词：

| 行 | 作用 | 参数域 |
|---|---|---|
| 0 | action1 WAIT | 可编辑49词 |
| 1 | action2 READ | 可编辑49词 |
| 2 | action3 REPAIR | 可编辑49词 |
| 3 | Belief logit，产生1-2p与2p-1 | 固定49词 |

总196词，前三行row-major为Q147。其他canonical字段保持相同，包括隐藏层、core/tables、confusion、coordinates及元数据。B49逐词保持。

继承原公平比较域：R_work=134217727/2147483648，R_actual=268435455/4294967296，差额1/4294967296，Frobenius cap=1。R_actual<1/16，因此box蕴含||delta||²<147/256<1，不需要额外QP满足范数门。reserve不对任意巨大父词保证加法舍入；最终必须用读回词计算delta_actual=Fraction(new)-Fraction(parent)，严格检验actual box。

旧uniform exact margin=1/65536、machine margin=1/131072原样保存在Q147_DOMAIN.json作为历史要求。它们是更强充分门，不是first-index标签可行性的定义。本包没有自动替换旧门或执行LP。未来唯一求解目标和门由根节点一次冻结。

## 5. 精确实数 first-index 约束

固定本次H词h_i=(H_i,1)及父头theta。可编辑动作a∈{1,2,3}分数为z_ia(delta)=<h_i,theta_(a-1)+delta_(a-1)>，每个F64词取精确dyadic Fraction。动作0、4、5取完整A前向保存分数词为常数。不能替换成old_rounded_Q+H*delta。

目标t_i为原A动作，只把固定成员改为1。对合法竞争者j定义原精确m_ij与c_ij，使差分为m_ij+c_ij·delta；最多98非零系数，绝对值≤1。

first-index精确要求j<t_i时margin>0，j>t_i时margin≥0。固定/固定比较直接按此检查；不相容则BLOCKED_FIXED_TERMINAL。可变比较的接口为

    -c_ij·delta + 1[j<t_i]*t <= m_ij,   t<=1，t无下界。

有限约束下t*>0等价于该实数first-index问题有解（存在可变earlier比较，本目标WAIT对STOP满足）。delta=0也不能预设为实数约束可行点，因为原F64 dot舍入可能改变极小margin。

未来至多一次LP、148变量、至多75330比较，只针对本目标。当前只有精确行/检查/弱对偶接口，无solver调用或可执行LP请求。先闭合H门/cache身份，再冻结单次求解，禁止沿159个类试解。

## 6. 精确弱对偶与排除边界

取mu_ij≥0及t≤1的乘子v≥0，满足sum(mu_ij*1[j<t_i])+v=1。从零重建q=sum(mu_ij*c_ij)、r=sum(mu_ij*m_ij)+v，则box半径R上有t≤U(R)=r+R*||q||_1。

浮点LP只提供乘子建议。原精确RHS、非负性、精确归一化及147个q重算足以建立弱证，不依赖浮点primal状态。搜索在R_work时，排除actual box须把R_actual代入证书。

U≤0排除该半径内理想实数first-index解；U<正tau只排除该tau子域。U≥阈值不证明编辑存在。这不能直接排除实际F64程序：需对整个box/每行证明读出舍入误差外包络，才能导出机器标签的必要实数约束。原A匹配一次不提供候选全域误差界。本包没有此证明，不能宣称全部F64编辑或所有representation修复不可能。

## 7. 单类未必能被共享头分离

必要条件反例：目标点u和保护点v的H49若逐词相同，且WAIT1、REPAIR3都合法，u要求WAIT意味着Q1≥Q3，v要求REPAIR意味着Q3>Q1，矛盾。它不依赖B49、terminal常数或box半径。即使没有相同H，147共享变量上的线性约束仍可能矛盾。

只改WAIT一行的49维类更小；不能因策略表只改一状态就认定一行够用。Q147允许三行协同，仍小于任意可观测策略表。本准备不扫描H碰撞、不试单行、不制作新方向。

## 8. 权重候选如何接续已有价值证明

未来唯一编码候选若通过actual box、非Q canonical/B49词门，且同一local machine在全部15066状态的原完整Actor action表恰好等于固定见证表，returned representation/Belief/terminal分数满足冻结条件，就可复用同两law的反链/PDI证书，无需再做价值DP。A的动作相同足以复用同图上的VA/dA；不要求声称旧H相同。

候选完整forward必须继续使用该同一个新local profile，不得把仅本地证明外推到ROG或生产。门失败停止，不自改门。本结论不证明新场景泛化、未知真实law、风险改善或此前CE/Brier门。new32已经暴露，不是新留出；既有负结果不会因这个微小保留集正见证被改写。

## 9. 本轮执行边界

仅阅读已保留证书、源码及依赖元数据并准备源/pin/协议。0原INPUT轨迹、NPZ、checkpoint解码，0forward/H、solver、参数编辑、DP、native、H请求、ref更新。Rust build/nextest/CI均未执行。数值与运行资格待根节点审阅后另行冻结；源中的检查不等于检查已经执行。
