# HIA 四节点 Q32 差分约束与最小偏置半径

## 问题和适用范围

固定参考节点0，变量节点1、2、3。调用者已经冻结状态、目标动作、合法动作掩码、精确理想仿射分数、节点映射及来源。原Python参考中WAIT、READ、REPAIR对应三个变量，固定动作对应节点0。本模块求整数z_0=0、z_i∈Z，物理偏置δ_i=z_i/2^32：

    z_v-z_u ≤ c_uv
    l_i ≤ z_i ≤ u_i
    |z_i| ≤ R.

16个有序节点对各留最紧约束，另有6条盒边。自环保留：负自环是不可改变的固定动作冲突的有效证书。平行边取最小成本，同成本取最小来源ID；compile_actions还返回全部未聚合来源记录。

模式1判定指定R内可行性；模式2求最小整数格点L∞半径。目标动作固定，这是满足固定目标的最小偏置距离，不是全部动作、全状态、NDU或实际F64前向的全局最优。没有checkpoint编辑、Actor/DP调用、质量通过或生产授权。

原参考固定于Runtime3909723dd18fa0aed93191f3451e7eca83ba861f，
examples/wsp_observable_head_realization_v1/fixed_affine_difference_constraints_v1/solver.py，
blob6c16985be06477ca906f3c3d5ad1e315df419a9d，3563B，
SHA256 e5d2db36c5cb9e1c175f91e29ae05855cd31b49357b7535a9a1c0da87ef1127e。
original_reference/solver.py逐字保留。本包不重跑先前15625项穷举。

## 格点、margin与tie

C=2^40。所有边成本和盒端点在[−C,C]，0≤R≤C；物理范围±256、步长2^−32。传输为little-endian二补码u64词，来源ID允许1..2^64−1，不经过Number或float。

理想动作条件s_a+δ_node(a)≥s_b+δ_node(b)+m给成本s_a−s_b−m。整数左端的弱上界用floor(2^32*c)；严格“整数/2^32<c”精确变成ceil(2^32*c)−1。原实数下界向上ceil，上界向下floor。越界拒绝，不截断到C；Python float、NaN/Infinity字符串也不隐式转换成精确来源。

零margin弱支配允许相等，不能保证原argmax的tie结果。声明stable_first时，目标必须严格胜过更早的合法动作、弱胜过更晚动作。源码对所有合法竞争动作同时施加非负margin弱约束，对更早动作再施加严格tie约束，两者取更紧上界。精确性仅针对声明的理想仿射格点模型；实际F64乘加、sigmoid、stored z或pre-bias关系不由此保证。不得用stored z−bias伪造真实点积。

整数词不是F64对象；某些合法负整数的位模式也能被另一类型解释成NaN。原生模块不声称检测全部NaN位模式。合成“positive_nan_pattern”仅测试一个超出整数域的词。

## 可行性与负环证书

D[u][v]和边(u,v,c)方向统一：z_v−z_u≤c。上界给0→i成本u_i，下界给i→0成本−l_i。指定R时用min(u_i,R)、max(l_i,−R)，恰好等价于原盒与半径盒求交。l_i>u_i是合法数学不可行输入，不是格式拒绝，不交换端点。

全距离0等价于超源向全部节点接0边。按固定edge_id顺序做4轮Bellman–Ford，每轮最多22松弛，严格小于才更新。无变化时全部差分成立；返回z_i=d_i−d_0，参考点严格为0。

第4轮仍更新则有负环。保存具体前驱边ID，从最后更新顶点走4步进入环，再最多4步闭合并反转方向。独立检查器逐项核对真实边ID、端点、成本、来源；核简单闭环和严格负整数和。将证书不等式相加得到0≤负数，直接证明不可行，不依赖布尔结果或返回码。

## 最小半径的完整证书

F(R)表示固定原图、原盒和|z|≤R可行。R增大只扩张半径盒，所以单调。先查最大半径，不可行返回该半径负环；可行就在[0,R]整数区间二分。最后重新计算最小r的可行点，r>0时再给r−1负环。点证明r足够，负环和单调性证明所有更小整数半径不够。r=0最小性来自半径非负，不访问−1。

这不是对CVaR等风险可行域的单调性声明，没有改原盒、目标、标签或风险门。它是数学规划组件，仍须独立实际模型评价。

## 独立oracle：Floyd闭包与闭式半径

参考检查器刻意不使用Bellman–Ford，也不以二分决定最优半径。

对原16边及原盒6边（未加R）做精确4×4 Floyd。有限盒使全部D[u][v]有限。若任意D[i][i]<0，则原图不可行，所有R都不可行。否则：

    r* = max(0,
             max_i(−D[0][i]),
             max_i(−D[i][0]),
             max_i,j ceil(−D[i][j]/2)),  i,j∈{1,2,3}.

新增半径边全与0相接。简单环至多经过0一次，因而最多含2条新边。1条新边给r+D[0][i]或r+D[i][0]非负；2条给2r+D[i][j]非负；无新边的环已排除。因此这些界既必要又充分，整数上整得到r*。

D[i][j]即使经过0也不构成漏洞：最短路加新边构成闭合游走，任何可行势都使它非负；负闭合游走必含负简单环。充分性只需对实际简单环的原图段使用D作为下界。Python实现ceil(−D/2)=−(D//2)，包含负奇数的真正上整，不使用截零除法。

独立peer静态复核确认此证明与有界BF负环提取条件；未执行代码。当前会话实际运行的是JS BigInt的60个固定语义输入：22可行、38不可行，最大44查询。HOST_BIGINT_ACTUAL.json保留该次JS主机代数结果。随后在本地CPython3.12.16实际完成102次受检伪码解释、20控制与7损坏证书拒绝，全部通过、1.2706532659976801秒；外层LOCAL_HOST_ACTUAL.json保留原件。两者均未调用HIA/native。将来的机器码资格仍会在AI395原Python3.14.4下执行预检，再逐字比较新image结果，并直接验点/负环。

## 有限运算与HIA可表达性

每次最多88候选松弛，成本绝对值≤C，距离从0只下降，所以d∈[−88C,0]，候选d_u+c∈[−89C,C]。归一化差分宽松界176C仍小于2^48，4边环和绝对值≤4C。远离i64极值。signed_less使用(a xor 2^63)<(b xor 2^63)；u64 wrap加减在这些不变量下与所需有符号运算一致。

[0,2^40]含2^40+1个整数，最多41二分；加最大半径初检、最终点和可能的r−1，最多44次BF、3872个边槽访问。中点low+((high−low)>>1)无溢出。前驱和环循环分别最多4步，工作区成功返回前清零。

伪源码16函数仅用既有标量、if、while、缓冲读写。精确保留已验证finite_binary64 Core的f1(readbuf load)、f2(mutbuf load)、f3(store)，不导入浮点算子，不改编译器。compile_new记录逆向重命名AST相等，验证Core roundtrip与命名空间逆映射；author_support检查函数、块、操作和block参数预算。真实build尚待root执行，不声称这些编译期断言已实际通过。

## ABI与结果语义

三个(pointer,u64 length)外部缓冲区，完整u64返回。入口wspdcq32_f15，foreign最大extent2048。

|缓冲区|字节|布局|
|---|---:|---|
|graph|352|64B头，32B来源SHA，16×16B(cost,source_id)|
|box|128|64B头，3×16B(lower,upper)，16B保留|
|output|512|128B头，32B来源SHA，32B点，160B环边，8B环和，24B保留，128B清零工作区|

graph头为magic/version1/nodes4/16位edge_mask/fraction32/C/profile1/reserved0。
box头为magic/version1/mode1或2/variables3/maximum/fraction32/supportmask7/reserved0。
激活边source_id非零，未用边两词均零，来源摘要非零，全部保留字为零。

output头依次为magic/version/kind/mode/fraction/radius/queries/cycle_count/certificate_radius/point_present/cycle_present/profile，后32B保留。kind1为最大半径内可行，kind2为该范围不可行，kind3为最小整数半径。点含参考0；环记录为(edge_id,u,v,signed_cost,source_id)，未用槽清零。盒边edge_id16..21、source_id0，绑定原盒与证书半径。

格式合法的数学结果均返回512，负环结果也返回512；这不是风险拒绝或质量通过。格式拒绝都在第一次写之前：0xffffffe1长度、0xffffffe2头/来源、0xffffffe3幅度/半径、0xffffffe4保留/未用槽。wrapper输出别名拒绝为完整u64 4<<32=17179869184，禁止截为u32的0。资格还检查未对齐指针、输入不变、canary和全部512输出字节。

原生模块回显来源SHA，不执行SHA或解析科学authority。实际owner仍须冻结、验证graph/box完整原字节与状态来源、模型代际、profile、目标和评价世界。本包的来源明确是合成资格，回显摘要不能充当真实checkpoint出处。

## 唯一资格与资源合同

固定104次新机器码调用：60语义、40格式/幅度拒绝、2别名拒绝、2未对齐语义。含1至4边负环、负自环、反向盒、奇偶间距、C端点、最大u64来源与44查询极端；拒绝覆盖头、保留、inactive槽、正负极值和盒端点。

Python host预检在加载image前执行102次封存伪码的受检u64解释、20项精确tie/界限/来源控制、7项损坏结果拒绝。native结果必须逐字等于golden，并通过结构不同的Floyd/闭式oracle和直接证书。相同Python预检已在本地3.12.16实际通过；AI395固定3.14.4及新image资格尚未执行，彼此不混同。

build：CPU1，child AS1GiB，CPU120秒，owner180秒，外H2GiB/240秒。
qualify：CPU1，child AS512MiB，CPU60秒，内部结果75秒，owner90秒，外H1GiB/120秒。
child FSIZE64MiB、core0。新目录create-only，无重试。owner新进程组+Linux subreaper只清理自身子孙，记录直接child及全部adopted后代是否真回收。子进程RLIMIT与外H cgroup范围分别记录。

root先审源和source stage，再唯一build并核完整原件。prepare_qualification_request.py只把实际新BUILD_BINDING和成功回收的build owner绑定成精确待审H请求，不派发；root审核后才资格。任何失败/超时/未知保留原件，不重用或重放attempt。

提交时H0/ref0/真实新build0/native0。尚需root真实build和104资格；即使通过，真实状态分数绑定、Q32与实际F64关系、checkpoint编辑、保护词、完整原目标/风险门、代际、原子采用和逆向恢复仍须原WSP owner验证。本包不改既有34项VERIFY语义或12项FS源与证据。

## 额外静态编译源核对

已定向读取固定Hepta提交的tools/generate_hia_selfhost.py，86483B，SHA256 3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0。其Builder明确支持wrap加减乘、checked移位、if/while与函数调用；循环外只保留进入循环前已定义变量，分支仅合并共同变量。本伪码按该规则声明所有跨循环存活变量，没有break、负字面量、数组语法或新增编译器扩展。build另核此文件SHA及固定tree。此处是源码静审，不等同实际编译成功。
