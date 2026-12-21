# Hepta Weight-Space Programming 研究进展 R12

**R12阶段快照：截至2026年12月21日09:00:45 UTC／纽约04:00:45。研究继续，独立Qwen R2尚在准备。** 本稿依据原始回执整理，报告汇总本身不新增模型、训练、DP或测试评分。本轮起点为2026年12月20日12:47:25 UTC／纽约07:47:25，已持续推进20小时13分20秒。每项实验分别记录实际终态，不以工作时长替代科学结论；这份快照不宣称全部外部与科学blocker已闭合。

## 一、主要结论

本轮已把“能否直接改权重”推进到真实检查点、原执行图、精确价值、原生参数事务及独立测试。成功和失败都保留，不能用其中一类覆盖另一类。

**编辑和失败回滚已实际执行。** HeptaRuntime的F32、BF16、F64／gzip参数路径和Q23读出构造都有具体资格或实际事务证据；真实ACT候选能因质量门计算出“没有严格改善”而触发原owner恢复。闭合的是受限编辑、身份、预算、验证和回滚链条，不是交易收益，也不是全部优化器已迁入HIA。

**Pocket当前模型的小读出编辑没有带来期望的能力跃迁。** 实际ACT温度与阈值使允许的小编辑远不足以跨门；PRICE的同表示闭式和梯度对照虽能降低损失，却未改变历史评价集答案。输入、选项公共均值与状态变化强烈耦合，修复表示必须考虑上游及ACT依赖，不能继续用“rank1”解释全部失败。

**NDU解析结构确实产生了有严格验证的直接编辑。** 固定939b在旧49世界的两端点及统一连续混合法中保持全状态保护，并在部分根获得严格收益。但新增128世界出现回退，保护没有自动泛化。精确对偶进一步排除一类固定基准安全构造，为停止无效求解提供依据，不是“所有Q编辑不可能”的证明。

**HCSN真实测试提供了关键负对照。** 固定14臂官方测试3498行中，OLS拼接2111正确、同目标特征GD1000为2013、原模型2522；标签CE1000为2620，完整训练教师3071。直接编辑可以更快、更接近某个明确目标，仍不保证更高分类准确率。标签训练这次确实胜过原模型，必须如实保留。[1]

**平方误差失败的数值解释已经收窄。** 对真实OLS头的精确有理数检查证明增广设计rank9，实际存储头距同一平方目标的精确最优平均损失仅约7.24×10⁻²⁷。结合已经保存的margin下界，理想实数最优头在声明的浮点条件下也保持这4993行预测。因此，继续把同一平方问题解得更准，无法修复这批分类退化；需要改变目标、可表达函数或信息，而不能把优化精度当作主要blocker。[4]

**固定七组的128个组合也已全部完成。** 在1495行开发集上，raw为1135正确、对齐完整teacher为1357；126个部分替换组合全部低于raw，最高1126。七个单组效应全负，完整提升来自组合表的高阶项；精确Möbius、逆变换与两种Shapley分解互相核验。此结果穷尽固定两个端点的组合族，未排除连续编辑，也不是新的独立测试集。[24][25]

因此，“解析算子正确但端到端收益不足”已定位到不同层次：不可达的编辑预算、公共成分与任务信息混合、跨模块共同适配、平方误差与分类边界错位，以及局部优势传到根的可达性条件。不能把这些合成一个缺陷，更不能由GPT给张量起一个机制名字就视为定位完成。

## 二、实际模型和计算图必须分开

### 2.1 Pocket实际状态

最新成功状态读取为12月21日07:31:42 UTC／纽约02:31:42，**不是原子快照**。RUNNING=0、ADMITTED=0、COMPLETED=114；完整9988字节adapter仍为本轮94a8…，latest candidate仍为8fe51…。当前控制先停在资源预检HOLD，尚未刷新成熟行。06:20读取曾得到WAITING_FOR_NEW_MATURE_LABELS、成熟／新增标签0、NO_FORWARD_TRIAL、未来窗口0；这些是较早观测，不能写成07:31重新核验了全部字段。

新资源观测MemAvailable为12410687488字节，full PSI的10秒／60秒均值为1.04／3.14，原上限1／0.1未改。原Pocket 64次NOOP＋循环置序encoder方案被原guard拒绝，0worker／0forward，随后没有重发。06:20状态与07:31新状态分别保存，拒绝原回执也纳入新包。[2][17]

新鲜度读取仍为可用源0／24；权威报价时间2026-11-04T04:59:12.990Z，约47.106天陈旧。最近已封闭quotes段前22条只有HEADER与SOCKET_CONNECT_FAILED，没有新quote。feed服务在运行，但execution服务处于自动重启、MainPID=0、退出码6；07:35:57 UTC读取的有限24行原journal包含三次`IB PAPER runtime startup rejected: IB_FX_CASH_RESTART_CATCHUP_EXECUTION_INVALID`。这解释了为什么“服务活着”没有形成可用新行情；不是完整行情档案的统计。[17]

实际执行二进制与部署manifest身份一致，manifest声明源9682ccad；已对该固定源查到六个同码拒绝位置，涉及成交关联／方向、现金baseline、暴露或余额数值、未闭合已接受订单，以及追补后校验。当前现金与OMS记录尚未读取，故具体命中分支及是否软件缺陷仍未证实。此次没有连接交易socket、重启服务、改catchup条件或改订单。累计约5.21TB原件校验字节只是累计计数，没有时间分解或干预证据，不能据此归因当前PSI。[17]

| 对象 | 实际研究图 | 不可外推的结论 |
| --- | --- | --- |
| Pocket Laya／mmBERT | 约3.219亿参数主干、原scorer、PRICE七类、ACT二类与校准门 | 不能假定含有名为First-Passage、Belief或NDU的独立张量 |
| Joint196有限DAG研究图 | 保存H49、Q147与Belief49、合法动作／费用／精确价值 | F64 Actor、F32可表示Q参数和全网F32执行不是同一证明 |
| 产品标量NDU递归入口 | 有序事件、FixedQ32、0至1折扣、截断、有限时域根值 | Joint196支付图的改善不能自动代替此入口的实际根值比较 |
| HCSNQVI数字分类器 | 原解析动态算子、8单元／8维特征、166个F64参数、10类输出 | 分类test准确率不等于Trader未来收益 |

Pocket可编辑adapter包括scorer.1四行rank2、scorer.3一行rank1、ACT末层两行各前64列rank1，共3968有效坐标。scorer.3本身是1×768整行，任意理想行向量本来就至多rank1，失败不能简单归咎于秩。但实际仍受A/B存储、F32舍入、两次linear相加及完整三层父中心预算限制。

ACT输入772维含768维pooled表示、候选数编码及三个PRICE概率统计量。detach切断梯度，不切断数值依赖；改scorer会经统计量影响ACT。固定捕获hidden上的不可达结论，不能直接扩成允许上游三层联合调整的全部族不可达。

## 三、Pocket读出：预算、执行语义与表示

### 3.1 ACT门与小编辑不在同一量级

ACT接受通道索引0，温度2688.9150390625，阈值5/6，所需margin为T log5≈4327.641807。可达性计算以父头和当前固定特征为中心：该父头72行margin约2514.87499–2721.41737，前64列有效改动预算为父头Frobenius范数的0.005。所有72行的最大理论margin移动不超过14.8402136；在20个正ACT标签上逐行计算父margin加该行上界，最小剩余门差仍为1612.457583。这个正标签子集结果不是拿latest捕获区间的两个极值相减。PRICE锚点保护进一步压缩余量。

实际30候选全部ACT 0/40、名义成本0.5。原Torch类与独立Torch图四臂逐字相同，完整三层norm_report全过。这说明预算和执行一致性与质量准入是不同门；NumPy与GPU的小误差也没有被冒充逐字一致。

原生patch／replay／restore／replay四调用后，独立质量事件以真实direct_protected字节和固定缓存，从40行动作／标签重算整数成本，并比较32个PRICE输入的64个ACT-head输出词。候选与noop都为0.5，HIA谓词拒绝，原owner自动恢复。64词保护是ACT输出，不是七类PRICE泛化；该缓存事件新增模型推理0。

### 3.2 PRICE答案没变，不能只报CE下降

Phase A固定旧32 PRICE拟合行、40 ACT保护输入，24声明槽位／14唯一adapter，包含闭式／投影、固定步数梯度、置乱及范数匹配控制。保护PRICE中间logits是充分条件，F32两linear残差仍需原重放，不能把SVD零空间等同逐字输出不变。

Phase B固定候选后评价480条历史数据，14臂均28/480正确，若干损失略降但答案不变。该集已暴露；365目标区间、470完整历史区间重叠，10条不重叠仅次要描述，绝非独立holdout。后来的去均值53/480、均值加先验118/480、常量先验193/480均为事后诊断；常量macro recall仍1/7，不能倒写成预声明获胜。[3]

原上限1024，实际序列约381或832–846 token；核对84种token ID无未知词，没有“512截断”的证据。应继续研究原表示、公共偏移、校准和状态信息。

去均值理想方向相对父范数约0.336；同时保持状态变化后约65.5072。后者完成2次真实SVD＋8次人工SVD，DE相对残差约2.27×10⁻¹⁰，说明两个目标代价完全不同。标签不参与几何目标，但原receipt曾被解析、数据已曝光，不能叫标签盲测。它尚未创建合格F32联合候选、未放大预算、未使用480评价择方向。[3]

## 四、HCSN训练边界与完整14臂测试

### 4.1 教师并非免费，同初始种子也不保证通道可交换

原训练／导出完整源码已恢复。种子271、577、911，导出选中的一对为271，raw与anchored使用同初始种子；20epochs、batch256、Adam、学习率0.02、clip5，在epoch0／5／10／15／20按开发CE选最优、平局保留较早者。原训练和导出没有加载官方test。

anchored包含动态重参数化：W_eff=W′/scale，b_eff=b′−φθ(a)W_eff。canonical a的空间及差分四维为0，保留原F32位置时钟。初始化意在保持函数，但两条Adam路径随后会产生不同坐标和共同适配；同seed不是最终参数逐字可交换的保证。

输入沿用UCI PenDigits原codec：8弧长位置×每位置10内部动态步×5输入。“位置时钟”不等于市场时间，其他PD01 fixture不能替代原数据。原dataset SHA为f2fa113d…47160，split为ebfc06ef…e20。

### 4.2 14臂全表与公平比较口径

固定候选后，原文件解码及完整forward对1495dev和3498test全部完成。该test现在已曝光，后续不得用它挑新参数再称独立评价。[1]

| 固定臂 | dev正确／1495 | test正确／3498 | test准确率 | test CE |
| --- | ---: | ---: | ---: | ---: |
| raw/raw | 1135 | 2522 | 72.10% | 0.972812 |
| raw body／anchored head | 295 | 749 | 21.41% | 36.514101 |
| 完整anchored teacher | 1357 | 3071 | 87.79% | 0.419688 |
| 闭式stitch OLS | 925 | 2111 | 60.35% | 1.185697 |
| stitch diagonal | 520 | 1166 | 33.33% | 2.927728 |
| 配对置乱stitch | 144 | 335 | 9.58% | 5.192664 |
| 同目标feature GD10 | 374 | 985 | 28.16% | 5.937097 |
| 同目标feature GD100 | 649 | 1569 | 44.85% | 2.456023 |
| 同目标feature GD1000 | 888 | 2013 | 57.55% | 1.372488 |
| label ridge | 1087 | 2397 | 68.52% | 1.973084 |
| label CE GD10 | 1137 | 2514 | 71.87% | 0.968586 |
| label CE GD100 | 1142 | 2514 | 71.87% | 0.949849 |
| label CE GD1000 | 1184 | 2620 | 74.90% | 0.857733 |
| HIA Q23 OLS | 925 | 2111 | 60.35% | 1.185697 |

OLS与feature GD使用相同保存特征、教师、拟合行和仿射空间，是同目标比较。OLS比1000步GD多98行test正确，但仍比raw少411行；GD少509行，不能宣布直接编辑提升了原模型能力。

这里的OLS是无梯度的数据拟合：它确实直接生成并写入参数，但仍消费1495行特征和已训练teacher的信息。“不做BP”“没有数据拟合”“没有上游训练成本”是三个不同主张；本轮只满足其中明确记录的部分。固定步数GD也不等于该梯度目标已经收敛，不能把一次闭式求解优于有限步迭代解释为GPT已读懂完整内部电路。

标签ridge使用one-hot平方误差，CE GD使用交叉熵，不能把目标差异归因于“解析法对梯度”。CE1000比raw多98行，配对144胜／46负，提高约2.80个百分点；完整teacher多549行，但包含原端到端训练知识和成本。

小头拟合固定6个scope：5折各1196拟合／299评价及全部1495的all-fit。SVD6次、ridge6次、feature GD6000步、CE GD6000步、CE训练行访问7475000次，新增动力学forward0。完整外层CPU采样6.980794秒，由已回收owner树6.920868秒和dispatcher自身0.059926秒组成；外层wall6.555250225秒。worker自采样5.142924秒与owner较早采样属于重叠子范围，不能再加；末尾dispatcher回执序列化、教师训练和原5980次特征提取未包含。五折只隔离这次头部拟合，数据和教师此前已用于研究，不能叫新holdout。[4]

14臂实际重放另计69902 forward、5592160 law；owner树CPU56.781663251秒、wall59.03200493秒。原R2因生成helper少两个结束字符编译失败，CPU0.303616467秒／0forward；R3只修这两个字符。外层与owner时间嵌套，不相加虚增总成本。

### 4.3 平方误差最优不等于分类最优

新增静态推导：固定增广设计Z和teacher logits L，OLS特征匹配后折叠头，拟合行logits为PL，其中P=ZZ⁺。全部6个scope保留rank9。给所有行共用固定正定输出度量，最优拟合预测仍是PL，因此仅换该度量不是新的修复方向。

这不排除样本加权、分类损失、正则、约束或上游变化。奇异半正定度量只约束被度量子空间，不能宣称全部最优解唯一；浮点文件也不等于精确正常方程解。三点数学反例中，完美teacher的最佳平方投影仅2/3正确，而同仿射空间存在3/3的另一头。“特征RMSE小”还需读出范数和分类margin，才能说明决策稳定。[4]

### 4.4 实际OLS头距精确最优有多远

新增独立事件把原1495个开发行和既有F64权重逐字解释为有理数。令增广设计为Z，既有teacher头在既有teacher特征上的理想实数logits为L，既有OLS头为B；计算G=ZᵀZ、R=Zᵀ(ZB−L)。一次9×9精确LDL分解的9个主元全部严格正，确认rank9；对10个右端求Δ=G⁻¹R，得到从B到精确最优B−Δ的平方损失差tr(RᵀG⁻¹R)。这个隐式修正未另存为模型，也没有用于新预测。

当前与最优的每行每类MSE均显示约11.928689997941673，但二者在精确有理数中不同：差为7.236231881238902×10⁻²⁷，相对SSE差为6.066241877764896×10⁻²⁸。最大正常方程残差约3.29805×10⁻¹¹；修正列L1范数最大约1.70477×10⁻¹¹。完成11960个输入词核对、2990行固定线性头算术、81个LDL重构项及90个正常方程项，末尾136pins通过。没有重新运行动态模型、读取原始test行、解析标签或创建候选。owner树CPU1.956456975秒，wall1.981561720秒，末尾回执序列化及后验汇总另计。

另外声明的后验标量推论只读取上述结果与先前Q23稳定性结果两个摘要。B=2时，理想B−Δ相对既有浮点OLS输出的逐类界为2‖Δ_c‖₁加既有参考舍入界；最大成对界6.916653692325265×10⁻¹¹。先前dev／test的margin减非负Q23界仍分别不小于0.0006702363017382289／0.0014593774537484292，因此理想精确最优保持全部4993个已记录决策。该推论含test聚合信息，不能把整个后验流程称为完全不接触test信息；它未读取原始test数组，也没有重评分。RNE、渐进下溢等条件保留，结论不等于新舍入B−Δ参数文件已实际运行。[4]

### 4.5 连通类对比、公共logit偏移和特征标准化的等价类

进一步推导并经独立静审：在同一满列秩设计Z上，固定半正定输出度量M的全部平方最优头满足(B−B_*)M=0。若M是连通类别比较图的Laplacian，或类中心化矩阵I−11ᵀ/C，其kernel恰为共同类别偏移，故B=B_*+u1ᵀ。任意新输入z的全部类间margin均与zB_*相同，固定argmax也相同；参数不唯一不妨碍分类函数唯一。

因此，仅把目标改写为固定连通类间差平方误差、先给teacher每行减去共同标量、使用所有行统一的正温度，或同步作可逆特征坐标变换，均不改变理想平方最优分类器。概率校准或有限步求解路径可以改变，任意大浮点共同偏移也可能导致数值问题；这里没有把实数等价冒充所有浮点代表安全。该结论不适用于按行加权、非平方损失、正则／约束、新特征或上游状态变化，也不同于Pocket的选项表示去均值。[19]

## 五、七组、576排列、aligned11与anchor补偿

### 5.1 原七组16臂

参数分为input20、cell bias8、gains16、links24、initial8、readout80、output offset10。7个add-one＋7个leave-one＋raw／teacher，两参考及所有干预只用旧1495dev：

| 组 | raw加入teacher组 | teacher移走该组 |
| --- | ---: | ---: |
| input | 372 | 426 |
| cell bias | 897 | 143 |
| gains | 1104 | 738 |
| links | 461 | 206 |
| initial | 295 | 443 |
| readout | 239 | 156 |
| output offset | 156 | 448 |

raw1135、teacher1357。所有add低于raw，所有leave低于teacher，显示共同适配；不能凭单向效应给独立机制排名。这16格不是完整128格factorial，也不是Shapley。实际23920 forward、1913600 law，science CPU15.019833秒、owner树17.529636867秒；5980指pair-row，不是参数字。[5]

### 5.2 排列对齐与新的实际资格

只按权重距离穷举4!×4!=576个两层排列，不读标签／不forward。唯一最优下层P恒等、上层Q=(0,1,3,2)，目标3.3439030239→3.3233035591；CPU0.420989645秒，逆排列逐字恢复通过。这优化的是坐标距离，不是准确率。

随后唯一aligned事件先核完整教师：8特征按[0,1,3,2,4,5,7,6]映射，11960词全同；14950 logits预定64eps门全过，最大绝对差1.77636×10⁻¹⁴，argmax变化0，仍1357正确。原逐步完整状态未保存，因此动态对称性源论证、实际特征词检查与全轨迹重放分开。

仅对受上层swap影响的五组追加十臂，不重复input／offset：

| 组 | aligned add | 原add | aligned leave | 原leave |
| --- | ---: | ---: | ---: | ---: |
| cell bias | 933 | 897 | 263 | 143 |
| gains | 1126 | 1104 | 993 | 738 |
| links | 333 | 461 | 165 | 206 |
| initial | 619 | 295 | 447 | 443 |
| readout | 137 | 239 | 156 | 156 |

排列改善部分组，也恶化links／readout；5个add仍全低于raw，5个leave全低于teacher。它表明这次按预定权重距离选出的唯一最优排列没有恢复单组移植质量。576个排列全部参与的是距离计算，只有选定排列进入新的完整前向；不能据此排除其他排列按任务质量会有不同结果，也没有检验所有非线性重参数化。

事件COMPLETE，16445 forward、1315600 law、10524800单元更新；另复用17940保存评分行，新增缓存forward0。owner树CPU12.556833549秒、wall14.5783334388秒，science CPU10.32878秒。49335配对比较不作为独立样本量。R1仅因新文件许可注释事前被R2替代，R1实际编译／科学0；R2唯一执行，保留全部阴性结果。[6]

### 5.3 canonical anchor补偿已实际完成，仍未恢复质量

原anchored训练包含动态anchor项，直接移植有效头会错配。两固定候选用canonical a补偿：raw body／teacher W时，b*=b_teacher+(φ_teacher(a)−φ_raw(a))W_teacher；对称方向同理。只保持a处输出，不保证所有输入等价。

独立事件实际COMPLETE：4次canonical forward＋2990旧dev候选forward，共2994 forward／239520 law，0fit／RNG／official test／HIA。raw_teacher正确数295→344，CE37.5197419→28.0975421；teacher_raw正确数394→238，CE2.2952264→3.64563486。原raw1135／teacher1357使用保存参考，不重新跑baseline。

canonical、shift及centered三个等式门全过，error/bound最大约0.003961／0.004644／0.002902，但quality_admission=false。owner树CPU4.221272647秒、wall4.378756433秒；外层嵌套时间不相加。这说明单点anchor补偿实际功能通过，仍不足以恢复全域质量。官方14臂名单和已曝光test不受此开发侧试验改变。两候选的806字节／76个动态参数前缀未改；各相对接收模型实际改变80个读出权重及10个offset，相对原交叉模型仅改10个offset。RESULT原字节SHA为a975f6fddf532b66f84b9150f4a8b7d62aeb19e185449593047aff5dfa6f1f14。[16]

### 5.4 七组全128组合：126个部分移植均低于raw

原七组顺序为input、cell_bias、gain_logits、links、initial、readout、offset；每组只能选raw或已固定对齐teacher的原参数字。唯一R2事件在1495行既有开发集完成全部128个组合：raw为1135正确、完整teacher为1357正确，**126个部分替换组合全部低于raw**，范围123至1126。穷尽的是固定分组与两个端点字值的有限族，没有排除连续修改或新的表示。[24]

| 替换组数 | 组合数 | 最少正确数 | 最多正确数 |
| --- | ---: | ---: | ---: |
| 0 | 1 | 1135 | 1135 |
| 1 | 7 | 137 | 1126 |
| 2 | 21 | 132 | 901 |
| 3 | 35 | 126 | 398 |
| 4 | 35 | 123 | 400 |
| 5 | 21 | 142 | 416 |
| 6 | 7 | 156 | 993 |
| 7 | 1 | 1357 | 1357 |

12个body复用已核身份和读出的特征，20个body新增29900完整前向、2392000 law step、19136000 cell update。17940缓存参考头先过门；全128质量头191360行，加参考头共209300 helper计算，另有原完整前向内29900个头，总头计算239200。128次decode／encode及299000新原图读出词检查全部完成。20个新body最大质量误差≤3.4416913763379853×10^-15，最低概率0，仍有大量任务退化。

owner与回收子进程CPU21.578439186秒、wall22.7937169303秒；177个末尾身份检查及5项资源门通过。0拟合、RNG、official TEST，quality_admission=false。R1先因release相对路径在编译前失败，0compile／forward；完整失败保留，R2只修正独立路由与绝对release路径，没有改模型或预算。

### 5.5 保存整数正确数的精确交互分解

独立单次分析只消费128格保存的name／rows／correct；没有新模型、头前向、标签数组、训练或TEST。Möbius系数与独立子集式逐项一致，逆变换恢复128格正确数，两种Shapley公式逐项一致。一至七阶的正确数dividend和为

\[
(-4269,\ 7513,\ -6129,\ 1785,\ 993,\ 177,\ 152),
\]

总和222恰为teacher−raw。七个单组效应全负，高阶项抵消决定端点差异；这些分解系数不受单个正确数[0,1495]范围约束。[25]

| 参数组 | Shapley值：正确数单位 |
| --- | ---: |
| input | −5741/420 |
| cell_bias | 66037/420 |
| gain_logits | 11539/210 |
| links | 1331/21 |
| initial | 10447/210 |
| readout | −143/84 |
| offset | −12311/140 |

Shapley是固定组合表上对加入顺序的平均分摊，不是单组替换收益或张量固有重要性。21对因素的全部32背景差分均保存；例如links/readout均值2495/8，范围−12至1192，包含正负背景。readout/offset均值569/2；即使固定body的实数logit对两组加性，argmax正确数仍可非加性。

完成448次Möbius更新、2187个独立子集项、448次逆变换、两式各448个Shapley项、672个pair背景。owner加回收child CPU0.745052004秒，wall0.741839676秒，终态身份与资源门均过。没有据最大格选部署候选，没有新增独立泛化证据。

### 5.6 固定读出域的解析假说没有通过

保存的128格中，mask64至95使用raw W与teacher bias，任意五组body均为156/1495正确。相同正确数本身不证明预测相同。为检查一种充分解释，另固定四种raw／teacher W、bias组合，在事前指定的完整域[-2,2]^8上计算

\[
L_{jk}=b_j-b_k-2\sum_{i=0}^{7}|W_{ij}-W_{ik}|.
\]

每个L是存储F64参数解释为精确实数时，z_j−z_k在该独立坐标盒上的精确最小值。若某类全部九个L严格正，就能证明该类在整个盒上唯一胜出；first-index相等条件另列。唯一事件精确解码180个head字，保存全部360个有理数界、2880项绝对差及40个类判定。四组均未通过任何全盒严格或first-index优势判据，40个最小界全部负。[31]

因此，“保守整个盒上被某类支配”没有解释本次相同正确数；也不能由阴性结果否定更小实际可达集合中的常量输出。B=2和四个head保持原样，没有缩域或追加前向。owner加child CPU0.350215249秒、wall0.369640585秒，全部身份及资源门通过；0特征／logit／标签／TEST读取、0模型或头前向、0训练／候选。它是精确实数的条件分析，不是实际F64执行误差证明或质量准入。

### 5.7 全128组保存预测分布：32组实际输出坍缩已定位

在全盒分析之后，另固定读取全部128组已保存预测，未重新执行模型或评分。每个组合的1495个预测均完成类别范围和直方图总数检查，完整保留128×10计数与四个预定head组。[33]

| 固定读出组合 | body组合数 | 1495行上常量输出的组合数 | 常量类别 |
| --- | ---: | ---: | --- |
| raw W／raw bias | 32 | 0 | 无 |
| teacher W／raw bias | 32 | 0 | 无 |
| raw W／teacher bias | 32 | 32 | 全部为零基类别索引4 |
| teacher W／teacher bias | 32 | 0 | 无 |

因此，mask64–95相同的156正确确实伴随整批常量预测。对这32个固定body，保持raw W而单独换成teacher bias，会从各自非恒常输出变成索引4的恒常输出；回到原bias可解除这一批组合的坍缩，但不等于提升raw原模型能力。即便W与bias一起替换后不再恒常，完整头移植仍可能明显退化，不能忽略上游表示配合。

全128组的唯一输出类数1至10对应组合数为32、6、8、22、14、11、13、9、1、12。该描述只适用于1495行已曝光DEV上的实际保存输出，不推广为整个输入域的常量函数，也不推翻5.6的全盒阴性结论。

本事件解码并计数191360个保存prediction ID，0新forward／argmax／训练／质量评分／TEST。原预测容器嵌入1495字节标签区，整文件身份校验会读取其不透明字节，算法不解析标签值、不重算准确率；没有把这一过程写成零标签字节读取。owner加回收child CPU0.582586370秒、wall0.576662024秒，完整身份与资源门均通过。

## 六、Q23稳定性：构造误差没有改变这批预测

HIA实际构造90个读出参数并保持上游前缀。新增只读分析覆盖4993行：39944特征词无差、49930 logit误差检查无违例、44937 margin全部严格覆盖、9986保存argmax核对全同。新增forward、标签解析、候选均0。[7]

最大逐类界D_c=0.00010605249863404308，最大观测logit差约2.45668587917×10⁻⁵；最小margin减界dev约0.0006702363、test约0.00145937745。虽推得更紧特征域，仍使用事前B=2，没有事后收紧。worker CPU2.294667366秒，owner树约2.568829286秒、wall2.587436669秒，末尾131pins全过。

证明保留RNE、渐进下溢和原运算顺序条件；原MXCSR／FTZ／DAZ未测，不是任意ISA保证。它证明这批OLS决策稳定，OLS仍2111/3498。不能把质量退化推给已排除的Q23误差，也不能用“原生正确”替代“能力更强”。

## 七、NDU：直接收益、泛化回退、精确排除都保留

### 7.1 旧设计中的收益真实但有限

939b只改声明的Q147。原／新增exact门通过后，首次事件因Actor loader身份投影接口出错，Actor／DP0、accepted=false永久保留。后续对同一完整候选独立验收，0新LP／舍入／换点，实际Actor与价值门通过，额外成本另计。

旧49世界、20592状态上，两套已归一化learned／independent law共享θ∈[0,1]，固定动作，终端回报仿射，费用按两端概率期望各计一次。有限DAG价值是最高7次Fraction多项式。147次多项式DP、61776状态更新、123552端点核对后：对576全状态非负，3根严格正／46恒零；对R3为4正／45零，无负区间或UNRESOLVED。[8]

这只覆盖固定49世界、共同θ的Markov插值，不覆盖逐状态独立θ、真实CTMC参数插值或未来市场。

### 7.2 新128世界没有闭合保护

一次新熵的IID64＋OOD64、固定五模型中，939b对576四端点根均值增益约+0.03340、+0.03433、+0.00953、+0.00999；但IID两law各18胜／7负／39平，OOD各4胜／3负／57平。最坏IID损失约−0.55870／−0.54526，OOD约−0.21717／−0.19486。

四项配对符号检验经Holm后都未过0.05，检验的是非零差的符号对称，不是均值零假设。quality_admission=false；正均值不是稳定收益，未显著也不证明完全无效。279650 Actor、1280精确DP、559300状态更新全部保留，owner树CPU83.049404秒；曝光账本4112→4240，原前缀不改。[9]

### 7.3 固定149支持精确对偶排除一个内系统

旧49＋新128组成已曝光177世界。固定动作族F_B已有排除；更宽C_B允许安全动作竞争，但固定基准动作仍须压过不安全动作。149个已有支持经过正列缩放、一次Bareiss、回到原dyadic乘子及独立exact-dual核验，严格排除理想saved-H／固定R3 Belief的C_B内系统。[10]

0新LP／支持搜索／模型／DP；新CPU44.639822926秒，五科学事件累计214.107038054秒。原UNDECIDED和45秒失败不覆盖。有限DAG内F_B⊆C_B⊆S_B⊆T_B⊆R_B：排除C_B，不排除其他共同安全witness、全部价值安全、仅根安全或改变表示／Belief的族。

### 7.4 语义列只使旧witness失效，不证明可行

149支持涉及148状态、101世界；预定列b=q5、τ=(6−tick)/8、d=RN64(bank7−bank1)、bτ、dτ。重复bias的对偶投影c=0；新增组c≠0，只消除这一条旧排除证据。

margin2⁻²⁰下的L2必要预算下界：一阶6.28056×10⁻⁵、bτ为8.14169×10⁻⁵、dτ为3.33636×10⁻⁴、全部五列4.91855×10⁻⁵。必要不等于充分；v=tθ回到物理margin须用η/t，不能跳过尺度。CPU1.613300294秒，0optimizer／head／Actor／DP。[11]

### 7.5 更宽S_B中的唯一固定witness分支：数值不可行，未生成候选

此次继续使用原Q147，未新增语义参数或改变R3 Belief。对已曝光177世界76522状态形成47496个相同H49／mask组，以两套原law的保存优势确定共同安全动作。177次共同正概率基准BFS找到581个符合事前规则的严格目标；按“路径概率乘优势的两law最小值”唯一选中world176的根state0、action1，路径为空。该优势是候选若通过后可用的理论下界，本轮没有实际新收益。

唯一分支编译113819个动作比较，其中73524个常数比较精确通过，40295个变量比较；连同L∞辅助约束，唯一LP为40589×148、2139193个非零项。调用前，实际数值环境重算76522个基准小头及argmax，612176个词全部与既有保存值相同。这是新小头计算，不是新hidden或完整Actor。

唯一一次HiGHS调用404次迭代后返回status2／numerical infeasible，未返回参数点；没有换target、path、witness、margin、box或算法重试。worker正常完成、owner passed=true只说明执行合同和保全完成，`accepted_fixed_design=false`。候选小头、完整Actor、represent、DP、原生调用和新参数文件均0。owner树CPU37.180523875秒、wall37.173577740秒，LP内CPU4.651548623秒已含在总量；23项源码／方法等身份和1577项runtime末尾身份通过。

这不是精确数学排除，尤其不能推出整个S_B、T_B或R_B为空。后续精确诊断见下节；原阴性结果保留，不把诊断翻写为本轮候选通过。[18]

### 7.6 旧证据迁移与直接相反行检查：完整执行后仍未决

独立事件固定原149个支持和乘子，精确重算yD=e_eta及零右端，再对113819个保存比较逐条重建，其中73524个常数比较、40295个变量比较。全部原H49、固定终止分数、合法动作和first-index严格／弱条件重新绑定，没有重算价值或换witness。[26]

149条正权重旧行只有106条能正比例映到当前固定分支，43条未匹配；其中69条匹配可使用原严格比较。40295条变量行的完整仿射规范键全不同，未发现任意直接相反行对，也未发现含严格比较的相反对。因此两项预定解释均为UNDECIDED。106条部分和中的负表达式不构成完整系统上界，不能丢掉43条后声称已经排除。

此事件0新LP、Bareiss、支持优化、target选择、候选、head／Actor／argmax、DP及RNG。owner主入口加回收child CPU17.640812767秒，wall17.676790841秒；worker峰值RSS185761792字节，13项源码／方法／引用身份、175项runtime及三原包末尾身份通过，其中实际科学源码10份。owner自身导入前缀与最终回执写出不含在该CPU样本内；原数值不可行与此次精确未决分别保留。

### 7.7 产品递归中的严格收益传递

另直接核对7e6060e2提交的recursive.rs、fixed.rs与导出入口，补足产品标量递归与Joint196研究图之间的边界。随后补齐hepta-types的类型和ONE常数：FixedQ32封装i64、尺度2^32。递归明确调用专用最近偶数舍入乘法，与通用类型的向零舍入兼容接口不同。在固定事件、discount、单位和边界下，原递归Q32乘法与截断对后续效用单调且在整数域非扩张；局部非下降可反向传递，但严格改善会被零discount、饱和或舍入消除。

原验证域要求L<H、0≤discount≤1。对预投影整数a≤b，截断后严格改善当且仅当b>a、a<H、b>L。理想实数共同discount路径有逐层割线系数a_k∈[0,1]，局部收益必须乘上前置系数与discount才能传到根。与同一批精确Q32输入的理想递归比较，512步乘法舍入的根误差至多2^-24；它不覆盖模型、外部环境或输入量化误差。Q打分margin与产品根效用差也不能直接互换。[27]

这项源码—数学推导没有新增候选或HIA端口。它明确了最终质量门应比较哪个实际根值，不能用局部优势数量、projection_count或参数恢复成功代替。

### 7.8 原预算盒内的完整43行残差：仍不能排除

进一步保留同一149行和原非负乘子，把43条未匹配行合成一个仿射残差R(Q)，106条匹配贡献保留为Λ，常数贡献完整记为C。由原物理Q恒等式，在固定R3中心c、半宽h=1/8的盒内，残差的精确上界为

\[
U_R=R(c)+h\|r\|_1,
\qquad R(Q)=r\cdot Q+r_0.
\]

唯一事件得到R(c)约−0.0038352365962630933、\|r\|₁约7.501476609794267、C=0、Λ约1.6693737799028803；U_R约0.9338493396280203，U_R+C−2^-20Λ约0.9338477475891219，均为正。实际判定使用完整有理数，不使用这些展示小数；符号角点独立代入与闭式上界精确相等。固定gamma分支与原first-index分支的两个排除门均未满足，结论保持UNDECIDED。[28]

这不证明原盒中存在解，也不改写旧数值infeasible或旧精确未决。147个原数值上下界均核验包含在精确物理盒内；未将舍入CSR当精确数学条件，也未评估旧gamma/2保存点门。0新LP／支持搜索／40295行重扫／候选／Actor／DP；实际仅绑定149记录、43行2989个非零系数、106项scale、147维support及独立角点。owner加回收child CPU1.78979753秒、wall1.804654563秒，15项源码／方法／引用身份、175项runtime及三原包末尾身份通过，其中实际科学源码9份。

从同一已保存精确结果，还能得到一个有用的纯数学局部结论。令M=R(c)+C<0、N=\|r\|₁>0，则同一first-index分支的参数必须满足\|Q−c\|∞>h_fixed=−M/N；统一gamma分支必须满足\|Q−c\|∞≥h_gamma=(γΛ−M)/N。69项正权重严格比较使前一个排除半径的等号端点也被排除；后一个端点不能排除。由保存的符号可直接推出0<h_fixed<h_gamma<1/8，无需重新求值。这给出原预算盒内一个可证排除的小邻域，原整个±1/8盒仍未决；阈值不是最大不可行半径，超过它也不代表可行或收益改善。补充单独保存并静审，未改原协议。[32]

## 八、HIA与HeptaRuntime：真实原语和完整自主系统的距离

当前已能组织模型身份、可编辑字、父中心预算、原执行图、质量门、失败恢复与实际日志，复用原owner／journal，没有另造绕准入的publisher。

实际覆盖包括F32 scatter／undo 27个人工native案例与54次fenv；真实Pocket参数apply整文件等于候选、undo等于原件；BF16参数字组件；F64／gzip typed owner；Q23真实90参数构造；以及成本相等触发拒绝和自动恢复的consumer。人工资格、真实事务、模型质量各自记录，互不替代。

Q23构造实际采用18个有号i64输入、9次checked乘法和8次加法；6次native进程覆盖226个正常返回和4个trap，另230个VM结果相同，90个真实参数按既定幂次恢复为F64。这里没有调用LLVM／C／Rust汇编代码生成，但使用GNU ld链接，编译器不是自举完成。独立的6个无号参数native证明域不覆盖本次18有号输入；同一编码器再生成相同字节也不是独立ISA证明。全模型前向仍由原Rust实现完成，不能把整数折叠原语写成完整HCSN已由HIA执行。

MCP最终真实stdio R2为12/12，R1实际11调用后断言响应层级错误，不能隐去或算成12。R2 CPU4.493440461秒，focused21三轮、main build和两次stdio工程链累计1058.084428989秒。使用独立server及合成三行registry，0生产替换／新native／模型／DP。[12]

另外并发typed value-owner研究线新增失败保留与22项metadata source-only，不能与本线stdio12/12合称“所有owner都通过”。

宿主侧仍完成NumPy／SciPy优化、Bareiss、候选规划、部分约束编译及Actor／DP。HIA可执行受限原语和谓词，不等于GPT已自主规划全部“最优修改”。REA式流程应把观察、假设、固定输入、有界构造、验证、保留／恢复逐一落到证据；自然语言解释必须有具体函数和参数族。

07:42 UTC附近的只读main引用核对为：hepta-private-ci `7e6060e2`、hepta-runtime `7c9ed8d9`、Hepta `a2bc7dd6`、heptatrader `ffec655e`。这是当前引用／提交元数据核对，不是对这些提交重新执行全仓审计。本轮实验继续绑定其各自冻结源码；并发研究分支更新不自动替代原模型、原数值环境或原native证明域。

## 九、公开WSP复现：作者结果、保存评分复算、本轮生成分开

### 9.1 Qwen首单元终态未知，不能报告准确率

sunfo T4正式research-3600s-128m-v1冻结8单元＝4臂×2batch，每batch4题。原8indices、seed0／1、thinking、temperature0.6、top_p0.95、top_k20、generated-only presence1.5、32768上限均不变。FP32／HF eager不同于作者BF16／vLLM；pilot每题1样本，不是作者全基准2样本。

c00已提交且有开始证据，provider job 176195bd-918c-4d8b-bbf1-e25f8379936b；较早观察曾受AUTH_KEYRING_LOCKED阻断。12月21日08:40:16.839 UTC／纽约03:40:16.839的一次新只读观察，原73字节stdout为`{"code":"fixed_cloud_runtime_no_longer_exists","error":"IntegrityError"}`，观察job退出2。当前看到的是原固定运行环境已不存在，不再把解锁密码库写成唯一恢复条件。[29]

**原模型终态仍UNKNOWN，不是已证失败，也不能说没生成。** 收回答案0表示未取回，已生成token／答案未知。c01–c07未派发。需核原任务的持久结果落点；若没有原权威输出，不能补造分数、重发原key或把新任务算成原任务完成。当前观察错误不等于模型运行错误。

原任务持久缓存现也已只读核验：原host durable stdout与官方jobs SQLite指定job均为unknown、submit_attempts=1、manifest为空，已验证artifact cache目录不存在。810字节IOPUB保存过running→failed／cloud_execution_stopped提示，但没有经过完整terminal manifest核验，仍不能升级为恢复了模型终态或答案。原runner仅在临时cloud cwd写结果，缺少外部持久sink。[29]

| 单元 | 已提交 | 有开始证据 | 已观察终态 | 已收回答案 |
| --- | --- | --- | --- | --- |
| c00 | 是 | 是 | UNKNOWN／最新观察为固定云环境不存在 | 0，生成量未知 |
| c01–c07 | 否 | 否 | 未启动 | 0 |

先前T4功能资格15forward、3generation／12token槽和两tensor编辑恢复，不是数学准确率。原CPU grader独立安装／24fixture通过，尚未对未收回的8题评分。59wheel事件cancelled及来源未知保留，不自动续跑。

作者保存21828评分／1819配对问题的复算为0新生成／0重新判题：MATH保存正确数15／1033／971（分母2000），GSM723／3565／3063（分母5276）。这是核对作者文件，不是我方生成复现；关闭thinking对照同时变更多个解码参数，不是单开关因果隔离。[13]

### 9.2 Car仍是整体失败的功能事件

96官方依赖隔离安装完成；原语义资格CPU180秒SIGXCPU，整体失败。52项数值前缀和raw key0的256ticks轨迹保存，goal=false／red=false／nan=false／timeout=true。质量seed0，raw PPO／rounded3sig-noedit／edited三臂尚未完成，不能写成作者1024/1024复现。CPU180.358966秒／wall193.242680072秒及缺失最终RESULT／profile均保留。[14]

### 9.3 独立云端R2准备：保持科学配置，补持久化

08:50:10–38 UTC／纽约03:50:10–38，唯一HeptaRuntime资源evaluate显示3个Colab入口已登录、ready、T4 eligible、活动runtime为0；3个Kaggle入口返回HTTP_ERROR。该结果是可申请资格，尚不保证GPU分配或软件环境合格。[29]

基于这一新证据继续准备独立R2，保留原8格、题号、两batch、seed0／1、FP32 HF eager、完整模型字和32768 token上限。新增工作集中于逐阶段、逐题结果经原host持续收集和持久化、唯一attempt及明确资源归属；原c00 UNKNOWN不改写。此段记录的是准备状态，尚未取得R2质量结果，后续执行须由其独立协议、资源和实际终态支持。

## 十、原始文献如何改变方法选择

| 原始来源 | 可借鉴内容 | 限定 |
| --- | --- | --- |
| 作者WSP原文／固定官方logs | 读结构、定位循环／完成障碍、直接编辑 | Gemma非循环问题未同样改善；作者Qwen性能不等于本轮 |
| Toolkit 2612.22773 | 工具、named tensor及同接口验证 | 35功能测试为同版独立复核，非完整222benchmark |
| ICRL 2612.24990，12月15日 | 上下文参数／FiLM折叠 | 六组算术检查非官方benchmark，上游训练有梯度 |
| Theta 2612.25075，12月15日 | 权重潜变量生成／优化 | 旧200M包含500步latent Adam，非全程零梯度 |
| WISP 2612.29333，12月17日 | 少量rollout策略修复 | 核验时代码尚未公开，未跑官方实现 |
| Steering 2611.38097 | 分离循环、完成率、token及正确率 | 经验可解集合非能力上界，保存评分复算非新生成 |
| Tool Use and Reasoning 2612.27474 | 工具／推理预算的重要性 | 14个30B–550B模型不在所有任务稳定成功 |
| 空间WSP／LoRA 2611.27089 | rank1和worked solutions可有目标收益 | 距离任务回退，数据／计算不等预算 |
| WeightCode 2611.25476 | 编入程序或外部知识 | 新结构、知识和程序计信息成本 |
| REA／Honing当前源码 | 检查、规划、tensor add/scale/replace、同Trainer gate | REA非现成权重算法；游戏Exp1可比8/12各selector regret全0，未证优势 |
| 2612.26234，12月16日 | 具名／盲化、规则和蒸馏对照 | 多重比较、随机划分及事后观测输入限制其解释，不能外推交易未来收益 |
| 2611.26841 v2，11月23日 | 任务向量写入、提示改写和连续编辑干扰 | 格式依赖、编辑器额外知识与未完成运行必须纳入比较 |

这是原始论文／作者代码核对，不计为本轮官方benchmark复现。GPT可提出假设、选择可审参数族、组织验证并解释反例；原始坐标没有天然唯一的“Belief”“Reset”名字。排列、符号、缩放可保持函数，机制语义必须由原图、输入、干预和任务价值共同锚定。[15]

新增四篇文献的版本、实际阅读范围与方法影响另存补充；两篇仅核摘要，没有假称全文复核或实验复现。上述新增文献仍为预印本。其结论支持增加语义盲化、提示改写、规则／蒸馏和编辑后旧任务评价，而不支持把“零梯度”直接写成全面能力或总成本优势。[21]

## 十一、仍需闭合的问题和最小下一步

| 问题 | 当前证据 | 下一步 |
| --- | --- | --- |
| Trader未来收益 | 最近成熟标签观测0；当前资源HOLD、有效源0、旧报价及执行启动拒绝 | 查明原启动拒绝并恢复合法成熟数据与准入；固定未来窗口后一次评价 |
| Pocket表示及ACT耦合 | 单头不可达、PRICE答案不变、公共均值与状态变化耦合 | 固定联合图、完整预算、校准语义；baseline资格后比较同约束直接法／训练 |
| First-Passage／Reset | 解析局部算子与样例正确 | 同一时钟下核首终止、reset次序、状态缓存与组合路径 |
| Call／Put和Belief | 通道方向、共同水平、终端顺序限制Q | 分离平移、偏好和状态信息，不扩大固定Belief结论 |
| Continuation Q／NDU | 旧49保护，新128有损失，C_B精确排除；唯一S_B固定分支数值不可行，精确迁移及原盒残差仍未决 | 保留43未匹配项，区分固定分支与更宽集合；禁止把数值不可行扩成全族排除 |
| HCSN共同适配 | 固定128组合全部完成；126个部分替换均退化，单组、排列和anchor未恢复 | 绑定具体读出域或机制干预，改变目标／可表达信息后使用新独立评价 |
| 原生系统 | 原语／参数事务／质量谓词／stdio通过 | 按可信边界补缺失规划求解；宿主代码不贴native标签 |
| Qwen质量 | c00较早观察受锁，最新原固定云环境不存在；其他未派发 | 只读核原持久结果，保留未知终态与8格分母；不能用重跑冒充恢复 |
| Car质量 | 原功能事件整体失败 | 按实际256tick成本准备新独立资格，旧失败不翻转 |

### 11.1 解析结构为什么有用，又为什么不能代替整体目标

从原HCSN程序可以直接抽取状态合同：在原目标构造与理想实数常数下，边界更新是157/160与3/160的凸组合；输运保留系数至少63/160；active、age和escape有完整质量账，reset沉积使用新边界坐标。由此得到原八维特征的理想有界域。这份源码—代数对应已独立静审，没有新增模型执行，也没有把理想分数余量称为完整F64机器证明。[20]

这些合同保证状态演化的数值／物理有效性，却不保证标签可分、读出匹配或根价值改善。完整128格正确数的交互也必须按评价函数解释：固定body下实数logit对W与bias加性，但argmax后的准确率可以强烈非加性。因此，性能交互不能直接命名为唯一的物理耦合机制。

可以把一个有限时域策略的改进分成两步。先用原策略的精确价值评价新动作的局部优势，再用新策略的状态到达权重累计这些优势。根收益取决于两者乘积：即使某个状态的优势严格为正，若根无法到达它，根收益仍为零；多个动作同时变化时，还必须排除正负优势抵消。只报告“多少状态变好”无法判断起点收益。

这也是选定严格根目标和保护到达路径的原因。路径上需要共同合法的动作，以及各被保护law下严格正的转移概率；目标优势需要在同一基准价值、费用和终止定义下计算。把已经改善的某行改成更大分数，并不能自动生成这条路径。全状态保护、起点保护、平均起点改善、最差世界保护是四种不同接受标准，需要事前选择，不能根据结果切换。

两端点law逐状态保护也不自动证明全部混合法安全。固定策略时，可以把统一θ下的价值展开为有限次有理多项式，核验两端只是必要步骤；Bernstein系数全非负可给充分证明，负系数本身却不是反例，必须找到精确代入的负值。没有证明又没有负值见证时应保留未决。本轮工具明确保留这些状态，而不是不断加深分割直到得到想要结论。更强的逐状态独立混合族，又是另一个问题，不能从共享θ结果推出。

固定基准动作压过所有不安全动作，是便于线性化的一种充分约束，却可能过严。若其他安全动作可以胜出，策略仍可能安全。对这个内系统的对偶排除值得保存，因为它能停止重复求解；但不能借它否定整个更宽安全集合。本次原Q147尝试已把共同安全witness、严格第一最大值规则、固定终端常数以及唯一目标路径写入合同；其数值不可行仍需限定为所选内分支的求解终态。

### 11.2 从理想权重到实际参数字之间还隔着四个检查

第一是表示身份。保存hidden只支持固定上游的读出研究；改W1或scorer.1后，原hidden不能继续被当作真实新输入。若某数学证明依赖理想GELU锚点与捕获F32 hidden的距离，未测误差必须作为条件保留，不能设为零。

第二是参数实现。一个理想有效增量可以有多种LoRA因子表示，但因子字的L2预算与合成有效矩阵预算不同。实际A/B舍入以后，B·A、index_add及两linear相加的顺序都会影响输出。相同实数函数不保证相同F32字；合并头与未合并头必须分开重放，原保护条件在实际存储点重新检查。

第三是动作语义。first-legal-maximum的tie规则、温度、概率阈值、合法mask、费用和reset次序都是模型行为的一部分。不能把原始margin增加当成已接受动作，也不能在PRICE答案变化后继续把旧parent_correct当作新答案的正确性标签。保护中间logits虽可作为充分条件，仍须明确是哪一组输入、哪个输出和怎样的浮点容差。

第四是模型质量。参数文件、原图、预算和保护全通过，仍可能没有新增正确答案或根价值。质量门必须单独比较同批数据和事前目标，并保留零收益。回滚证明恢复了原参数，不证明原模型本来就安全；研究artifact可以保留供复现，也不能因功能门通过自动晋升生产。

### 11.3 如何比较直接编辑与训练而不省略成本

同目标对照需要相同输入、标签或teacher信息、可编辑空间、预算和接受标准。闭式法可能用一次SVD取得平方目标的最优点，梯度法则只到固定步数；应同时报告目标差和真实任务指标。若比较标签ridge与交叉熵，必须承认目标改变。若直接法使用完整teacher，teacher的训练知识和采集成本不能记成零。

完整账单至少包括候选规划、依赖与数据准备、特征捕获、构造或训练、存储量化、原图验证、失败尝试和独立评价。本轮分别记录了这些已观测部分，但并没有完整Agent token／推理总账，不能据小头数秒宣布总成本领先。编译和纯I/O恢复不算质量进展；它们有工程必要性，但不能替代新的模型证据。

复用保存结果可节省重复前向，前提是原输入、模型、图、数值环境和来源身份一致。复用的评价必须标明回顾性质；已经看过的结果不能再称盲测。每次新增模拟种子先排除有证据的曝光账本，只能声称排除已收录身份，不能声称跨所有对话绝对未用。官方test一旦完成本轮评价，就进入曝光集合，后续机制诊断不能继续把它当未见数据。


“避免反复训练”不是把所有训练排除。已经有效的方法是：先证预算是否可能跨门；对相同最小二乘投影不反复换固定度量；用精确对偶停止被排除的构造族；把构造、预算、执行与质量失败分开；用同一原输出图和完整回滚核验实际参数。它减少无效尝试，但不能消除上游训练、数据和独立评价的成本。

六机制的结论仍须独立成立。状态表示要检查是否保留任务信息；First-Passage／Reset要检查首达分布、时钟和reset顺序；Call／Put须区分相反方向与公共水平；Belief须检查概率语义和终端干预；Q须遵循合法动作、第一最大值tie与费用；NDU须落到根回报及事前保护。解析数学提供可证明的接口，局部正确不等于所有依赖已满足。

后续工作也不能靠增加实验时长伪装进展。每项新增事件应有唯一问题、预定候选和预算、完整负结果，以及失败后是否需要新信息的判断。本轮已经越过20小时持续推进节点；这不是单个实验的计算时长，也不替代尚缺的外部输入或科学结论。

### 11.4 已记录成本的范围

独立核对的阶段账本含18个事件组，其中15项CPU可以不重叠相加，有限已知合计192.475646646秒；它不是整个20小时工作的总算力。该冻结版本的HCSN五个动态事件共119241次完整前向、9539280次law step；后续128格及其交互事件另记，不能悄悄混入旧版本。[22]

| 已完成事件 | CPU秒 | 成本范围 |
| --- | ---: | --- |
| HCSN固定14臂DEV后TEST | 56.781663251 | 69902完整前向；编译及owner范围按原回执 |
| 同特征闭式／梯度拼接 | 6.980794 | 含dispatch自身与回收子树；内部worker时间不重复加 |
| 原七组16臂 | 17.529636867 | 23920完整前向 |
| 对齐后的11臂 | 12.556833549 | 16445完整前向 |
| Anchor补偿 | 4.221272647 | 2994完整前向 |
| OLS精确残差 | 1.956456975 | 精确算术及固定头计算，无新动态前向 |
| S_B固定分支 | 37.180523875 | 含一次LP及76522基准头重放，无新候选完整Actor |
| 七组全128组合 | 21.578439186 | 20个新body、29900完整前向；12个body复用，包含嵌套读出 |
| 128格精确交互 | 0.745052004 | 保存整数表上的精确分解，0新评分 |
| 固定分支精确迁移 | 17.640812767 | 原149恒等式、113819保存比较重建、相反行检查，0模型或求解器 |
| 原盒43行残差 | 1.78979753 | 同一支持的精确support上界，原盒仍UNDECIDED |
| 四head固定B=2域 | 0.350215249 | 180原参数字、360精确间隔界，全盒优势解释阴性 |

五项后续完成事件另有独立成本补充，新增有限CPU42.104316736秒，与旧15项有限合计后为234.579963382秒；不与NDU另一重叠累计相加，也不含其后直方图0.582586370秒或新云端尝试。[35] 固定原型的六个HCSN动态事件共149141次完整前向、11931280次law step，均按各自原调用账本累计。

Qwen实际终态、CPU、生成token和前向仍未知，明确保留null；不能记零。原教师训练、Agent推理／token、全部远程I/O及其他阶段未形成完整同口径总账，因此本轮不据小头数秒宣称端到端总成本更低。固定14臂结果图与可重建数据、绘图源另存。[23]

### 11.5 原生Weight-Space Programming子系统的具体接口方向

实际结果支持把AI Agent放在假设与计划层，把可执行权限收束到有类型的参数事务；它不支持让模型根据张量名称任意写数值并自行宣布收益。下面是基于本轮结果的接口设计，未将待补模块计为已经实现。

| 层 | 必须携带的信息 | 本轮对实现的约束 |
| --- | --- | --- |
| 模型与语义清单 | 源图、张量布局、存储字型、共享参数、合法动作、时钟、费用、终止、根目标 | Pocket、HCSN、Joint196和产品NDU四张图分开；同名机制不能替代对应关系 |
| 可编辑族 | 参数坐标、父中心、预算范数、固定上游／可变上游、gauge代表与依赖闭包 | scorer.3的rank1不构成额外限制；ACT受PRICE统计量影响；保存hidden仅支持原上游 |
| 有界计划 | 待证机制假说、明确目标、构造方法、输入信息、预计费用、失败条件 | 先判门槛可达性；同OLS等价类不重复优化；使用teacher必须计上游训练 |
| 参数构造与事务 | 原字身份、完整write-set、量化／溢出规则、应用后读回、恢复字节 | 已有原语可继续复用，不能绕过原owner或把宿主构造贴成HIA |
| 原图验证 | 实际顺序、舍入、第一最大值规则、缓存失效、状态／概率／质量约束 | 参数可表示和全模型同精度执行分别验证；预算内也可能质量失败 |
| 全局目标与保护 | 原NDU根值、被保护世界／状态、未来窗口、最差结果与明确接受门 | 局部优势需到达；产品Q32根和Joint196根分别计算；新世界回退即保留／恢复 |
| 失败解释与复用 | 事实失败位置、完整负结果、被排除的参数族、可复用固定特征 | 只在身份与上游不变时复用；静态排除、数值未决和质量拒绝不能混为一类 |

Hepta Neuron的解析结构最适合先编译成有限可验操作：共享θ下的价值差、固定读出上的凸问题、概率／质量不变量、首达和reset时序、共同水平与方向的分离、以及Q32递归根的严格传递门。GPT负责提出哪个可验问题值得计算，解析结构负责把结论限制在真正检查过的范围。当前HIA承担已实现的算术／参数字原语和谓词，Rust owner承担文件发布、恢复与持久化；未迁移的求解器继续如实标明宿主实现，不能把JSON、gzip或fsync也写成HIA端到端完成。

下一次独立质量比较应从同一冻结父模型出发，采用相同可编辑空间和信息预算，至少包含不编辑、预定直接法、同目标梯度法以及原训练目标四类，并把规划、特征捕获、teacher、构造、验证和失败全部计费。已经完成的14臂与128格不得重新称为盲测；如果新的假说来自它们，下一次质量结论必须使用新封存评价。对真实Trader，还必须先恢复有效行情和成熟标签，分类器或模拟世界的成功不能代替这一步。

## 十二、证据入口及交付边界

公开仓库保留源、方法、聚合、失败及必要身份；私有输入、逐行状态／价值、权重和设备回执保留Library。实验始终使用原冻结SHA，不追随main漂移。研究分支的每次发布须fresh-head CAS并固定提交逐字回读；不同并发owner的成功范围分别说明。

[1] [固定14臂完成，6b1b53aa](https://github.com/TrillionniumFoundation/hepta-runtime/tree/6b1b53aa45ec3bcc7827a2a0ca056b55845c07ad/experiments/weight/hcsn_fixed14_dev_then_test_20261221_4e1f_r3/completed)。[完整私包](https://chatgpt.com/library?file_id=libfile_fde3_f-ed73a0ce429c81919fee3c184ba632b5_8da960a3c0b48191a74898256d846263&account_id=personal)，12381337B，SHA256 2e8e7e4d681299ebb687b36b3ef8138dbdef376b147962703953fbfc64e7a301。

[2] [Pocket真实状态私包](https://chatgpt.com/library?file_id=libfile_fde3_f-ba6e924d657481918e9f5fc4a1192768_8da960a3c0b48191a74898256d846263&account_id=personal)。06:20UTC附近分次读取，不是当前实时或原子状态。

[3] [PRICE Phase B b668336c](https://github.com/TrillionniumFoundation/hepta-runtime/commit/b668336c34cf3e861e803c9448a631c3dde533a9)；[均值事后诊断0a3e3aeb](https://github.com/TrillionniumFoundation/hepta-runtime/commit/0a3e3aeb3e703ed1063d3ffd6d745dd62769faa8)；[保状态几何02220c5d](https://github.com/TrillionniumFoundation/hepta-runtime/commit/02220c5d8aa184ed2aa1cdb6c29fe74fc84d5b78)。

[4] [特征拼接方法及实际结果d58dc334](https://github.com/TrillionniumFoundation/hepta-runtime/commit/d58dc33487a3ec2d3edaf68a90f96c8c0d508be9)。[精确OLS残差、投影引理与后验标量推论31b4a06d](https://github.com/TrillionniumFoundation/hepta-runtime/tree/31b4a06dc5d0bf3490cdca50b95ce23611651d6b/research/wsp_hcsn_ols_exact_residual_20261221_r1)。[完整精确残差包](https://chatgpt.com/library?file_id=libfile_fde3_f-45a211bdcaec819197a3ff394e1df31e_8da960a3c0b48191a74898256d846263&account_id=personal)，1996878B，SHA256 605f703b61980e8bc1ee97dc0651f3650c4ef5e30f273b632aa259cf9e1e1695。后验推论的独立静审在发布后追加，单独保全，不冒充事前释放门。

[5] [七组16臂f80cc345](https://github.com/TrillionniumFoundation/hepta-runtime/tree/f80cc3456f169f778ae45bdce06927bd931b7ae3/experiments/weight/hcsn_seven_group_attribution_20261221_4e1f)。[完整交付包](https://chatgpt.com/library?file_id=libfile_fde3_f-2c31978b70648191bb65fe1287f574ed_8da960a3c0b48191a74898256d846263&account_id=personal)。

[6] [aligned11实际完成9d4d538c](https://github.com/TrillionniumFoundation/hepta-runtime/tree/9d4d538cd24745330a0374c12cc66dd2b0243070/experiments/weight/hcsn_aligned_ten_attribution_20261221_4e1f/completed)。[原始完成包](https://chatgpt.com/library?file_id=libfile_fde3_f-862bf68a51fc8191abd1cab13e5eaa2f_8da960a3c0b48191a74898256d846263&account_id=personal)，6710045B，SHA256 8d1e2e12f628c0fef0494c779c35a56c30a831e04ffe515883f0f9ffddfa339f；[含纯I/O恢复失败及审阅的完整交付](https://chatgpt.com/library?file_id=libfile_fde3_f-6084e88517808191a8625f42ffb8bb67_8da960a3c0b48191a74898256d846263&account_id=personal)。84成员原包逐字恢复，8个公开文件按固定提交全文回读；未重跑科学事件。

[7] [Q23预测稳定性0429656b](https://github.com/TrillionniumFoundation/hepta-runtime/tree/0429656bd938e11ee544e0bc4acc033b83e1852b/research/wsp_hcsn_q23_prediction_stability_20261221_r1)。[完整实际包](https://chatgpt.com/library?file_id=libfile_fde3_f-0643eb21a5e8819194692d75468f892c_8da960a3c0b48191a74898256d846263&account_id=personal)，6289929B，SHA256 09c3abc259a3a36a621b1fcbca17caf6b47be776d5a25f16a7a06e49799f1e3d。

[8] [旧49世界连续混合法b32cae8b](https://github.com/TrillionniumFoundation/hepta-runtime/commit/b32cae8bbcac4040ea87e69a7fd1d9ea328c78ba)。[完整私包](https://chatgpt.com/library?file_id=libfile_fde3_f-cb97fdd440ec8191b606ff34986c3878_8da960a3c0b48191a74898256d846263&account_id=personal)。

[9] [Fresh6固定128世界d5017799](https://github.com/TrillionniumFoundation/hepta-runtime/commit/d50177994d679be37a2945f25e573c993038140b)。[完整私包](https://chatgpt.com/library?file_id=libfile_fde3_f-86fc4101daf4819196f6bf7f60af1024_8da960a3c0b48191a74898256d846263&account_id=personal)，46516448B，SHA256 ac76fd55965a0f0cff494663d6de6d2e485873bd591c17560bc90b1801c5aa1c。

[10] [C_B固定149精确排除42791f64](https://github.com/TrillionniumFoundation/hepta-runtime/tree/42791f64a53f2e4ded1120af5a9c46d906902787/research/wsp_joint196_cb_fixed149_exact_exclusion_20261221_r1)。[完整私包](https://chatgpt.com/library?file_id=libfile_fde3_f-43ec20c2dab4819187f20608d7c7c4ff_8da960a3c0b48191a74898256d846263&account_id=personal)。

[11] [语义列诊断／S_B准备a0dfab4f](https://github.com/TrillionniumFoundation/hepta-runtime/tree/a0dfab4f0dd1b6de1333086e12e0c7d82b75d8c5/research/wsp_cb_semantic_dual_feature_diagnostic_20261221_r1)。[完整私包](https://chatgpt.com/library?file_id=libfile_fde3_f-edc41c4a7c4c8191a31cbb20a854e768_8da960a3c0b48191a74898256d846263&account_id=personal)。

[12] [MCP stdio R2实际2c9d1fa2](https://github.com/TrillionniumFoundation/hepta-runtime/tree/2c9d1fa22a6a73eb87fb8ec8cc5082029a679400/research/wsp_joint196_mcp_stdio4_r2_actual_20261221)；[F32原生资格1f2cbd06](https://github.com/TrillionniumFoundation/hepta-runtime/commit/1f2cbd06cb4cd49be79d98b8694bdb0c0289ad7f)。

[13] [作者保存评分复算908161c8](https://github.com/TrillionniumFoundation/hepta-runtime/commit/908161c8a862e4d814d5fbf72b2f85954a6fe071)。c00唯一运行身份、观察锁定与其余7格未派发证据留控制包，没有产生新的准确率表。

[14] [Car功能事件失败fc0cc057](https://github.com/TrillionniumFoundation/hepta-runtime/commit/fc0cc05790c18ffe61f62891b0d0e5f523753347)；[原完整失败包](https://chatgpt.com/library?file_id=libfile_fde3_f-3cc858ee55748191977c175b44219dd2_8da960a3c0b48191a74898256d846263&account_id=personal)。

[15] 原始公开来源：[作者WSP](https://rikiyat.github.io/blog/weight-space-programming/)、[Toolkit](https://arxiv.org/abs/2612.22773)、[ICRL](https://arxiv.org/abs/2612.24990)、[Theta](https://arxiv.org/abs/2612.25075)、[WISP](https://arxiv.org/abs/2612.29333)、[WISP项目](https://um-arm-lab.github.io/wisp/)、[REA](https://github.com/morluto/rea)、[Steering](https://arxiv.org/abs/2611.38097)、[Tool Use and Reasoning](https://arxiv.org/abs/2612.27474)、[空间WSP／LoRA](https://arxiv.org/abs/2611.27089)、[WeightCode](https://arxiv.org/abs/2611.25476)、[Turing复现](https://www.turing.ac.uk/news/publications/replicating-weight-space-programming-writing-and-reading-neural-network-weights)、[Edits Without Abilities](https://huggingface.co/blog/Misraj/edits-without-abilities)。来源的发表状态、环境、任务和评价差异保持原样，不能把链接列为我方已复现清单。

[16] [canonical anchor补偿实际完成23fb92af](https://github.com/TrillionniumFoundation/hepta-runtime/tree/23fb92afa462c7130e3e9c22f74df6cdc7f8cbd7/experiments/weight/hcsn_anchor_compensation_20261221_4e1f_r2/completed)。[完整完成包](https://chatgpt.com/library?file_id=libfile_fde3_f-4cc3d8f6ce3c8191b0b5529fcf65f3d4_8da960a3c0b48191a74898256d846263&account_id=personal)，3409955B，SHA256 89e019fe1495a20c4b43353e872bb64da440db1eaa93f5b66f912a366c2482dc。

[17] [Pocket最新资源／来源只读核验87064015](https://github.com/TrillionniumFoundation/hepta-runtime/tree/870640153e0f88256f2e1f0b57926e08993e552d/experiments/weight/pocket_guard_source_readonly_20261221_4e1f_r2)。[完整私包](https://chatgpt.com/library?file_id=libfile_fde3_f-ba5bd5193288819194bc953e3710d4c6_8da960a3c0b48191a74898256d846263&account_id=personal)，328011B，SHA256 3fa4b63963e568156c22288b5b5f21be4f3583eec0ed93916b212d83dd2e6578。原候选未来失败登记与本次资源／来源观察分别保留。

[18] [原Q147固定S_B分支实际阴性结果1043351d](https://github.com/TrillionniumFoundation/hepta-runtime/tree/1043351d59099dc381efc122fdf0f7cbc98dd3b4/research/wsp_sb_fixed_witness_q147_actual_20261221_r1)。[完整私包](https://chatgpt.com/library?file_id=libfile_fde3_f-18da24c006bc8191b9751ad471dd4e56_8da960a3c0b48191a74898256d846263&account_id=personal)，73541580B，SHA256 1fa4bb1c5ad7b0693e358380a1375f6c0d0cbc1c7d4813daa31859f5b23581f6。18个公开文件固定提交全文回读，唯一LP和全部阴性终态保留。

[19] [连通类对比及logit gauge的OLS等价推导29b582d4](https://github.com/TrillionniumFoundation/hepta-runtime/tree/29b582d45dd7cfb03628978f89ecd5258d71e266/research/wsp_hcsn_logit_gauge_contrast_ols_20261221_r1)。[Hepta_HCSN_Logit_Gauge_And_Contrast_OLS_20261221_ZH.md](https://chatgpt.com/library?file_id=libfile_fde3_f-abf0bfde16b48191b600c94327a06e00_8da960a3c0b48191a74898256d846263&account_id=personal)，7087B，SHA256 91d857277cdf8d2b0bbe57d99d84beaf54fd941bb9c5b629119fc6b51f259934；独立纯静审通过，0新科学执行。

[20] [Hepta_HCSN_Operator_Invariants_20261221_ZH.md](https://chatgpt.com/library?file_id=libfile_fde3_f-e60ee2bb62508191a3829a4f5eaa2ba7_8da960a3c0b48191a74898256d846263&account_id=personal)，5498B，SHA256 33601afff0ab6fdfdb3982eb4b9c2bce7ef24941e89d9348005819919dfb6ce0。[独立静审](https://chatgpt.com/library?file_id=libfile_fde3_f-2548e2813ac481919daa0273ab5021f9_8da960a3c0b48191a74898256d846263&account_id=personal)，原源码dd67a328，0新执行。

[21] [Hepta_WSP_Literature_Refresh_20261221_ZH.md](https://chatgpt.com/library?file_id=libfile_fde3_f-d78e1e77a60481918859f56a215686ae_8da960a3c0b48191a74898256d846263&account_id=personal)，v1，SHA256 79b7e7b8be84d302ca4675afaa5132ce2e510278c141264287417275e094c810。四篇原始文献的日期、阅读范围和限定分别列出。

[22] [WSP_Scientific_Event_Ledger_PUBLIC_20261221.json](https://chatgpt.com/library?file_id=libfile_fde3_f-f5d0f6ff7f0081919bd3e0568b0d780d_8da960a3c0b48191a74898256d846263&account_id=personal)，33941B，SHA256 1b144b83817adffb12a148d4799d0b06694970fed5a365de42c4093619d72fe8。[Hepta_WSP_Scientific_Event_Ledger_20261221_R2_Corrected.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-251a1b670aa08191bd991172f3958b7e_8da960a3c0b48191a74898256d846263&account_id=personal)保存32个原回执、两项数学静审、R12阶段静审及三处仓库URL勘误；旧R1未覆盖。

[23] [Hepta_HCSN_Fixed14_Test_20261221.png](https://chatgpt.com/library?file_id=libfile_fde3_f-c734ab5004248191a1676a797291f510_8da960a3c0b48191a74898256d846263&account_id=personal)，346268B，SHA256 81aea56c338712c34955ea01f37c0222187184591e28bb812d78968881994237。[Hepta_HCSN_Fixed14_Test_20261221.svg](https://chatgpt.com/library?file_id=libfile_fde3_f-df6cee8fa55c8191b1b58bbe1f0fc87b_8da960a3c0b48191a74898256d846263&account_id=personal)与[可重建源包](https://chatgpt.com/library?file_id=libfile_fde3_f-11b64c2f9c9c819186f98a5ac060ff8a_8da960a3c0b48191a74898256d846263&account_id=personal)同时保存。

[24] [七组128组合实际完成5ce11adf](https://github.com/TrillionniumFoundation/hepta-runtime/commit/5ce11adf075a84e8f0042b8d3ca01dbd706dee4b)。[Hepta_HCSN_Aligned128_Factorial_Completed_Actual_20261221_R2_Final.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-d6c1386cc4e081919bf600fbed3c4427_8da960a3c0b48191a74898256d846263&account_id=personal)，25372883B，SHA256 d836d9bf94c2b2d61abd8ed7e1228598186a4bda355cb1609feaa5dc64b6cab5；424成员最终私包保存完整实际输出、冻结来源和传输回执。R1编译前失败、R2唯一路由修正保留。

[25] [128格精确交互72eecbc6](https://github.com/TrillionniumFoundation/hepta-runtime/tree/72eecbc6e84215141dbcd84fd907151edf52f903/research/wsp_hcsn_aligned128_exact_interactions_20261221_r1)。[Hepta_HCSN_128_Exact_Interactions_Completed_20261221_R2_Full.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-358a55da66d48191ba85c1defd303f77_8da960a3c0b48191a74898256d846263&account_id=personal)，142234B，SHA256 ecf67ef527dc55d63a37fd5ea6773b8ea92f7928eb39245dd830c79bd6ff3ae0。聚合源仅为既有128正确数，0新评分。

[26] [固定分支精确迁移a92ced5c](https://github.com/TrillionniumFoundation/hepta-runtime/tree/a92ced5c2f3f395122fcced38cbedd4f0491b02a/research/wsp_sb_fixed_branch_exact_actual_20261221_r1)。[Hepta_SB_FixedBranch_Exact_Completed_20261221_R1.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-85a47e6e2f7c819197f0807a9be714de_8da960a3c0b48191a74898256d846263&account_id=personal)，10975521B，SHA256 73ac6493b121a29be3f115dd72a125eba1994aa9a8f60fbd411a3f45bceea9d6；106匹配、43未匹配、未发现相反行的完整未决结果保留。

[27] [Hepta_NDU_Recursive_Q32_Propagation_20261221_ZH.md](https://chatgpt.com/library?file_id=libfile_fde3_f-4734f6e785a08191bc9cc774b3e84334_8da960a3c0b48191a74898256d846263&account_id=personal)，5154B，SHA256 df050c3bfe88851107b12ce20b9b0ee965be5233e93c6b04a08280b56c8c4349。[Hepta_NDU_Recursive_Q32_Theory_and_Source_20261221.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-809ad270ccac8191b4931ab62ea5f106_8da960a3c0b48191a74898256d846263&account_id=personal)，17722B，SHA256 47f574723b916424782f744fbf113f1e51b0eea03b9e3ea71079b43461c881d6；保存原说明、独立静审、三份NDU源码及两份hepta-types源码、原Git blob核验与后补类型/舍入调用链说明。0新科学执行。

[28] [固定43行残差盒实际fc89d94d](https://github.com/TrillionniumFoundation/hepta-runtime/tree/fc89d94db334e732c11f417a25413a02bd477279/research/wsp_sb_fixed_residual_box_actual_20261221_r1)。[Hepta_SB_FixedResidual_Box_Completed_20261221_R1.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-f6f60819e3188191a00a0f3b312d6ce9_8da960a3c0b48191a74898256d846263&account_id=personal)，10888444B，SHA256 866181086d6180ac219c082e5b1eba3e11e4a89388ac560bf8f122b49962e8a0。原全盒精确上界为正，COMPLETE/UNDECIDED与全部有理数、源／运行时／owner保持原样。

[29] [Hepta_Qwen_C00_Readonly_Observation_20261221_0840.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-0230320ee7e08191a26a5417259aa4fe_8da960a3c0b48191a74898256d846263&account_id=personal)，6097B，SHA256 6c30d62e019fb049ef93a70a2d2045c047fc01ad6edde71707d8e75686c82da6。[Hepta_Qwen_C00_Persistent_Cache_And_Readiness_20261221_R2.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-55765a8fbad48191b3ce73e390fcb874_8da960a3c0b48191a74898256d846263&account_id=personal)，34383B，SHA256 da98dac7b683872025e1aceb1344a8eb5231ec940ae4ca3173211802370f2329；保存原观察、指定job缓存与唯一资源发现原回执，0新allocation／模型。

[30] [Hepta_HCSN_128_Interactions_20261221.png](https://chatgpt.com/library?file_id=libfile_fde3_f-57b497d7baf481918cd0a4b762adbe8a_8da960a3c0b48191a74898256d846263&account_id=personal)，283374B，SHA256 0018af569f511e788a2d3acce5c4ee9d5cd1efa3232fb3359a250a11beaac3e1。[Hepta_HCSN_128_Interactions_20261221.svg](https://chatgpt.com/library?file_id=libfile_fde3_f-6f0dcad991e08191aa8fa276432096ca_8da960a3c0b48191a74898256d846263&account_id=personal)及[Hepta_HCSN_128_Interactions_Plot_Source_20261221.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-0385a160356881918a3d0709730f44f8_8da960a3c0b48191a74898256d846263&account_id=personal)保存固定聚合数据和可重建绘图源，0新模型或评分。

[31] [四种固定head的B=2域界06cdd4e0](https://github.com/TrillionniumFoundation/hepta-runtime/tree/06cdd4e04fe3c866c9b18158b4c993ff13db7b52/research/wsp_hcsn_fixed_head_box_bound_20261221_r1)。[Hepta_HCSN_Head_Box_Dominance_Completed_20261221_R1.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-13564211269481918ea60761f3b18f06_8da960a3c0b48191a74898256d846263&account_id=personal)，92434B，SHA256 a25a44650571e8cbc103d4e2e330d33c55cc0e2770c80429a82ab7936871ada9；45成员完整保存全部360有理数界和阴性解释，公开投影与私有原参数分开。

[32] [Hepta_SB_Residual_Radius_Mathematical_Supplement_20261221_R1.md](https://chatgpt.com/library?file_id=libfile_fde3_f-a34d82eb898c8191a12b46cfd9345e9f_8da960a3c0b48191a74898256d846263&account_id=personal)，3219B，SHA256 fcfff4be8468b1d42dad613cc6014ed5eb73f69286b39ff73f29b227d25161c1；同一固定分支的小半径必要改动下界，0阈值数值计算、0新模型／求解。单独根静审保留端点区别及原±1/8盒仍未决。

[33] [全128保存预测分布47d854b1](https://github.com/TrillionniumFoundation/hepta-runtime/tree/47d854b1ba524acb1310054b5c9cff21c6fe882b/research/wsp_hcsn_aligned128_prediction_histograms_20261221_r1)。[Hepta_HCSN_128_Prediction_Histograms_Completed_20261221_R1.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-f7c3a16257ec8191a51b9658227e2b5d_8da960a3c0b48191a74898256d846263&account_id=personal)，126120B，SHA256 b4693525b4d6c6ed4045b26f35027b675c14da508a946f4ced8be9b256e31b86；完整37成员保存原容器与全部128直方图，0新评分／模型。

[34] [INDEPENDENT_SCOPE_REVIEW.json](https://chatgpt.com/library?file_id=libfile_fde3_f-3354b49a5ec48191939f41b52682aeb3_8da960a3c0b48191a74898256d846263&account_id=personal)，16871B，SHA256 a7b61372d7a94a0a9eeddc08904c31bd90604c9936d15123a2733dd2b737c469。保存08:46:39 UTC快照五节全文、逐节SHA及审阅范围；后续澄清和新增段落不冒充已被同一版本审过。

[35] [Hepta_WSP_LateFive_Cost_Appendix_20261221_R1.private.zip](https://chatgpt.com/library?file_id=libfile_fde3_f-ad272eb4da7c8191acf24ec9a6942d1a_8da960a3c0b48191a74898256d846263&account_id=personal)，47908B，SHA256 33872ab01c70c9bd16958902bb79019f61a7015608827f38e64dc592fe5f92ae；旧账本及五份原owner逐字保全，新增有限CPU42.104316736秒，加旧合234.579963382秒。不是整个研究成本，也不含稍后直方图或新云端尝试。

