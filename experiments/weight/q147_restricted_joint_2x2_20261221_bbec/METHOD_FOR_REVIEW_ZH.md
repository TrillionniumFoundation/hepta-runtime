# 固定 Body / Q147 的受限 DP 目标与分数对齐：2×2 冻结协议

**真实fit和177世界新评估均未运行。** 本目录源码已完成8组合成资格；root审阅完整protocol/source freeze后才能启动。本文与PROTOCOL_FROZEN.json共同规定本次事件，不回写已完成319单世界run_v1。全部177世界已曝光，无新holdout；Fresh6、Fresh64不用于拟合、选择或调参。

## 资产与当前角色

原父SHA为563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86；R3为90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff；E6为e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4。三者非Q147的规范化字面内容一致。只改动作1/2/3各48hidden+bias；B49、body与解析core固定。

| 当前角色 | 世界 | 状态 | 动作1/2/3合法行 |
|---|---:|---:|---|
| old33 train：唯一拟合来源 | 16 | 5,984 | 2,843 / 995 / 604 |
| old33 validation：唯一新价值选择来源 | 16 | 7,100 | 3,486 / 1,184 / 713 |
| 选择冻结后的已曝光审计 | 145 | 63,900 | 31,108 / 10,477 / 6,804 |

原保护另含original49的历史信息：当前audit中17世界、7,508状态已经处于该历史约束域。它们是old33_00_old_00和16个fresh5_exposed16，不能声称从未参与构造。其他128世界也早已曝光。世界为根值配对单位，禁止随机拆状态行或把同DAG状态当独立样本。

恢复已核414项preparation、2,488项E6输出及56项Common成员。ASSETS_FROZEN、补充receipt与原common binding保存逐文件SHA。原46686的全部shared H、identities、有理阈值、legacy中心和原checker均已恢复，不拿单坐标95域旧通过结果替代联合147门。

最新main核到11ce5c38852a9186db80ffa31c2b8f8c23655600。并行root-aware为X85单ReLU WAIT的LP/hinge BP，终点重接A/B改变标签或Q4/Q5；均不同于这里固定B49的同一受限oracle、raw/aligned×ridge/same-J Adam。

## 同一当前数值epoch

历史H来自Python3.14/NumPy2.4.6，本次资格是Python3.12/NumPy2.3.5/Torch2.5.1 CPU。不能把旧H伪称当前整网执行。每role实际父Actor只运行一次body，观察同次tanh的H48；13臂共用该H并逐状态执行原完整4×48 GEMV、偏置、sigmoid、mask和最小index tie。禁止以3行dot或批量GEMM替代。

parent/R3/E6也在当前epoch重算头、动作和双law DP；新候选不减旧缓存值。旧H与fixed输出漂移另报。每stage前后绑定完整数值profile、库SHA、线程数和FE_TONEAREST。world.root须为0；原prepare_law核完整边、概率归一化、严格DAG和tick递增，保证所有合法策略proper。

父完整50-word输出和H保存；其他臂保存Q3并与父固定47词无损重建完整输出，重建SHA逐臂保留。选中候选最后全177完整原Actor回放，与共享body/head结果逐字一致才绑定质量；no-op已实际执行完整父Actor，不重复算。共享body费用仍计入独立使用任一方法的完整成本。

## 目标、权重和算法

以固定Q0/Q4/Q5及tie选bar(s)，分数t(s)。精确受限DP只允许合法continuation与bar，得到Vdagger/Qdagger；Vstar另算，仅作上界。raw目标为Qdagger；aligned为Tdagger=t+Qdagger-r_l(s,bar)。同一受限oracle隔离了score gauge，不同时改变teacher动作域。

每action仅取合法行，omega=1/(2 M_a n_wa)，世界与两law等权；非法Q不填零。Phi为H48加1，无标准化、无law ID。D相对563ac父Theta0，形式目标为0.5 sum omega*(Phi*(Theta0+D)-Y)^2+0.5 lambda||D||²；lambda=1e-3且含bias，eta=1，无line search或超参网格。

先一次计算三组共享Graw=Phi.T@(omega*Phi)，固定Gcanonical=0.5*(Graw+Graw.T)，再加lambda I。保存raw/canonical SHA、最大反对称差、M49及三组Cholesky。两个target共享M；各自g49=Phi.T@(omega*(Y-Phi*Theta0))。用Cholesky因子的两次NumPy solve求D，失败不改lambda。共享Gram/分解费用单列，不能全部记入raw臂。

Adam对同一Phi/omega/Y和D=0初态，Torch F64 full-batch真正反向传播1000步；lr=.01、betas=(.9,.999)、eps=1e-8，无额外weight_decay。保存1001个训练loss，不用validation选epoch。原full-batch J仍直接计算，另报canonical quadratic J与gradient数值差；同一形式目标不代表浮点路径逐位相同或等算力。

## 候选、实际存储和原保护

四主臂是raw/aligned×ridge/Adam。每个ridge另配3条PCG64随机控制，seed固定20261221/22/23；两个target复用同seed的147个标准正态方向。按ridge实际F32落盘增量范数在F64归一化后，再RN32。第二次量化的范数差另报，禁止补偿或重抽。共10新端点及3历史基线，仅四主臂有入选资格。

候选存RN32(Theta0+D)，F64精确提升回模型后重新读取147词并显式重算actual-storage J。理想实数最优性不自动属于量化端点。exact teacher与实际F64监督数组分别保存。Phi别名的实际F64目标/权重方差下界以Fraction计算，不将数值目标冲突冒充动作不可行。

原46686保持19,959 old比较、10,322 new比较、16,404 fixed-B trust及一次196维R4。active正margin已含在rhs，仅检slack>=0，不能额外套编译tightening；old常数仍rhs+2^-36<=0，new常数保留strict规则。原Fraction外盒另检。

历史R4/box的legacy parent196中心另绑SHARED_PARAMETERS，不等于ridge的Theta0。R4为||Theta0_Q+Dactual-cQ_legacy||²+||Bfixed-cB_legacy||²<=16；B固定不代表第二项为零，不能改为||D||<=4。

## 选择与审计

先冻结10新端点、三基线、训练数据/统计/费用，再validation。准入仅使用validation16全状态双law相对当前parent不退化、预先original49 exact guard/R4/box及validation实际原动作/路径保护。train16价值只报告，不增设选择门。

合格四主臂以Fraction依次排序：min_l(mean_validation_world DeltaV_l)、两law均值、负actual patch平方范数、臂名升序；不是mean_world(min_l DeltaV_l)，跨target不使用J。独立no-op的排序量为(0,0,0)；无主臂优于它就保留原父字节及原失败。

selection绑定validation费用与全部development原始文件，冻结后才对145已曝光audit统一评全部13臂。失败不换赢家、不增lambda/seed/steps。全部负根/负状态、保护失败、两类oracle gap及R3/E6地板保留。生产checkpoint从未修改；研究失败回退指向原父。

## 原生接口、验证和费用

六NPZ为target×action，键m:F64(49,49)、g:F64(49,1)、parent_f32:F32(49)、numpy_delta_f64:F64(49,1)、numpy_endpoint_f32:F32(49)、eta_f64标量1。完整另存parent_q147_f32/raw_endpoint_q147_f32/aligned_endpoint_q147_f32，均F32(3,49)。CANDIDATES_FROZEN保存native_qualification_cases及native_q147_identity、原父和训练来源SHA。实现资格阈值为backward inf<=5e-13、relative NumPy D inf<=2e-9；质量绑定仍要求完整147 F32词逐字相同，不同端点不追加审计择优。

每个策略用原Fraction DP，另以从raw law独立归一化的递归实现逐状态核对，根occupancy独立验证价值、任务费用和调用数。N-K=1区分模型调用与continuation。统计用世界配对root差和2×2交互，不为已曝光面板宣称新holdout显著性。

净变化是DeltaV-c_candidate*N_candidate+c_parent*N_parent-offline_cost/M。同单价c时扣c*(Ncandidate-Nparent)，不是无条件只扣候选N。任务费用已含在V。未知pricing/owner/generation/M不填零，因此本事件无生产NDU或部署准入。

H和标签属于共同必要成本；Gram/Cholesky是两个ridge目标共享、Adam不需要的专有准备。独立方法成本必须包含其所需共享部分。stage与whole-process计时包括IO/诊断等未分摊余项，不能拿solve/Adam两个局部计时宣称端到端加速。所有失败保留，无自动重试。

事件上限CPU900秒、wall1800秒、单文件64MiB、总保留1GiB。场所优先HeptaRuntime Colab、Kaggle；root启动收据绑定可用性或不适用证据及实际venue。本地合成资格不意味着已经消费云算力。完整source freeze经root审核同一协议/源码SHA后才启动；当前仍无真实fit。
