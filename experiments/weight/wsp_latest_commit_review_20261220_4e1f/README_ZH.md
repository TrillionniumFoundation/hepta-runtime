# 新提交093ed0d的独立只读核对与本轮结果边界

固定核对hepta-private-ci commit 093ed0d0ad891d918adf2fc563b6424bb9b38df9。执行器离线后改用GitHub connector读取11份完整原文和结果，未修改仓库、未重跑LP、Theta、模型或求解器。下列frozen2288、Theta配对、X85及单隐藏单元推导属于6016别轮既有成果；4e1f本轮新增是ACT原源验证、joint196 r3和本次只读核对，不得重复计功。

## 1. frozen2288关闭了一个确定的不可行子问题

固定BP4的H49、Belief行与2288指定标签（1387 design+901 fresh），只准改147个Continuation Q参数，完整196维头到R的L2≤4。共有5760可编辑比较、1822固定比较，相对BP4需改变21个动作。唯一HiGHS LP完成622次迭代，结论依赖99个非负有理乘子的严格分离证书，不依赖LP success或phase-I目标。99个支持比较来自98个状态：53 design、45 fresh；新追加位置2275、2277在支持中。这不是已证最小冲突集。

精确分离余量约0.016144334986703028。独立验证器直接读取原BP4/R F32字、原2288状态和LP乘子，重新构造全部比较及99条支持RHS，不读取编译RHS、不导入LP。完成一次算术重建，CPU0.784秒。第一次错误protocol SHA在科学输入读取前被拒绝；失败与改正调用均保留，不能计为两次LP或删除失败。结论以原Actor的gamma100算术合同为条件，未证明普适BLAS等价。

这足以停止同一H/B/标签/半径内继续换求解器或追加训练。它不排除改变表示、Belief、允许动作集合或显式重定义预算，更不证明全局NDU无解。旧2241/2272证明分别适用旧标签，不能替代本次2288独立证书。

[冻结报告](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_closed2288_necessary_outer_20261220_6016/REPORT_ZH.md)；[必要外域方法](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_closed2288_necessary_outer_20261220_6016/METHOD_FOR_REVIEW_ZH.md)；[原输入独立RESULT](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_closed2288_independent_raw_review_20261220_6016/RESULT.json)。

## 2. Theta是能力保留的反例，不是无梯度获胜证据

同一10000个CIFAR-10测试样本，original/decoded/refined正确数为8512/3964/5875。Refinement相对decoded修正2550例、损坏639例，净增1911；相对original损坏3007例、修正370例，净少2637。类别8从914/1000降为114/1000，再降为7/1000。30000次样本访问不是30000个独立样本。

原实验实际执行500次latent backward、500次Adam step；此次配对审计新增model/optimizer/test examples均为0。平均权重重构误差略降，最大坐标误差却上升并伴随能力损失。没有传统目标模型训练对照，不能宣称直接编辑战胜训练。对Hepta的含义是能力保留与机制分层必须独立检查；CIFAR结果本身没有定位Hepta的某个权重缺陷。

该报告形成时，两份85,383,224B端点权重已经生成打包，但实际取得的端点ZIP下载块为0。输出审计成功与端点交付欠缺是两件事；应续传既有固定归档，不能为交付重跑训练。

[Theta配对报告](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_theta200m_paired_saved_output_20261220_6016/Theta200M_Paired_Saved_Output_Audit_20261220_ZH.md)；[配对RESULT](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_theta200m_paired_saved_output_20261220_6016/execution/RESULT.json)。

## 3. X85封存时点与后续hidden核验不能混用

X85分报告和reconstruction/RESULT仅封存输入恢复：2288次public43、96096个mass/bank F64词原样复制；X85 SHA为68a8ce70ef1aaf8937c26ba4182b24fb57bb50563756d7a3b381458867539abe。该次执行hidden/represent/head/Actor/DP/optimizer均为0，不能把它的RESULT称作H48执行结果。

同commit总报告§8.26和单隐藏单元论文§8追加记录随后唯一2288行GEMV+tanh：fresh901行、43248个词全部匹配；design1387行中1326行、23942个词不同，最大差精确为3/2^53，状态MISMATCH_DO_NOT_ADOPT_RUNTIME。不能继续写‘hidden尚未运行’，也不能写‘hidden等价已闭合’。

本commit新增文件列表没有对应H执行的独立RESULT；本次这组H数字直接核对的是已提交总报告/推导对既有原件的记录。最终若引用原始H回执，应另列Library原件，不能用reconstruction RESULT顶替。真正数值缺口是原design隐藏量生成合同及当前表达式/平台差异的来源，不是缺真实X85；极小误差也不能覆盖原H或忽略严格动作边界。

[X85封存报告](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_x85_reconstruction_20261220_6016/REPORT_X85_RECONSTRUCTION_AND_H_PREPARATION_ZH.md)；[总报告§8.26](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_current_checkpoint_study_20261218_6016/Hepta_Weight_Space_Programming_Research_20261218_ZH.md)。

## 4. 单隐藏单元已有推导，尚无新实际候选

实际85→48→4 Actor只改一个隐藏单元，85个输入权重加1偏置形成共享86维变量。各动作分差为仿射项加共同Belief的tanh项。非退化比较至多三个根；first-argmax的开闭端点、相切、恒零、clip零平台及STOP强制单点等式都需保留。固定区间分支后得到条带/等式约束；选择神经元或分支仍非凸，分支最小范数不等于全局NDU最优。

BP4固定Belief行精确系数L1=8165863721/1073741824≈7.60505，理想|h|≤1域不触及±700 clip。这排除特定路径的clip激活，不替代实际dot/tanh/exp误差合同。尚无实际单元选择、86维候选求解、F32存储后全闭包验收或同预算训练对照。原Q147 KKT ABI不能直接当86维第一层接口；权重行和偏置位于两个张量。

[单单元推导](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_single_hidden_unit_intervals_20261220_6016/Hepta_Single_Hidden_Unit_Interval_Editing_20261220_ZH.md)；[STOP/clip补证](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/093ed0d0ad891d918adf2fc563b6424bb9b38df9/qualification/wsp_single_hidden_unit_intervals_20261220_6016/Hepta_Single_Unit_STOP_and_Clipped_Root_Corollaries_20261220_ZH.md)。

## 5. 与本轮ACT和r3的正确关系

本轮ACT针对当前pocket Laya的实际72×256捕获，不是85→48→4 BP4。原MaskedActionLinear、原v2门和原三层norm_report已经实跑：20tests/0skip，四臂全预算通过；protected对32个PRICE输入的64个ACT输出词零漂移，全部ACT=0、cost=0.5。它关闭部署语义和预算绑定，没有获得收益改善，也没有解决BP4的2288固定目标。

r3的优化范数中心是原parent fit_53_A；tanh trust、reference安全价值和射线起点中心是既有closest_highest reference。二者不可混称。数据来自a0555bae的Joint196 v2固定设计：old_00、train_00..15、validation_00..15共33世界，13452状态、8202 hidden49/mask groups，每世界independent/learned两套law，共66图、26904 state-law。train/validation都是历史名称，全部已参与设计，不是fresh OOS。输入清单SHA为a630539d1ed3fa2db01dddb12ceca9d9fe54c063dc75eefcdee2c3d6e2f858dc。

reference已经把W1的charge输入列index=3的48个元素全部置零；其余W1列与b1保持parent。r3完整保留这一既有representation deletion，没有新增第一层编辑。reference SHA为b7a831c5cf7f0e76c0e4cbe87735ca7af134d35451d1aa9ebf9245cf94656870。

r3允许四行4×49 binary64头共同变化：Continuation Q147和Belief49。它将相对parent的头范数0.10591779845933509降到0.10584605417884294（降0.0677358117%）；固定W1删除范数0.49292910014266234；全网络范数0.5041802036949955降到0.5041651365898732（降0.00298843648%）。36348约束严格通过，13452 Actor/66 DAG/26904状态更新完成。相对reference动作零变化、价值全相等，新增NDU=0；相对parent的608项改善是reference既有收益保留，相对旧v1仍有32项下降。

r3自身无optimizer，但方向来自r2的解析Jacobian SLSQP；全链仍计1次solver和累计317.343秒，失败不能隐去。解析可行射线不是原最小范数最优解。它尚无F32或HIA执行/回滚、pocket映射。故其参数族、中心、约束、世界身份和执行精度都不同于旧固定BP4 H/B、F32 Q147/R4/2288标签问题。正确结论是：在另一固定设计上，保留既有表示删除并允许Belief/Q联合，可以构造略小范数的reference-value-safe候选；没有推翻或解决旧不可行命题。

r3上述定义由root与ndu代理的真实完成报告及专门消息确认。本次执行器离线，未伪称重新读取其本地原始文件。

## 6. 下一步真正未闭合的目标

1. 把17个缺口世界已知安全闭包实现为可共享权重，同时保留其他世界价值。应保留允许安全动作集合的自由度，或显式改变Belief/表示；不要继续求同一已证不可行固定Q目标。

2. 追溯design隐藏词来源并建立新表示实际数值合同，之后将86维理论候选编码为F32、逐状态和完整价值闭包验收；极小误差不能静默换runtime。

3. 将当前ACT的局部回答正确性、成本门与实际全局utility连接。在原半径内不能过门的末层上反复训练没有解决表示可达性。

4. r3仍欠最小范数最优性、reference之上的新增NDU、独立OOS及等总成本训练对照。旧Theta或旧161世界训练对照不是r3的新对照。

5. 能力保留按Call/Put、First-Passage/Reset、Belief、Continuation Q、风险与世界分层检查；不能用平均NDU抵消局部退化，曝光设计数据与新独立窗口分开。

6. 原生owner实际binary/source/profile/hash、两张量共同编辑和完整回滚需独立资格。复用现成数值核；不能用新共享debug binary继承旧资格，不能用HIA程序generation rollback冒充模型权重回滚。

7. 已生成证据的可靠保存/交付仍需补齐：旧Theta端点归档传输、本轮r3完整私包Library保存是交付任务，不应触发科学重跑。

旧成果应以‘截至093ed已存在’进入背景/累计账本；本轮只记录ACT原源四臂、r3解析射线及本次只读审阅的真实工作。

## 文档保全补记

本核对在本地执行器离线期间完成，原文暂存于会话状态；执行器恢复后将同一核对正文落盘并发布。本文件是本轮新撰写的审阅文档，不是093ed原报告的字节级恢复，亦未新增求解器或模型执行。

ACT的不可达界仅适用于冻结72×256 hidden后、当前64列末层可编辑族及既定温度/门。三层完整norm_report通过只证明候选满足原预算，不证明允许同时编辑scorer.1、scorer.3和ACT末层时的全族不可达。联合编辑可能改变进入ACT的上游特征，当前冻结hidden回放不覆盖这条路径。

