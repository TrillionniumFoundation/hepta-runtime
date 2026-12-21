# 固定上层通道排列后的 HCSN 功能与十组干预（准备阶段）

## 问题及来源

原七组16臂已唯一执行并完整保存。raw为1135/1495、anchor为1357/1495，七种add-one与七种leave-one在各自端点上均退化。原始结果不改变，也不把本次变成第二次挑选较好的相同实验。

root后来仅以六组权重的归一化精确距离比较全部576个4+4排列，未读标签或运行模型。唯一最小排列下层P=(0,1,2,3)，上层Q=(0,1,3,2)，生成1526字节 cb17a50eafffad41c2d691807d0d231c18ba6d5045ca8d8ca18cab7d4623f1be。本次固定消费这个已落盘点；不再搜索排列、比例、符号、半径或标签最优点。

这是一项明确的开发侧后继诊断。输入是已反复曝光的同1495 dev；原codec为8个原时间点，每点重复10步，共80步、5输入，此处遵循原契约。没有新训练/梯度、没有正式测试读入，官方14模型test名单不增加新候选。下文任何功能或准确率结论只在实际唯一事件完成后成立。

## 1. 功能等变关系与实际资格

每个新cell i继承旧sigma(i)的bias、gain、自连接、initial；上层跨层links行按Q交换，下层列按P恒等。lower drive的逐项运算顺序完全不变；各upper驱动仍按同一lower 0..3顺序相加。因此，在原无跨cell约简的step/law_step中，以逐步归纳可推出每个cell的状态、events和观察都按sigma对应。Call/Risk双通道不互换，full-law/Euler/FIFO/reset语义原样。

8维输出特征应按 [0,1,3,2,4,5,7,6] 对应原teacher，两个4维块分别为上层时间平均和最终boundary。最终readout同时排列，但F64逐项加法次序改变，因此不要求logit逐字等同。

先对aligned teacher运行同1495行，共1495完整forward。资格必须全部同时满足：

- 11960个输出feature字逐字等于原已保存teacher的上述排列。
- 14950个logit满足固定门 abs(new-old) <= 64*EPS64*(1+abs(bias)+sum_j abs(phi_j*W_j))。scale从原保存teacher feature和原未排列folded W/b，按j=0..7顺序F64求值；EPS64=2^-52。
- 所有1495 argmax与原保存teacher相同，即分类正确数1357；不因差异小而放宽该门。
- 原physical门：max mass error<1e-11、minimum probability>=-2e-14，全部输出/aggregate有限。

该数值门是预先固定的同环境功能验收；不是对任意F64环境的逐字等价证明。旧缓存只有features/logits，没有完整每cell轨迹/最终状态；本次不能声称实际逐字重放了不可得的旧完整状态。cell级对应是原源码归纳结论，实际检验范围为所列feature字、logit与argmax。

失败后写出teacher诊断及原完整输出前缀，停止，**十个hybrid forward均为0**。不能换排列、放宽门、改模型或重新启动。

## 2. 固定十种组干预

组索引沿原166参数layout：input[0:20]、cell_bias[20:28]、gain_logits[28:44]、links[44:68]、initial[68:76]、readout[76:156]、offset[156:166]。

仅对实际被上层swap影响的五组cell_bias/gain_logits/links/initial/readout，各做add-one与leave-one。add从raw复制对应aligned组；leave从aligned复制raw组。完整组界不变，不按个别cell或最后成绩重新挑坐标。十一模型（一个已存在aligned teacher及十个新byte-composition候选）在首次forward之前按固定recipe全部写出并decode/encode检查；具体十个新候选SHA随首次构造保存，不在观察功能或标签结果后另选。

固定mask顺序 [127,2,4,8,16,32,125,123,119,111,95]。input/offset原组字在P=I、Q上层swap下完全不变；不新增其两组重复干预。未新执行的等变版本不会被标成新的逐字logit/准确率实测结果。

资格通过后，每行运行固定十臂，共14950完整forward。另在add_readout和leave_readout两个现成输出上，分别核对raw保存features与同次aligned teacher features，共23920个feature字；不为这些检查增跑body。

没有人为准确率接受阈值。十臂全正、全负或混合均完整报告；quality_admission永为false。功能失败与负向分类结果严格区分。

## 3. 保存基线与对比

旧group16缓存HCSNG01按原row-major布局，完整SHA绑定，其labels顺序必须等于development_inputs.bin。从中读取raw、anchor及对应十个原未排列hybrid，共12臂，只重算保存logit的metric/argmax，不运行原模型。17940个cached-row评分计入成本；其correct、CE、Brier、预测直方图、confusion及macro-recall必须与旧RESULT一致。

新11臂各与raw、原anchor、相同未排列intervention比较，33个固定配对×1495=49335 pair-rows；报告wins/losses/prediction changes。五组继续报告A=accuracy(add)-accuracy(raw)、L=accuracy(aligned)-accuracy(leave)、L-A；CE同理。这是两端点上下文对比，不是全因子交互或Shapley，组尺寸不等，不作p值或独立样本伪扩充。

原teacher完整features/logits的缓存来源是已通过同模块、同desktop/rustc的原七组事件；该事件又逐53820字匹配原四臂。完整旧状态不存在不会被补造。

## 4. 调用和资源封套

全部通过时：11×1495=16445新完整forward，1315600 law_step，10524800 cell update；11 decode/11 encode；10新干预checkpoint加一份原aligned点复制。17940 cached评分、49335 pair-row比较；1495teacher输出先资格再14950hybrid。0训练、0优化器、0新RNG、0排列搜索、0新test。

同desktop、原rustc1.95编译flags保持。旧16臂科学child实测CPU15.019833s/wall16.312590s；按11/16线性估计约10.33s CPU只作预算解释，未运行测得。新owner限60 aggregate CPU秒，driver140wall；compiler_version15、build45、science60wall；独立systemd unit150wall、outer165、h180；CPUQuota100%、MemoryMax1GiB，FSIZE16MiB，owned tree32MiB，启动free1GiB/运行free512MiB、日志每流1MiB。不用这些估计代替实际完整成本。

继承任何更小有限限制均不得抬高。原bounded_support不改；owner在wait后、原件最终hash和tree检查后再判CPU/wall。外层只可kill本事件unit/child，Restart=no。单次失效保留首个终态或UNKNOWN，不重跑、不换key。原source/core/输入/host工具pins前后都检验。正式执行前仍需root审阅release、完整Library prelaunch、desktop exact stage/readback。

## 当前状态

本目录prepared-only。没有编译、执行Rust/模型、读取正式test或新建十个模型。原hcsn_qvi.rs字节不变；owner来自已通过旧16臂，新增provenance/11臂/teacher门绑定。文件复制、SHA、Python AST和纯源码差异检查不计成数值资格。

