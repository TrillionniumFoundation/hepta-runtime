# R2 恢复身份：原 I/O 会话不重启

R1 的本地打包 session 51494 在断线后终态 UNKNOWN；环境恢复后原 /home 准备目录和ZIP不再存在。R1整体 source/contract/input manifest 的 SHA 保留，但原完整JSON和4份新源的 post-write 单项pin未保全。用预工具payload重建的同长source manifest与R1 SHA不一致，不能声称R2恢复了原R1完成源码身份。

R2是新的、仅I/O的准备版本。6份原R7助手与两个完整Library来源包逐字匹配原SHA；3份新owner/worker/loader取自已公开的原预工具payload，metrics从原PhaseA函数AST重新提取。新源码、合同、路径和event key分别冻结并重新交root审阅。没有任何R1或R2科学启动。此次不修改24槽/14文件、480顺序、原图、容差或资源预算；原失败、Unknown和来源保留。

# 固定24槽 / 14个独特权重的 PRICE Phase B（准备，尚未执行）

## 科学问题与范围

原Phase A已经在固定32条训练行上产生24个槽位，含直接ridge、同约束PGD检查点、标签置乱、范数匹配随机、保护与无保护两组，以及NOOP与原始值重打包。由于若干检查点的实际9988字节文件完全相同，本次只重放14个独特文件；24个原槽位及其原训练/保护结果完整保留，不能把重复文件算成新的独立模型。

本次使用此前成功捕获的480条已曝光历史样本的scorer.3输入H、pooled所在ACT输入、原始logits、mask、row_id及原标签。旧32与480严格不重叠，但这不是新未来窗口，也不能恢复成未曝光holdout。模型、14个文件、24槽映射、算法检查点及数据顺序在本事件前固定；不重新拟合、不调步数/半径/温度、不因结果选择或晋升模型。

## 实际模型路径

使用原部署RowLoRALinear的未合并F32路径；共享scorer.3为1×768单行，在七个选项H上评分。每个PRICE行同时计算原未合并和F32合并结果；质量指标只用未合并结果，合并结果仅作浮点差异诊断。

ACT重放使用原DecisionModel.forward尾部AST：PRICE softmax → top1 / gap / entropy / 选项数统计 → [原pooled; 新统计] → 原ACT0(256×772) → 原GELU none → 原MaskedActionLinear → 原v2_action_inference。完整ACT0来自原base的实际存储词，不通过GELU反演。原W1、ACT2与pooled保持原值；不调用W1、LayerNorm或mmBERT encoder。

直接加载旧候选因素到隔离的原wrapper，并调用原三层norm_report。原parent为范数中心；LoRA因素存储距离不代替effective预算。所有14个固定点都保留，包括此前保护失败的候选；本次没有自动晋升门。

## NOOP前置兼容门

第一个文件必须是原latest SHA94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0。它的480次PRICE/ACT重放必须先与原捕获logits比较：每个F32词采用已声明32×eps32×max(1,abs(original))经验容差，PRICE argmax和原v2研究建议必须一致。

任一行失败即保留原480个输出与失败并停止，不继续其余13个文件，不改容差或换精度重跑。这个门只验证固定表示重放的经验兼容性，不能保证逐字相等或覆盖其它设备。旧72的已通过兼容结果在本次仅作来源；不会重跑旧72模型路径。

## 统计与全部对照

对每个独特文件保存全部480行的未合并/合并PRICE logits、ACT logits和原v2建议，随后用原Phase A的price_metrics函数原AST计算raw-logit CE、Brier、准确率、7×7混淆表和逐行指标。以本事件NOOP为配对基准，给正确性增/减/不变行数、逐行CE/Brier差和整体均值差。24槽再映射到这14份结果，不重复前向。

原32训练指标和40 ACT保护结果从原Phase A已保存结果直接引用；不重新拟合或重评估它们。480上的PRICE/ACT漂移使用原8×eps32残差函数作描述性诊断；它不成为事后选模型或额外筛选的门。原保护失败不能被480表现覆盖。

480的parent_probs、parent_correct未捕获，继续为null；不能把latest或新候选的结果伪称parent。此事件不计算交易收益、ACT/NDU cost或部署后calibrated指标。旧冻结校准器绑定原latest；不能将它默认为每个编辑候选的原始校准状态。已有calibrator/纯prior的193/480结果属于另一次固定保存概率描述，不能与这里不同算术路径的raw指标混称。

480行作为同一固定历史域报告，不把14模型或两条浮点路径当独立样本，不新增随机置信区间或p值。

## 固定调用与成本合同

完整成功时：

- 1次原头context构造；保留原构造种子与CPU RNG前后hash。无Kineto；动态native RNG次数为null/unobserved。
- 14次固定adapter载入和原三层norm_report；不写新权重文件。
- 6,720次PRICE成对行重放，包含6,720份未合并和6,720份合并输出。
- 6,720次原ACT尾部重放，每次包含1次原v2 gate；另有480次原保存ACT logits的v2调用用于NOOP兼容比较。
- 4遍完整123文件环境校验，单遍3,144,849,132字节，四遍12,579,396,528字节，另加原verify_runtime单独Python ELF hash、输入与source校验，均计入事件成本。
- 0新encoder、W1 forward、拟合、梯度、校准、native owner或候选文件创建。构造器之后的显式算法随机调用为0，不把构造器内部native RNG计为0。

每60行保存进度，记录已完成前缀。若缺完整worker终态，未知尾段成本保留UNKNOWN，不能从最后进度反推其后调用为0。原工具内部的部分失败调用不视作已完成。

拟CPU180/181秒、owner全程wall240秒、worker AS4GiB/RSS1GiB、整体输出128MiB、单文件4MiB、启动free≥1GiB；单核affinity、线程1、nice15。拟外层原HeptaRuntime/systemd进程组兜底使用100%CPU、MemoryMax1GiB、timeout300秒。此处仍是准备，尚未取得实际执行release。

CPU/runtime严格复用原R7成功profile：Python3.14.4、Torch2.13.0+ROCm7.14.0、NumPy2.4.1，profile SHAa423df7cf67215382b6f362986c62e572259230929ceaf4eb2021fde937a5f12。禁用GPU可见性，保留is_initialized、/dev/kfd及/dev/dri描述符和全部映像检查；不关闭描述符或放宽白名单。若环境已变则失败，不能边跑边扩profile。

Cloud既有CPU私输入合同8MiB小于本准备约28MiB输入，且不是原Torch数值环境。拟在原Pocket4合格CPU环境离线执行；没有新GPU捕获、云分配或生产服务动作。

## 准备与失败保存

新独立目录包含原32/40权威文件、14个旧adapter、原Phase A完整结果、480所需3362文件子集、相同9头snapshot和全部源码/描述符。原完整480归档另已保存；这里明确是最小所需子集，不能称本地子目录含全部6241原record。

准备阶段仅进行了stdlib AST/原字节SHA及输入schema核验：72旧行、480新子集、3361被loader引用的record（另有manifest）、父标签null、旧32排除均通过；没有导入NumPy/Torch。初始只读roster草稿误用不存在的训练指标键得到null，保留该准备文件；R2直接引用实际train32_metrics，无模型或候选变更。

最终执行需要root审阅源和固定合同，保存最终release/协议到Library，再create-only staging并逐SHA回读。原输入与生产文件只读；source、协议、manifest、候选任一变化即拒绝。失败不自动重发、改阈值或增加新候选。

## 后续联合编辑的边界

本Phase B不改变上游几何结论或候选集。后续“W1只保护train mu_bar、再用ACT0低秩补偿恢复旧40 preactivation”是另一项待准备研究族，必须独立冻结ACT0完整矩阵、pooled、统计变化、alpha/半径和F32实际验证。本协议不会借480选择该编辑或用几何大范数结论声称所有联合安全编辑都不可行。
