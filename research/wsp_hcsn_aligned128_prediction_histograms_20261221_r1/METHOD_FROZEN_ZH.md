# 原128格保存预测的固定直方图诊断：执行前合同

状态为READY_FOR_ROOT_REVIEW，0统计执行、0前向。全部开发数据此前已曝光；这是单独的事后描述，不是盲测或新holdout。

## 固定问题

上一轮128格的mask64–95均156/1495正确，尚不足以证明它们实际输出同一类别。B=2全box解析界已是阴性，不缩小该界。本事件只检查原已保存的预测本身：**全部128个mask、全部1495行、全部十类直方图和唯一预测类数**。不选子集、不改模型，不将这个统计用于选候选或部署。

输入是原唯一完成的`wsp4e1f-hcsn-aligned128-factorial-20261221-v2`的预测文件、完整owner、payload manifest和冻结128 roster。v1在编译前路由失败，0forward；它不作为科学输入，不被覆盖。v2的owner COMPLETE、177个末尾身份检查、五项资源门和128模型metadata重新绑定，但不重新读取模型参数或执行资格。

## 文件布局及标签边界

ALL128_PREDICTIONS.private.bin共192879 B：8 B `HCSNP01\0`，随后四个big-endian u32为1495、128、0、0；24 B header后是**1495 B真实标签**，prediction后缀是`[1519,192879)`的191360个u8，顺序为sample-major、每行mask0至127。原factorial.rs的rows()与写入循环给出固定源码依据。

本合同允许对完整原件做不透明复制、SHA及稳定读取，因此**会触及1495 B标签区字节**；不得声称0标签字节读取。算法只解释header和固定prediction后缀，不切片、转换、比较或输出标签值。不得读取原RESULT的correct、accuracy、confusion或label_counts，不得重算任何准确率。原RESULT仅以owner及manifest中已保存的bytes/SHA作来源身份，其内容不是本事件输入。

prediction后缀另保留独立SHA256，原完整文件SHA也保留。没有读取TEST、features、hidden、logits、训练集或其它预测文件。源、四个原输入与关键Python文件执行前后hash闭合。准备期仅复制和哈希不透明原件、阅读schema/metadata及解析新源码AST，不解码prediction ID或统计。

## 固定输出与算法

一次按原sample-major顺序读取全部191360个class ID，逐值验证0≤ID<10，累加hist[mask][class]。每个mask必须有1495个预测，所有1280计数为整数且和符合原行数。原1495是硬合同，不接受1485或其它数字。

全部128表按mask0…127保存：name、模型SHA、body mask、1495行、十类计数、出现的零基类ID、唯一类数、是否常量及常量类ID。另固定报告唯一类数1…10的分布和全部常量mask列表。

四个预定32-mask块全部报告：0–31 raw W/raw b；32–63 teacher W/raw b；64–95 raw W/teacher b；96–127 teacher W/teacher b。每块保留所有常量mask，并检查32个body是否在这1495行上都输出同一个常量类。不能只展示64–95，不能用标签数量解释类别语义。

不计算交叉熵、Brier、accuracy、Möbius或Shapley，不做两两逐样本比较、显著性或CI。常量于这1495个已存预测不等于常量于全输入域；不推翻B=2阴性，也不是物理机制因果结论。

## 一次执行与资源

唯一event key为`wsp-hcsn-aligned128-prediction-histograms-20261221-r1`。新增：1个header检查，191360个ID解码/范围检查/加一，1280计数资格，128表，4个预定head块摘要。0 model/head forward、0 law/DP、0 optimizer/gradient/RNG、0新参数、0标签值解析及评分。

沿用已通过的有界owner：owner加完整回收child CPU≤10秒、owner wall≤20秒；worker9/10秒CPU软硬界、实际spawn→reap≤17秒；每进程AS256MiB、单文件2MiB、目录8MiB、终态预留64KiB。继承限制只收紧，-I -B，create-only输出与claim。最终成本包括源/输入/runtime末尾hash与目录枚举，不把worker前缀再加进owner树。原失败、缺失终态分别保留，无自动重跑。

完整准备包含原owner、manifest、roster、含标签但未解析的原prediction container及新源码/协议。root单次release、最终预包Library保全后才可启动。实际结果完整私包保存；公开表只含直方图、唯一类数和边界，不含标签、逐行预测或模型权重。
