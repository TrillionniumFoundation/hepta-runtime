# 固定读出偏置能否解释常量分类：B=2 精确域界的阴性结果

## 实际结论

唯一预冻结事件已经完成，但四种固定 W×b 组合都没有通过全 box 的常量类别判据。每种组合、每个类别，都至少有一个竞争类别的精确最坏 margin 为负；严格唯一类证书和预声明的 first-index 证书均为空。

| 固定组合 | 有序 pair 界 | 十个类最小界中负值数 | 全域严格优势类 | first-index 全域类 |
| --- | ---: | ---: | --- | --- |
| raw W / raw b | 90 | 10 | 无 | 无 |
| raw W / aligned-teacher b | 90 | 10 | 无 | 无 |
| aligned-teacher W / raw b | 90 | 10 | 无 | 无 |
| aligned-teacher W / aligned-teacher b | 90 | 10 | 无 | 无 |

原128格开发集里，mask64–95的正确数同为156/1495，只是本次事后诊断的动机。本事件不读取该表、标签、逐行features或logits。**不能用“对整个[-2,2]^8都由偏置强制同一类别”来解释原现象。** 阴性结果也不否定更小、受状态和动态约束的可达特征集合可能落在同一分类区域。

未在看到结果后缩小B、调整公式、改排列、重跑前向或选新候选。完整360个精确有理数界、40个类判据及所有负值保存在私有完成包；公开文件投影全部类证书和计数，不公开原权重或逐pair参数差。

## 解析判据和执行口径

四个组合及顺序在参数解释前固定，B=2不变。对每个j≠k，计算

\[
L_{jk}=b_j-b_k-2\sum_i|W_{ij}-W_{ik}|.
\]

这是独立坐标box上该logit差的精确最小值。一个类的九个界都严格正，则该类在整个box唯一胜出。另预声明first-index规则对更早类别要求严格正，对更晚类别允许零。两种证书分开保存，不用零tie改写主判据。

原HCSNQ001模型1526 B，完整身份先后核验。原198 B header和schema保持；只解码`[806,1526)`的90个读出字，其中W为`[806,1446)`、b为`[1446,1526)`。两份模型共180字通过整数IEEE bitfields转为精确dyadic Fraction，包含subnormal，拒绝非有限数；前76个body参数不做数值解码。源、输入和关键Python文件在执行前后保持原SHA。

这是已存F64字代表的理想实数仿射函数之界。没有执行原F64逐次乘加，没有新rounding envelope，也没有测量MXCSR/RNE/渐进下溢。它不是机器码或真实轨迹的全系统证明；实际轨迹属于box的前提必须另有证据。

## 新增计算及完整成本

实际一次owner/worker调用，终态COMPLETE，全部身份和资源门通过：180个head字解码，4种组合、360项pair界、2880项绝对权重差、40项类域证书。0 full-model/head forward、0 law/value DP、0 fit/optimizer/gradient/RNG、0 feature/logit/label/TEST文件读取、0候选参数写出。

owner加完整回收child CPU为**0.350215249秒**，wall为**0.369640585秒**。其中owner CPU0.169070249秒、child CPU0.181145秒，不能再与总CPU相加。child spawn→reap为0.214728200秒，Linux子进程峰值RSS40,194,048 B。原限CPU10秒、wall20秒、AS256MiB等均未放宽。最终源/输入/runtime哈希与目录枚举已包括在owner成本样本；最后有界终态JSON写出和外部launcher不包括。工具返回的计时单独保留，不混算。

原RESULT：223737 B，SHA256 `16a770c5b8245dd0ae08f4aafd4f7d289f846a2ec75843e7670d8ad875690555`。

原OWNER_RESULT：11681 B，SHA256 `4bcffec55fa5fa1a00bf104d9f6fa87bc23c0808553ce3da2b9a23c462f0e792`。

最终协议：6808 B，SHA256 `fcf950e46afc49c715f2c755096814fe316bdcece492e86cc20b24e194cc83ec`。

METHOD_PREEXECUTION_ZH.md保留准备时原文；当前实际状态由本报告和终态明确。本次独立诊断没有新增模型质量成绩、交易收益或生产准入。
