# 原128格保存预测直方图：实际完成报告

## 结论

唯一预先冻结事件已完成。**mask64–95的32格，在全部1495个已曝光DEV样本上都恒输出零基类ID4；其它96格均输出至少两个类别。** 这直接确认了该组相同历史正确数背后的保存预测行为。本次没有解释标签值、重新计算正确数或新增任何模型/线性头前向。

该结论只覆盖原保存的1495行，不能推为整个输入域上的常量函数。此前固定B=2、四种W×b、全部360有理数优势下界均未取得全box常量类别证书；那一阴性结果保持不变。本次没有缩小B、重读权重、挑选新候选或作部署决定。

## 全部128格与四个固定读出组合

| mask范围 | 固定读出组合 | 常量预测格数 | 共同常量类 |
|---|---|---:|---|
| 0–31 | raw W、raw b | 0/32 | 无 |
| 32–63 | teacher W、raw b | 0/32 | 无 |
| 64–95 | raw W、teacher b | 32/32 | 零基类ID4 |
| 96–127 | teacher W、teacher b | 0/32 | 无 |

全部128格的十类整数直方图、唯一类数、body mask和冻结模型SHA均保留在RESULT_PUBLIC.json；没有只展示产生常量输出的子集。全体唯一类数1至10对应格数依次为32、6、8、22、14、11、13、9、1、12。原raw端点和完整aligned-teacher端点均出现十类输出。对mask64–95，每格十类计数均为[0,0,0,0,1495,0,0,0,0,0]；不将类ID解释成未检查的标签语义。

## 输入与标签使用边界

原生产事件是wsp4e1f-hcsn-aligned128-factorial-20261221-v2，其完整owner已为COMPLETE，177个最终身份检查、五项资源接受门、128个候选artifact身份均有原回执。本事件不覆盖v1在编译前发生的路由失败，也未重做v2科学计算。

原预测container共192879B，SHA为ea9dc5a6b238c30686758f2d47171ef17c06bb9f77d8f61312c754ada0df78dc。header为24B，随后有1495B标签区；固定prediction后缀[1519,192879)为191360个u8、sample-major再mask-major。后缀独立SHA为bbfcfc8d000d567d62d60d8bf21b28fb757ca6b2d9ae364ae2e848f3fbd68140。

完整container的复制和身份SHA验证触及标签区的原始字节，因此不能声称“零标签字节读取”。统计程序仅解码header和prediction后缀，**标签值解析、正确数/accuracy计算都为零**。原科学RESULT只按原owner/manifest中的bytes/SHA绑定身份，没有读取其评分内容。没有读取features、hidden、logits、模型参数、TEST或新数据。全部DEV此前已曝光，这不是盲测或独立泛化评估。

## 实际调用与成本

一次worker完成191360个预测ID解码、范围检查和直方图加一，验证1280个计数，输出128格与4个预定读出组摘要。新增完整模型前向、线性头前向、梯度、优化器、RNG、law/value DP、候选文件写入均为零。

owner与完整回收child的非重复CPU为0.582586370秒，其中owner为0.225977370秒、child为0.356609000秒；owner wall为0.576662024秒，实际spawn到reap为0.365992457秒，child峰RSS为40583168B。原CPU10秒、wall20秒、worker17秒、AS256MiB、单文件2MiB、目录8MiB门均通过。末尾source/input/runtime完整hash和目录枚举计入上述owner样本；最后有界owner JSON写入及外部工具launcher不在该样本内。不能将嵌套worker时间再次相加，也不能称这是整个多小时研究的总算力。

最终RESULT为91462B/SHA759e23f10eace0c8c1d3da2ce0f6d69db392ea2e0695e4b60839ad6585b8ff5d；OWNER为12026B/SHAdc56373de70e2508b4c851b1b36bd83741ef9f624ccb7d1d539191cd2b43452c。最终协议7390B/SHAee391e12331a15ba6274b284285e322b8fb129cd281e9838794db3bf174033ab。完整37成员私包及25成员预启动包的Library版本、SHA和大小见LIBRARY_INDEX.json。

## 方法含义与交付范围

这是对已固定七组拼接族的输出退化进行描述：raw W与teacher b的组合在全部32种固定body下，在保存样本上发生单类输出。它不单独证明是哪一内部物理机制导致退化，也不排除其它参数、其它表示或训练路线。没有新增置信区间、显著性检验、Möbius/Shapley计算、测试评分或生产准入。

source/保留实际执行的五份冻结源码；METHOD_FROZEN_ZH.md是未执行前方法稿，开头的READY和0统计为历史准备状态。本文、RESULT_PUBLIC.json与OWNER_PUBLIC.json记录其后独立完成状态。原完整输入及逐行预测只在私包；公开文件只含聚合计数、固定身份与源。这里没有修改原科学事件或历史总账。
