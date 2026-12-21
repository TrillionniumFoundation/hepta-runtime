# Hepta WSP R13：实际模型、编辑质量与原生组件

[完整研究报告](REPORT_ZH.md)汇总 Pocket4 权重检查、HCSN 直接编辑与训练对照、NDU 世界验证、Qwen 发布编辑的独立生成和评分，以及 HIA 数值、写回与恢复组件。

## 本次更新

- Pocket4 最新只读快照为纽约2026-12-21 11:10:33，训练RUNNING=0，仍等待可用训练/前向窗口；未产生独立未来交易收益结果。
- HCSN固定3498行TEST中，raw为2522正确、OLS为2111、CE1000为2620、teacher为3071；原14臂及全部128组参数移植均保留。
- Qwen原R3同一八题的四臂主分数为1/8、3/8、3/8、4/8。另行登记的保存答案REEVALUATION逐项匹配32个主评分以及两套四臂汇总；原评分缺失记录和原生成资源失败仍保持原状态。
- Q147+15唯一构造没有返回候选；之后对179222个原比较行完成精确单行/严格反向行对诊断，三档均为NOT_EXCLUDED_BY_THIS_DIAGNOSTIC。没有宣布可行或精确不可行。
- [新增数学说明](Protected_Edit_Orthogonal_Basis_Equivariance_20261221_ZH.md)给出保护性线性编辑的正交基对应，以及掩码、坐标盒、常数列、GELU和有限精度的条件。
- HIA已经覆盖若干真实原生数值与修改/恢复组件。通用六机制定位、规划、求解和持久化尚未全部原生化。

## 固定证据

- [原Qwen R2/R3事件](https://github.com/TrillionniumFoundation/hepta-runtime/tree/9c88d311fd32822c5cc7421de9d46448ff97cf69/research/wsp_qwen_r2_r3_quality_actual_20261221_r1)
- [新保存答案REEVALUATION](https://github.com/TrillionniumFoundation/hepta-runtime/tree/4921f27e8cbd93809d5b52f66ef568d490600796/research/wsp_qwen_r3_saved_answer_reevaluation_20261221_r1)
- [原Q147+15构造](https://github.com/TrillionniumFoundation/hepta-runtime/tree/04f0b0223f2bf6e590d35612cc07a909f9448fbd/research/wsp_sb15_fixed_witness_20261221_r1)
- [原约束精确诊断](https://github.com/TrillionniumFoundation/hepta-runtime/tree/823731a5f08fc73a1009522dac116161568f2747/research/wsp_sb15_exact_obstruction_audit_20261221_r1)

本目录提供公开报告、已有安全结果投影、修订与有限静态审阅。原始模型、私有输入和完整运行归档保留在各事件的独立证据包；[PUBLIC_MANIFEST.json](PUBLIC_MANIFEST.json)绑定本目录字节。报告第十一节列明尚未完成的原目标；公开提交不代表这些科学目标已通过。
