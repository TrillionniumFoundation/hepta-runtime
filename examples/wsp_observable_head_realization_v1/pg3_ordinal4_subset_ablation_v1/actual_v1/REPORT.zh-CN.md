# PG4 三坐标完整子集消融：实际 Actor 结果

## 固定六组全部拒绝

本次按事前固定的 bit mask 1..6，把原 PG3 ordinal4 的三个实际 binary64 bias 词逐项复制到同一 A 父本。位1=WAIT、位2=READ、位4=REPAIR；0是A、7是原完整PG4，二者复用已保留的价值和风险端点。没有重新加浮点delta、重新训练、选邻点、改风险门或产生新的留出世界。

| Mask | 复制的 PG4 bias | 实际 primary ΔJ | 四组主均值 | 四组 CVaR | 四组 ES0 | 原五门结论 |
|---|---|---:|---|---|---|---|
| 1 | WAIT | -0.043102863862887 | FAIL | PASS | FAIL | 拒绝 |
| 2 | READ | 0.023092552149597 | FAIL | FAIL | PASS | 拒绝 |
| 3 | WAIT + READ | 0.033417236162532 | PASS | FAIL | PASS | 拒绝 |
| 4 | REPAIR | -0.000074999999999 | FAIL | FAIL | FAIL | 拒绝 |
| 5 | WAIT + REPAIR | -0.043102863862887 | FAIL | PASS | FAIL | 拒绝 |
| 6 | READ + REPAIR | 0.023383063506211 | FAIL | FAIL | PASS | 拒绝 |

上述小数是截断显示；全部判定使用完整 Fraction。表中 CVaR 要求非降、ES0 要求非增，另含严格总体主均值增益和完整证据门。

## 可以定位到什么

单独 WAIT 的 ΔJ约−0.04310，四组主均值都降低，四组ES0都增加；虽然下5%CVaR提高，仍必须拒绝。单独 READ 的 ΔJ约+0.02309，但两个IID组主均值下降，四组CVaR都下降。加入WAIT后，mask3 的 ΔJ约+0.03342、四组均值均提高、OOD CVaR恢复为正；IID CVaR仍下降约0.02870和0.02891。因此仅按总均值或单坐标显著性保留训练更新会掩盖尾险。

mask3 与原完整mask7在本批保留聚合目标/尾部量相同；mask1与mask5也相同。此处不能推出REPAIR权重在整个模型或未来世界无效：单独REPAIR有约−0.000075主均值损失，且READ+REPAIR相对READ也改变结果。参数的作用取决于其余坐标及策略状态可达性。完整八角的12个条件差分、7个Möbius交互和逐根/组量另存原 FACTORIAL_CONTRASTS.json；独立复核尚单列进行，不能用本报告代替第二次独立审计。

原PG3完整训练两候选4、5仍保持 REJECT_RETAIN_A；本消融不另选一个子集接纳。后续留出方案固定保留全部六组，以免只报告开发集看起来较好的子集。

## 实际成本与证据

H 1a27af75942-10ced-1e3df 一次成功，owner exit0且reaped。科学wall 31.067819350981154s、CPU 28.741364300999997s。105462次完整Actor predict（A与6候选×15066状态），384次候选value、384次候选risk、180792次value状态更新；32原世界、64原law图。原A/fullPG4价值和风险端点复用，A的实际前向词门重新核验；0新H、0训练、0solver、0native、0新seed/world。

原226输入角色186402025B、另外38端点角色687516B。6个候选gzip写入并全量读回；物理修改仅三条bias，其他内容及表示/Belief/终端得分的不变门保持。source d965ecf40b13c9a8ec29d87638dc73027b65d68c；14项纯资格后一次GO 9cb8abaebcc4620fde68d8e8c1da11bc2d1b630f。

RESULTS 291979 B / dff0d5e7e226dea4d0da00d110a33c21b06931c54c87633994fcebff6bbacc17；COMPLETE1448 B / dc34f6db1a50a30448e21e80545b58517270f7db74bf20bc80ed4b9c3fd7d87a；MANIFEST23267 B / 8ffb3b02b103e4d7ab371426a4dd05b35d9fcce10b734fc4f076cf63d4bc492f。FACTORIAL_CONTRASTS完整原文件1451483 B / 7f133c18e2dc57973d821731838bc236f9e13eb9980f932cf2b374a7f046cc0d；ROOT_ENDPOINT_AND_SUBSET_TABLES653680 B / 6c89b920c2452751733ed69c6b7c2f081f529d9ae69ce4f67a458c9b6597d357；原root-risk gzip76448 B / 547fff885ee35f9fce8dba421cea19b0c9dc11036650a934fe4edf844c5f9e1c。

完整每世界forward/value/risk原件仍保存在此唯一ROG attempt，由原MANIFEST逐件绑定。没有将未取回的大文件称为已复制到GitHub。旧PG3 A/B 451原件、14862193 B另已完成原字节归档，非重复科学执行；两个原ZIP及全部成员pins由独立retention结果保留。

所有结论仅涉及曝光的32个开发世界、两固定law和原目标；没有新的市场或未曝光泛化结论。原训练目标没有CVaR约束，本结果没有排除带风险约束的训练方法。
