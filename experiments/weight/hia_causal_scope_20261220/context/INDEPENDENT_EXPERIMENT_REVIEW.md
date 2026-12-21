# HCSN 固定 body、直接 head 编辑与 Adam 对照：独立审查

审查者：/root/runtime_wsp。会话日期：2026-12-20。只读取源码、协议、结果和保存的模型字节；没有导入研究脚本、NumPy 或模型，没有重跑 fit、forward 或 official test。

## 结论

原14臂的同题对照成立：每个原checkpoint、每个可编辑坐标集合下，直接ridge与Adam使用同一特征、标签、delta-centered二次目标和预选lambda。14个候选的完整文件散列、冻结关系和固定body字节，已由独立标准库程序实际核对。

结论必须保持为固定二次目标的求解比较。full ridge比512步Adam的测试分类准确率高，但两个原checkpoint的accuracy、cross-entropy和概率Brier都更好。logit MSE巨大下降未形成模型质量提升。后续收敛梯度对照到达同一二次目标，进一步表明原Adam有限步差距不能解释为直接编辑独有的能力优势。

## 1. 实际材料和身份

先列出了ROG /tmp/hepta-wsp-ef9a-hcsn的实际文件。结果文件是TEST_RESULT.json，不是RESULT.json。

| 文件 | 完整SHA256 |
| --- | --- |
| study.py | 00398958374dca631066d596e82b8d4ec112580b90ee9ccc3bb69a687898b085 |
| PROTOCOL.json | 794e4d283096fbde735cd9883389e820a5a49979d7b509f3eff144542849d041 |
| FREEZE.json | f1ba3340fa7940382e731a8db17809ea6925dac94ec710b3e4e80051f70cfaa4 |
| FIT_DEV.json | 827b5ad500e4f7767f218cbf197499a5b7c806b0b740bdf6a226053dab97964a |
| TEST_RESULT.json | 91b3657c1cd674b2dbd23607182a24ccdc82ec393c753361bed907d7e81d4447 |
| model_format.py | 85ffa65a857a44df54cbc4b7705d47ece6b3d441fe8cd06e01ca53e4ad806d48 |

还读取PARITY、RESTORE、TEST_ATTEMPT、后续收敛源码/协议/结果以及DECISION_RECEIPT。独立审计代码和收据保存在本报告同目录，原研究源码和原结果没有修改。

## 2. 同目标、同坐标、同lambda

令r=onehot(y)-X_full theta0，每个mask取对应的X。两种方法共同优化：

J(delta)=||X delta-r||_F²/(2n)+lambda||delta||_F²/2。

直接法解H delta=rhs，H=XᵀX/n+lambda I，rhs=Xᵀr/n。Adam使用同一个H delta-rhs，从delta=0开始。它没有body backward或自动微分，但仍使用标签做监督head拟合，不能称作无训练的权重语义修复。

full有9个输入坐标（8特征+bias）×10输出，即90参数；no_bias只改80个readout并保留原10个offset；bias_only只改10个offset并保留80个readout。no_bias不是将原bias置零。所有可编辑坐标，包括bias，都使用相同delta-centered正则化。

lambda网格为1e-8、1e-6、1e-4、1e-2、1。每个checkpoint/mask按ridge的development logit MSE选最小值，并列按声明顺序；匹配Adam共用这个lambda。源码和保存结果均符合预声明规则。但这不是各自为ridge与Adam选择最优超参数，不能外推成所有Adam调参方式都较差。

fit为5,999行，development为1,495行。development用于过原checkpoint选择和历史诊断，明确不独立。这里是HCSNQ001的Pendigits十分类研究checkpoint，不是Pocket4 Laya交易模型。

## 3. 固定body与编辑范围：实际字节通过

文件长1,526字节；header前198字节；76个F64 body参数位于[198,806)，共608字节；80个readout位于[806,1446)，10个offset位于[1446,1526)。

独立程序核对了原2个checkpoint及14个候选：

- 每个文件完整SHA与FREEZE一致。
- 所有候选header和76个F64 body参数精确不变。
- 两个zero_edit全文件与原checkpoint相等。
- 所有no_bias的10个offset不变。
- 所有bias_only的80个readout不变。
- 每个候选实际变化的head字数保存在收据。

这支持固定body、只编辑指定head参数的范围。它不证明状态表示、First-Passage、Reset或body电路已修复；这些部分本来就未编辑。

字节审计任务1a29642eda2-d253-18b0权威succeeded、exit0、完整输出。独立审计CPU0.000834110秒，模型、NumPy、训练、求解、测试评估调用均为0。此耗时是文件检查耗时，不是模型训练性能。

## 4. Test没有参与本轮选择；历史独立性仍未知

fit_dev只读training split，完成14候选后写FIT_DEV和FREEZE。evaluate在取得官方test前核对协议、FIT_DEV、PARITY、所有候选SHA并写唯一TEST_ATTEMPT。独立审计核对了这些真实散列链接。

全部14臂进入test，test没有选择lambda、mask、checkpoint或步数。本轮控制流与冻结身份符合这一承诺。但原结果保留UNKNOWN_PRIOR_EXPOSURE_NOT_EXCLUDED、fresh_blind_claim=false，不能变成全新盲测或writer级独立验证。

未保存逐行test预测。独立审计只核对accuracy=correct/3498、paired counts总和与双方correct的一致性，没有重新生成预测。因此它验证聚合内部一致性和候选字节身份，不是独立复算全部测试指标。没有添加不受writer独立性支持的显著性区间。

## 5. 实际结果：MSE改善与质量下降同时发生

| Body / 方法 | Test accuracy | Logit MSE | Cross-entropy | Probability Brier / row |
| --- | ---: | ---: | ---: | ---: |
| raw原checkpoint | 72.0983% | 13.272728 | 0.972812 | 0.435017 |
| raw full ridge | 68.7822% | 0.055948 | 1.975083 | 0.821067 |
| raw full Adam512 | 56.6038% | 0.121407 | 1.841365 | 0.775460 |
| anchored原checkpoint | 87.7930% | 78.692895 | 0.419688 | 0.190256 |
| anchored full ridge | 79.3596% | 0.056421 | 1.961470 | 0.820187 |
| anchored full Adam512 | 61.2922% | 33.277558 | 1.772736 | 0.626977 |

logit MSE衡量logits与onehot的距离，概率Brier衡量softmax概率与onehot的距离；两者不等价。二次surrogate的最优点也可能降低原分类能力与校准质量。

12个非零候选accuracy全部低于对应zero_edit。直接法也并非在所有mask的accuracy上胜过Adam：anchored no_bias为47.7130%对69.1538%，bias_only为62.4071%对69.1538%。不能只摘full臂宣称直接编辑普遍更优。

## 6. Adam512收敛限制

| Body / mask | lambda | Ridge gradient L2 | Adam gradient L2 | Adam objective gap |
| --- | ---: | ---: | ---: | ---: |
| raw / full | 1e-8 | 1.32e-15 | 0.142864 | 0.331723 |
| raw / no_bias | 1e-8 | 8.21e-16 | 0.139948 | 0.520342 |
| raw / bias_only | 1e-8 | 2.22e-16 | 5.94e-7 | 1.78e-13 |
| anchored / full | 1e-8 | 1.12e-14 | 3.178467 | 170.461644 |
| anchored / no_bias | 1e-6 | 3.04e-15 | 3.523740 | 190.007153 |
| anchored / bias_only | 1e-8 | 4.97e-16 | 4.865328 | 11.835709 |

多数Adam512臂远未到同一二次目标最优点；raw bias_only已非常接近，是须保留的例外。固定步数比较不能代替收敛训练，也不是相同总墙钟预算。共用body特征成本须单列。

## 7. 收敛补充实验：静态源码与保存结果均已复核

后续源码SHA为850797d67985d6412d0c4fc827661491f56025cc3e9b937359fcdc7d1f77f082，协议SHA为5f4c905b367bbf080ca0bf40bf0399a30be2323edc5b9d1aad8c04e1ab576ce6，结果SHA为3d7a2ee62500cb24e0c8b96f4b6122c497e34f3cfbdf00b385a651ddf44a14a6。

它在原test已评估后进行，只用fit/development，同原选定lambda、同二次目标，用L-BFGS-B和预声明CG做收敛对照。对角预条件化delta=S u后仍在原delta坐标计算目标、正则化和最终梯度，不是把惩罚改成普通u坐标L2。

源码audit hook拒绝pendigits.tes及TEST_*，实际root_files_opened列表未包含它们；输出phase为POST_TEST_FIT_DEV_ONLY、test_reopened=false，没有新test分数。该检查是指定源码/记录范围内的验证，不是对任意外部活动的证明。

独立标准库程序另核对全部12个补充候选SHA、header/body不变、各mask固定字节不变、lambda沿用原选择，以及保存的验收数值：
- 6个L-BFGS-B和6个CG均达到预设梯度与稳定二次差距门。
- L-BFGS-B最大保存gap为1.86323321206867e-14，最大normalized gradient为4.601532753618859e-9。
- CG最大保存gap为2.3393642626521144e-21，最大normalized gradient为3.6375738905333423e-13。
- 本审查没有重算这些数值残差；检查的是源码公式、实际保存结果与阈值、产物身份和执行范围。

独立补充审查任务1a296461077-d253-1907 succeeded、exit0。完整收据HCSN_POSTTEST_SAVED_REVIEW.json。它确认充分收敛的梯度方法能达到同一个目标最优点，削弱“直接法天然更有能力”的解释；不补造新盲测，不改变原14臂测试失败。

## 8. 决策与边界

DECISION_RECEIPT.json（SHA 5cf8ab90d32e5908057d7b3b60aac7e86a4dc750fa9691541d26fa49a251437a）保留原2个checkpoint，拒绝12个非零候选promotion，production_activation=NONE。独立审查验证该决策与原FREEZE、TEST_RESULT身份一致。

未发现同目标、固定范围或本轮候选冻结方面的混用。质量结论仍须拒绝升级：监督局部二次求解没有修复原body/Reset，没有证明交易收益或NDU改善，也没有优于原checkpoint的分类质量。

本审查读取各文件并非原子全目录快照；每份被引用文件都保留完整SHA。原研究源码、原14个候选和原测试结果未由本审查修改。
