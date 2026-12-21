# HCSN 七组权重、双向16臂固定干预：完整结果

**一次预声明评价完成，但没有产生获准的质量改进候选。** 在旧1495行开发集上，raw为1135/1495，完整anchor为1357/1495；七个add-one全低于raw，七个leave-one全低于完整anchor。全部负结果保留，`quality_admission=false`。官方测试名单没有因这14个混合臂而改变。数据来自原[RESULT.json](RESULT.json)，执行范围与成本见[EXECUTION_SUMMARY.json](EXECUTION_SUMMARY.json)。

## 完整结果

add-one只把一组anchor的原存储字复制进raw；leave-one只把这一组raw的字复制回anchor。没有拟合、插值、参数搜索、标签驱动选择或新训练。

| 固定臂 | 正确/1495 | 准确率 | 交叉熵 | Brier（类和） |
|---|---:|---:|---:|---:|
| raw | 1135 | 75.9197% | 0.883199 | 0.401072 |
| anchor | 1357 | 90.7692% | 0.281415 | 0.140307 |
| add_input | 372 | 24.8829% | 3.906758 | 1.000021 |
| add_cell_bias | 897 | 60.0000% | 1.166994 | 0.536831 |
| add_gain_logits | 1104 | 73.8462% | 0.899013 | 0.409483 |
| add_links | 461 | 30.8361% | 2.912619 | 0.901875 |
| add_initial | 295 | 19.7324% | 4.711757 | 1.287200 |
| add_readout | 239 | 15.9866% | 51.835355 | 1.669080 |
| add_offset | 156 | 10.4348% | 29.371010 | 1.788133 |
| leave_input | 426 | 28.4950% | 9.826195 | 1.226397 |
| leave_cell_bias | 143 | 9.5652% | 54.307741 | 1.808233 |
| leave_gain_logits | 738 | 49.3645% | 3.168889 | 0.875198 |
| leave_links | 206 | 13.7793% | 58.488678 | 1.712819 |
| leave_initial | 443 | 29.6321% | 20.229567 | 1.316734 |
| leave_readout | 156 | 10.4348% | 30.755153 | 1.790246 |
| leave_offset | 448 | 29.9666% | 18.302429 | 1.268119 |

## 这项干预能定位什么

| 组 | 参数数 | add-one 正确数差 A | leave-one 移除成本 L | 上下文差 L−A |
|---|---:|---:|---:|---:|
| input | 20 | -763 | +931 | +1694 |
| cell_bias | 8 | -238 | +1214 | +1452 |
| gain_logits | 16 | -31 | +619 | +650 |
| links | 24 | -674 | +1151 | +1825 |
| initial | 8 | -840 | +914 | +1754 |
| readout | 80 | -896 | +1201 | +2097 |
| offset | 10 | -979 | +909 | +1888 |

A_g=v({g})−v(空集)，L_g=v(全集)−v(全集去掉g)。全部A_g<0、L_g>0，表明在这两个固定端点、固定存储索引下，单组效果强烈依赖其他组。L−A是两项对比的差，可以超过1495；它不是新增样本数。

16臂只覆盖128种组合中的16种，不能唯一识别哪一对组交互，不能给出完整Shapley分摊。组大小不同，原始差值不代表每参数的重要性。本结果也不证明全体直接编辑不可行、不证明等总成本下传统训练优于权重编程。

## 原训练坐标对解释的限制

原训练代码`train_validation.py`（SHA256 69641247c449e522f3957e95eebf031d7283a426a234ecf15eedbc48cf7b3aaa）和原initializer `upstream/neuron.py`（fb9560c4d7d194a40c99e6728cd5a2f4c9161174c3db0b24dc0d76c30d8ac13c）显示：两端用相同seed271与同一QVI core初始化。anchor随后以初始训练集无标签特征std（夹至少1e−4）和空间/差分全零但保留位置时钟的anchor，做初始函数保持的坐标变换。scale固定；训练每次重新计算当前core的anchor特征，梯度通过该分支，没有detach。两端之后分别以Adam优化，不能把完整anchor的收益记作本次无梯度编辑所得。

原`export_trained.py`（f231fba9c8280ca4c9b47d17922d5faaabfb85395d5bd92039ce032765eced25）将anchor表达式折入`W_eff=W_prime/scale`和`b_eff=b_prime−phi_theta(anchor)W_eff`。readout/offset含成对尺度与中心补偿，拆开交换容易破坏这种补偿。结构规定lower4/upper4和上层mean4+final4特征顺序，同初始索引不等于训练结束后已有特征值/语义对齐；源码没有最终神经元匹配或permutation alignment。

因此准确的结论是：这些固定坐标和给定权重端点的单组移植不兼容。不能直接称某个抽象模块无用，也不能省略坐标、尺度或通道匹配这一可能原因。此说明来自只读源审，不是新增对齐实验或事后换模型。

## 算子数值与端到端质量分别验收

全部16臂质量守恒误差小于3.5e−15，最小概率不为负；两个原基线与既有四臂缓存53820个F64特征/logit词完全一致，与原Torch F32 logits的既定误差门、argmax门也通过。四对仅改readout或offset的模型完成5980次**pair-row**最终状态/输出比较；不是5980个单独词，也不是保存并比较全时域轨迹。

因此算子仍满足本数值合同，不会自动保证权重组合的分类能力。14个混合臂未产生新的Torch逐字对照；当`reference_evaluated=false`时，RESULT的reference零值是占位，不能当成零误差证据。

每类召回按保存的混淆矩阵对角元/类计数导出，见[CLASS_RECALL.csv](CLASS_RECALL.csv)。所有混淆矩阵、16×16配对胜负与预测变化仍在原RESULT中。报告后处理独立核过16个模型的逐组原字节组成、所有混淆矩阵及256个配对格，0新forward/框架导入；见[SAVED_EVIDENCE_AUDIT.json](SAVED_EVIDENCE_AUDIT.json)。

## 实际调用与成本

目标desktop，唯一job `1a29736976a-d253-283b`。1次Rust编译、1次科学程序、16次模型decode/encode、23920次完整forward、1913600次law_step、15308800次cell更新；0训练步、0优化器、0新测试集。

科学子进程CPU15.019833秒、wall16.312590092秒；编译CPU2.007428秒。owner包括版本查询、编译、科学执行和末尾身份核对，CPU17.529636867秒、wall21.885744854秒。独立outer wrapper CPU0.025265197秒，outer wall22.038930971秒截至打包前。嵌套wall不能相加；owner末尾JSON序列化与outer压缩不冒充已包含在上述样本中。资源门、全部最终身份门均通过，没有追加预算或重跑失败臂。

## 保存、审阅与公开边界

原完整83成员包5161623B，SHA256 `07abd7e92d6015fd196f0db2396cabbfc71344460e0dbcbd5c1876102f4cbcd1`。按同一文件版本分79块回收，全包SHA/CRC、41个预启动成员与80个owner payload pin全部通过。完整私包已保存Library，ID见EXECUTION_SUMMARY；包含16个实际组合模型、全部原输入、原可执行文件、逐行特征/logits、原冻结协议及全部日志。

公开白名单只包括原源码、方法、聚合结果、审阅、协议投影和派生统计。模型权重、逐行输入/标签/特征及native executable留在私包。保留执行源码字节以便复核本次固定身份，没有为报告重新格式化或改动原科学程序。此前PREPARED记录保留为历史，不覆盖原最终协议。[独立静审](INDEPENDENT_STATIC_REVIEW_ZH.md)中的两项非阻塞报告提示已按pair-row和完整可导出recall处理。

数据仍是参与checkpoint选择并已多轮曝光的旧dev。两个端点的历史训练成本不可省略；本结果不是新鲜泛化、不是HeptaTrader真实未来交易收益，也不是GPT自主找到最优编辑的证据。
