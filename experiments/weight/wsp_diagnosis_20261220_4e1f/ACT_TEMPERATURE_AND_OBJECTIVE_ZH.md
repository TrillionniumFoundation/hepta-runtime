# ACT 温度、接受门与目标语义

本节只读原部署包 resident_action_v2_research.py，没有改 profile、门或运行新模型。该模块明确是未来显式版本化模型的研究接口；线上 v1 resident_predict/raw action head 不因本研究改变。

## P90 尺度与正确率

原 decide_train_only_action 设置 T=max(1,P90(abs(parent margin)))，以后冻结使用。源码明确声明 temperature_scaling_does_not_prove_calibration。对生成该尺度的 n 条 parent 行，至少 ceil(0.9n) 条满足 abs(m)/T≤1，故这些行 p_ACT≤sigmoid(1)≈0.731059，小于 5/6 接受门。原 parent 校准总体接受数至多 n−ceil(0.9n)。这是不依赖标签的尺度性质，不是学到了条件正确率。

该原总体不自动等于本轮固定 40 标签，未来 logits 也可以改变。不能据此宣称所有未来数据至少 90% 升级。本轮固定 hidden 预算界和实际重载实验才适用于本轮 30 个具体候选。源码早已说明尺度不证明校准，这里是目标分析，不冒称新软件缺陷。

## 增加接受量不等于改善效用

原名义成本：正确接受 0、错误接受 3、升级 0.5。若 p 是条件正确率，则接受期望成本 3(1−p)，只有 p≥5/6 才优于升级。没有区分信号的均衡 20/20 标签上，盲目接受经验平均成本 1.5，升级 0.5。

因此不能只为增加 ACT 数量降低门，也不能把全体 margin 放大当成 NDU 增益。需要更好的区分信号、未暴露样本的概率校准、实际任务效用与成本绑定。当前 AUC≈0.46、置乱标签也复制 CE 下降，均不提供这些能力证据。

## 772 维输入的实际依赖

原 laya/common.py 的 scorer logits 在 masked_fill 后经 logits.detach() softmax。尾四维为 top1 概率、top1−top2 概率差、以 log(k) 归一化的熵、k/255；前 768 维为 encoder+type embedding+可选 head 的 h[:,0]。拼接进入固定 Linear(772,256)、GELU，然后进入可编辑 ACT 末层。

detach 只阻断 ACT loss 到 scorer 的梯度，不移除数值依赖。scorer.1/.3 改变前三个统计量，进而改变 hidden256。因此固定 hidden 的末层不可能性不能直接扩为整个三层允许集合。

固定输入时 k/255 不变。理想概率域前两项有界；归一化熵不能无条件写成≤1：若 softmax 长度 n 与有效候选 k 不同，宽松上界为 log(n)/log(k)，并需处理 clamp 与实际浮点语义。上游外域需要实际 n/k 合同与 ACT 首层相关权重。本节只完成源码依赖与尺度推导，未宣称已完成整个三层可达性证明。
