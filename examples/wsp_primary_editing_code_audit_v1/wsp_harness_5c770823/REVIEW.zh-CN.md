# WSP-Harness 因果工具源码核查与Hepta接口要求

固定作者commit：5c770823de77b8849b4f6a696358c6ebd59653d0；五文件原blob/SHA见MANIFEST。本项是源码审阅，未运行作者模型、GPU worker或GPT会话。本地PyTorch/Transformers均未安装，没有为此下载依赖。

## 已核实的工具语义

作者 `_branches.py` 在teacher-forced文本上分解attention/MLP的直接logit贡献，使用冻结的末层归一化尺度；这不是移除该block后的全部因果效应。

`_patch.py` 从另一上下文拷贝单决策位置的block输出，并真实重跑后续block。它能反映该点的下游响应，但不覆盖早期位置路径；多个block效应不可直接相加。

`_footprint.py` 对同一固定文本比较当前与编辑模型的KL及top-token变化，不生成编辑后的自由轨迹。因此局部KL不是任务正确率或闭环价值；其BF16画像也不同于归因工具的FP32画像。

worker按一次工具请求记预算，某些请求含多个候选或多个block替换。论文pass、实际forward、token数、CPU/GPU秒不是同一成本单位。应用记录保存修改脚本及tensor，undo沿记录寻找前一次tensor值；这不构成任意断电条件下的原子发布证明。

## 归因恒等式的适用条件

这是根据源码作出的数学分析，未声称作者指定Qwen实测已经因此错误。若末层RMSNorm为

\\[N(h)=\\gamma\\odot h/\\sqrt{\\operatorname{mean}(h^2)+\\epsilon},\\]

从N(1)取得的向量是gamma/sqrt(1+epsilon)，并非严格gamma。用它再乘冻结归一化后的各块贡献，会多出这一公共因子。LayerNorm或输出层含bias时，常数贡献也须另列。当前源码检查的是残差流的相对重构误差，不能据此把所有模型的logit分解称为精确等式。Hepta移植应明确写出bias/normalizer，直接核对最终gap及误差上界，不能仅沿用注释。

## Hepta的对应实现原则

- 归因对象包含实际消费的mass/bank/public表示、H49和有顺序的合法动作；未被Actor消费的参数先标为无效依赖。
- 暂态activation替换只作定位实验；部署修改仍须编译为实际参数，并重新运行完整原模型。
- 给每条调查输出可反驳的预测：哪个动作边界改变、哪些状态保持、对两个law及目标价值应有何影响。记录失败预测，不把事后解释当定位正确。
- 将每候选的前向调用、图递推、求解器、数值转换和回滚分别记账，以匹配训练基线的实际成本。
- 固定状态上无害不保证新轨迹无害；所有可达状态、费用、reset和terminal都进入价值核验。独立未见集在候选冻结后使用。

当前固定标签Q147精确排除已说明归因和策略愿望不能替代可实现性求解。此处提出的接口并非已经完成的HIA全Agent实现。
