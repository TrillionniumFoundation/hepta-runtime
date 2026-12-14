# 最新增量：WSP-Harness 的诊断方法与资格边界

12月14日检索补充了作者于12月10日发布的[报告](https://huggingface.co/blog/jpacifico/fanning-the-sparks-of-weight-space-programming)。官方仓库固定到12月13日commit `5c770823de77b8849b4f6a696358c6ebd59653d0`，tree `8c135da58c2b3962b6f8ad7330d2eedd9d57595c`。本轮完整阅读五个诊断源及LICENSE，并阅读protocol details的协议部分；没有运行其Torch模型、Agent session或最终benchmark。

作者报告25/50 pass下MATH-500为49.6%/57.6%，也披露单次session、不同设置和副作用的局限。这不是Hepta的质量或算力证据，本轮未重现这些数字。完整协议指定80GB A100/H100、BF16、模型revision、采样与token预算；改dtype或生成预算需要新合同。[协议细节](https://github.com/jpacifico/wsp-harness/blob/5c770823de77b8849b4f6a696358c6ebd59653d0/docs/article/details.md)

| 固定源码 | 实际方法 | Hepta对应用途（本轮推论） |
|---|---|---|
| [branches](https://github.com/jpacifico/wsp-harness/blob/5c770823de77b8849b4f6a696358c6ebd59653d0/harness/_branches.py) | 冻结末端归一化尺度，将保存文本的token gap分到各block，并检查残差重组 | 在已存状态分解动作gap，提出候选支撑 |
| [patch](https://github.com/jpacifico/wsp-harness/blob/5c770823de77b8849b4f6a696358c6ebd59653d0/harness/_patch.py) | 在决策点替换一个block，再运行下游；不覆盖更早位置的传播 | 区分表示、Belief和Q作用；只作诊断，不采用oracle隐藏状态 |
| [fork](https://github.com/jpacifico/wsp-harness/blob/5c770823de77b8849b4f6a696358c6ebd59653d0/harness/_fork.py) | 修改保存续文的选择，再实际生成并评分 | 对行动做后续轨迹验证，继续核未来费用和NDU |
| [footprint](https://github.com/jpacifico/wsp-harness/blob/5c770823de77b8849b4f6a696358c6ebd59653d0/harness/_footprint.py) | teacher-forced比较KL和top-token变化，分标记与非标记位置 | 量化目标及保护状态的影响，不替代实际策略价值 |
| [detector](https://github.com/jpacifico/wsp-harness/blob/5c770823de77b8849b4f6a696358c6ebd59653d0/harness/_detector.py) | 两组均值差、协方差白化、分位阈值及ID分半验证 | 构造条件激活；统计可分仍需共享参数和完整gate |

这些源的dtype不同：branches/patch为float32，detector/footprint/fork为BF16。Hepta精确证书不能默认它们与正式forward逐bit相同。上游worker预算/隔离未在本轮完整审查，不能据此宣布整套harness通过。

detector不反传目标模型，也不迭代拟合期望输出，但其均值、协方差、阈值与层选择仍依赖标记数据；按ID分半不等于新law或新schedule holdout，仍要按内容和来源查重复。一pass只是接口预算单位，不能直接等同跨工具GPU耗时。我们的LP/受约束参数求解与作者禁止迭代拟合的session合同不同，不能称同一协议复现。

## 公式资格：两个精确边界

本轮运行[框架无关代数资格程序](harness_diagnostic_boundaries.mjs)，[结果](HARNESS_DIAGNOSTIC_BOUNDARIES.json)记录RMS与AUC ties反例。没有执行上游Torch脚本或benchmark。

**归一化探针。** branches用norm(ones)估计RMSNorm逐坐标gain，再除以真实hidden的RMS尺度。对标准定义norm(h)=gamma*h/sqrt(mean(h²)+epsilon)，norm(ones)=gamma/sqrt(1+epsilon)，因此多出1/sqrt(1+epsilon)因子。残差重组检查检测不到该因子。

资格取epsilon=3、h=(1,1)与两个精确二进制分量：残差重组正确，该公式gap=1/4，真实gap=1/2。这个便于精确计算的epsilon不是作者checkpoint实测值；常见小epsilon下差可能很小，本轮不据此判断其benchmark受显著影响。HIA若声明精确gap decomposition，应绑定norm合同、单列norm/head bias，并把归因和与真实输出gap核对；只检查归一化前hidden不够。代数归因本身也不是因果效应。

**AUC同分数。** detector两次argsort产生不同秩，再用rank-sum计算AUC，未使用同分数平均秩。一个正样本、一个负样本，两分数相同，无论哪个排前，公式给0或1；标准tie-aware AUC为1/2。资格枚举两个合法同键排序，不猜Torch实际采用哪个顺序。这影响该诊断统计量；阈值命中率另行计算，不能据此否定全部detector输出或作者模型分数。

接入时应处理零均值差、退化协方差、不可用offset；正确计半ties；核对hook标签和真实模块；最后在正式profile下做完整forward。这些辅助诊断能提出假设，不能单独证明哪个权重缺陷导致最终任务损失。

## 与本轮真实研究的关系

新工具不改变已有证据：旧QVI MSE编辑损害准确率/CE/Brier；WSP31公开产物报告强保持域不可达；WSP32验证原Q候选在当前profile的有限行为；WSP33/34证明部分相同输入存在law冲突。它们应帮助选择下一项有判别力的实验，不能覆盖负结果或把点态公式升级为NDU全局最优。

本轮未下载上游模型、未安装其权重、未启动完整harness作业。实际执行的是一次代数资格函数；五源审查为静态。最终采用仍需真实checkpoint、明确目标、完整forward、保留性、回滚与owner身份。
