# Tiny7 独立复跑：执行环境恢复后的新事件

本目录固定新的 `study_replay.py`，并已在真实数据拟合前发布源码、原始冻结协议、16项合成资格检查和数据拆分审计。随后完成三种子、45个候选的拟合与历史评价；完整分析见 [results/REPORT_ZH.md](results/REPORT_ZH.md)，全部15臂数据及成本均保留。

独立验证重新执行45个已保存模型的414,720行前向，所有F32 logits逐字一致；10,162项指标比较最大差1.78e-14。另一项原生HIA研究对六个闭式编辑的M/G求解，写回F32后六个完整模型与这里冻结的候选逐字相同，见相邻的 `hia_ridge33_20261221_bbec` 目录。该身份关系不增加新的质量样本。

CE闭式编辑平均Brier从0.573158026178降至0.573057902423；三个验证选择均来自继续训练，冻结选择平均Brier为0.572331528261，但accuracy与macro recall略低于父模型。两个随机方向也有小幅Brier改善。损失下降、参数实现正确及实际策略价值采用是不同检验。

## 数据与身份

原始 Tiny7 实验已完成并经过独立保存结果审计，但执行环境随后重置，原 `study.py`、逐行 logits、候选模型和部分运行日志未能完成持久化。已经发布的原观察结果保留在 `research/wsp_execution_20261221_bbec/TINY7_OBSERVED_RESULT_PROJECTION.json`，不能把它当作完整原始复现包。

本次恢复了字节完全一致的原始协议和原始历史数据；重新编写了实现。`study_replay.py` 的 SHA256 为 `3452d0e72ccf0c2aabfea559327bd275efdafb96f03477144fa357b87fdc1af9`，与丢失的原源码不同。新的确定性随机数实现细节写入 `SHARED_DETAILS.json`。这次运行是独立复跑，不能声称恢复原日志或逐位恢复原训练过程。

历史评价集在原实验中已经曝光。复跑不增加未来市场样本，也不用于选择新的步长、正则、架构或编辑器。Tiny7 是按 Pocket4 研究脚本建立的 24→32→7 tanh 小模型，具有1,031个参数；它不是实际 Laya 基座、当前 LoRA checkpoint，或 Hepta 联合策略的替代身份。

## 固定比较

三个种子均运行15臂：原模型、训练类先验、CE和Brier闭式残差编辑、各自相同二次目标的1,000步Adam、打乱训练标签、两项范数匹配随机编辑、head/full的CE与Brier继续训练，以及相同神经元的直接删除与Schur吸收。

残差统计在原模型上冻结。设含偏置的特征为H，残差为R，所有坐标包括偏置均受正则，则

\[
J(D)=\frac{1}{2n}\|HD-R\|_F^2+\frac{0.01}{2}\|D\|_F^2,
\qquad (H^TH/n+0.01I)D=H^TR/n.
\]

CE与Brier编辑使用解析的logit损失导数；它们不执行模型主体的迭代反向传播，但仍需要数据、前向与矩阵统计。相同J的Adam使用相同M、G和偏置正则。有限步Adam是否达到闭式解由实际J和驻点残差报告，不能先验宣称等价。

训练/验证/评价分别为55,652/5,731/9,216行，另排除13行。标准化只使用训练期数据。所有45个候选及验证选择先被冻结，随后才能执行历史评价。模型以F32保存，指标按实际F32前向logits进行F64统计。三种种子共用同一批9,216行评价数据，不视作27,648条独立市场样本。

## 执行

需要固定的原数据 `features-targets.npz`（SHA256 `3fb0a0bf21bd6c17e78bbc6125a2a505b7e645d950983f00db18d4591b2b6038`）、Python3.12、Torch2.5.1+cpu和NumPy2.3.5。私有数据与模型不提交到公开Git仓库。使用新的结果目录：

```bash
python study_replay.py qualify --out /path/to/new-qualification
python study_replay.py audit --data /path/to/features-targets.npz --out /path/to/new-audit
python study_replay.py fit --data /path/to/features-targets.npz --out /path/to/new-run
python study_replay.py evaluate --data /path/to/features-targets.npz --out /path/to/new-run
```

`fit`不会执行评价；`evaluate`先验证全部冻结文件。训练排列、候选权重、逐行logits和成本分账都保留。成本包含共享统计、拟合、构造、评价及存储；Agent推理成本未测量，不能填零。部署采用与实际交易收益不在本事件中产生。
