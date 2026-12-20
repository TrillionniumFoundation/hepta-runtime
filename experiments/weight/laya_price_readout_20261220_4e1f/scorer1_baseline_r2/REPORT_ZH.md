# PRICE scorer.1 基线资格：72 行原双层路径已实测可复放

## 结论与实际质量

唯一一次 CPU 基线资格完成，72 行原 scorer.1 → 原 GELU → 原 scorer.3 的未合并前向全部通过预先固定的兼容门，40 行 ACT tail 与原 ACT v2 研究建议也保持一致。**这项结果闭合的是上游读出研究的离线执行入口，原始分类能力没有改善。**

本次当前候选在原 32 行训练样本上仍为 **1/32 正确**，从实际落盘 F32 logits 以统一的 F64 log-sum-exp 公式汇总，CE 为 **2.3504292292117968**。原 ROCm 保存 logits 按同一公式为 2.350429455285331，两者相差 −2.2607353411530084×10⁻⁷；32 个 argmax 逐行相同。这是跨运行数值漂移，不能作为学习或编辑收益。[AUDIT_SUMMARY.json](AUDIT_SUMMARY.json)

本次没有拟合、权重编辑、新 encoder、480 行捕获、参数可达性数值计算或上线晋升。科学结果对应绑定候选 `94a8a227…880ee0`，不构成对当前 live incumbent 身份的观察。

## 原基座、parent、当前候选与主要历史对照

“原基座”和“原 parent adapter”必须分开。原冻结 base 的存储字被完整重建，并在本次内存中核对；本次**没有运行去除全部 adapter 的 base-only 分类器**，也没有可直接比较的 base-only 32 行输出回执。因此下表不为 base-only 填入推测的正确率。

| 输出来源 | 数据/前向口径 | 正确/32 | CE 或 NLL | 本次新增前向 |
|---|---|---:|---:|:---:|
| 原 base-only | 只核对 base 存储与重建，没有独立分类测量 | 未测 | 未测 | 否 |
| 原 parent adapter | 原 manifest 的 F32 raw_probs，事后 −log(p_y)，不重归一化 | 1 | 2.3527060284566677 | 否 |
| 原 final child | 同一原 manifest 的 F32 raw_probs，同口径 | 1 | 2.3504294451001884 | 否 |
| 原 ROCm 当前候选捕获 | 保存 F32 logits，事后 F64 log-sum-exp | 1 | 2.350429455285331 | 否 |
| 本次 CPU 当前候选 | 新双层前向落盘 logits，同一 F64 汇总 | 1 | 2.3504292292117968 | 是 |
| 旧 Phase A NOOP | scorer.3 在旧保存 H 上的原未合并路径 | 1 | 2.3504292980900954 | 否 |
| 旧 Phase A 无保护 direct ridge | 同一固定 H 的已完成读出编辑 | 1 | 2.3393383242304133 | 否 |
| 旧 Phase A ridge PGD 1000 | 与 direct 相同落盘 adapter | 1 | 2.3393383242304133 | 否 |
| 旧 Phase A CE PGD 1000 | 不同目标的固定 H 训练对照 | 1 | 2.3393372753351 | 否 |
| 旧 Phase A 置换标签 ridge | 固定标签置换负对照 | 1 | 2.3393384561525075 | 否 |
| 旧 Phase A 范数匹配随机 | 固定随机方向负对照 | 1 | 2.35272860693635 | 否 |
| 旧 Phase A protect40 direct | 严格保护约束 | 1 | 2.3504293046812266 | 否 |

原 parent 和 final child 的概率记录以 row_id 与 input_id 对齐到原 32 行标签。原 parent → final child → ROCm 捕获 → 本次 CPU 重放的分类向量逐行相同，三段各 0 次 argmax 变化。[PREDICTION_VECTOR_JOIN.json](PREDICTION_VECTOR_JOIN.json)

不同浮点路径和保存形式的 CE 不应混成同一个精确数。旧概率的总和略偏离 1，汇总保留原保存字，不事后归一化；原 manifest 另有 F32 批量 CE 2.352705989032984 / 2.3504293709993362，和这里概率字的 F64 −log 汇总也不是同一数值口径。旧 Phase A 只使用保存的 scorer.3 输入，本次则从保存 scorer.1 输入重新经过两层。其历史编辑结果没有在本次新 H 上重跑，不能将其保护结论直接移植。[旧 Phase A 报告](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9a3baed8f4b01ca1360e674d97a388a9ab676ea9/experiments/weight/laya_price_readout_20261220_4e1f/phase_a_r7/REPORT_ZH.md)

所有无保护 Phase A 编辑虽降低 CE，仍为 1/32，且 40/40 PRICE 残差保护门失败。置换标签几乎得到相同 CE，故原有小幅 CE 下降缺少标签特异性证据。这里保留原阴性结论，没有新增训练、挑选新臂或重算原参数球上界。

### 原校准记录单独保留

原 manifest 的 train-only 校准记录为：calibrated_child **9/32，NLL 1.6834371928823815**；train_prior **9/32，NLL 1.6838880218104881**。其中心化 raw-child 项系数为 0.0397510467570488，原记录明确 training_only=true、held_out=false、额外独立行数 0。当前 raw 1/32 不能覆盖这项既有校准事实；校准与训练先验同为 9/32 也不构成独立泛化证据。本次没有重新拟合或执行 calibrator。

原出处是 219,353 字节的 candidate manifest，SHA256 `4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9`，字段 `price_calibration_training_measurement`。聚合原文同时保留在 [AUDIT_SUMMARY.json](AUDIT_SUMMARY.json)。

## 分类分布与真类 margin：范围只限这 32 行

| 类索引 | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 原 32 行真实标签数 | 0 | 5 | 8 | 9 | 5 | 4 | 1 |
| 原 parent / 当前候选预测数 | 20 | 0 | 1 | 0 | 2 | 8 | 1 |

这批已曝光训练行中，20/32 被预测为没有真实标签的 class 0；最多的真实 class 3 有 9 行，却没有一次被预测。这个分布来自保存值的逐行对齐，**不代表真实市场的总体类别分布**，也尚不能判断是表示失效、选择偏差或行序/标签/时序语义错位。

本次 CPU 真类 margin 定义为 `z_y − max(k≠y) z_k`：中位数 −0.9645097255706787，均值 −1.1547538181766868，最小值 −3.4189063906669617，最大值 0.3809845447540283。与原保存值相比，最大真类 margin 漂移为 4.887580871582031×10⁻⁶；最大胜者间隔漂移为 5.364418029785156×10⁻⁶。跨运行误差远小于这里的负真类间隔，但这不是任意权重修改的误差定理。

另外 40 行属于原来选出的 ACT 保护集；它们的 PRICE 输出在两次运行中均为 20/40 正确，本次 CE 为 1.8300084953575753，原保存 logits 同口径为 1.8300085270489166。由于这 40 行曾按 parent 正误标签平衡选择，不能把 20/40 当作自然样本准确率，亦不能与 32 行合并成独立泛化证据。

下一项只读诊断应先核对七行顺序、标签桶、单位/符号、时间戳与 horizon、训练和推理 codec 以及 raw/calibrated 语义。当前统计提示需要查这些契约，尚未证实契约存在错误。新的 scorer.1 编辑与可达性数值计算仍须独立冻结和审阅。

## 实际路径、输入与原权重身份

使用原 72 行保存的 `scorer1_input [1,7,768]`，即原 LayerNorm 输出。没有重新执行 encoder 或 LayerNorm，也没有反演 GELU。scorer.1 与 scorer.3 均调用原 RowLoRALinear 的未合并前向；原 `nn.GELU()` 节点从 SHA 绑定源码的 scorer AST 取得。40 行 ACT 使用新 PRICE logits、原 pooled 部分及原 ACT0/GELU/ACT2/v2 路径。[original_scorer_stage.py](source/original_scorer_stage.py)、[qualify_scorer1_baseline.py](source/qualify_scorer1_baseline.py)

scorer.1 全 base 由原存储字拼接恢复：不在可编辑 0..3 行的部分来自原完整 snapshot，0..3 行来自独立保存的冻结 base 行，没有通过减去 BA 反推出 base。完整 768×768 F32 base 为 2,359,296 字节，SHA256 `0929ef55457361195de8e3575f05164d8107321fcee97bc0b9d4b8319010b545`。所有三个 wrapper 的 base.weight、base.bias、A、B 在前向前后逐字身份相同；**ACT0 receiver buffer 不在这个内存 before/after 哈希集合中**，其输入原存储字与代码路径另有绑定。

科学源 9 份全部冻结，完整准备清单含 996 个文件；其中原输入 973 份，8,861,120 字节。执行前和执行后均重新核验身份。本次 72 行本来已用于训练、保护或旧研究，fresh 独立行数为 0。

## 逐字一致率与预先固定的兼容门

兼容门为每个保存 F32 字：

`|new − saved| ≤ 32 × 2^-23 × max(1, |saved|)`。

它是本次固定的经验跨运行门，不是“32 ULP”在所有浮点区间的等价定义，也不是全设备误差定理。

| 比较量 | 浮点词数 | 完全一致词数 | 一致率 | 整 tensor 逐字一致 | 最大绝对漂移 | 最大逐分量漂移/容差 |
|---|---:|---:|---:|---:|---:|---:|
| post-GELU / scorer.3 输入 | 387,072 | 84,277 | 21.7729518% | 0/72 | 2.6702880859375×10⁻⁵ | 0.6087586385 |
| raw PRICE logits | 504 | 1 | 0.1984127% | 0/72 | 8.344650268554688×10⁻⁶ | 0.765625 |
| raw ACT logits | 80 | 14 | 17.5% | 0/40 | 0.0006103515625 | 0.1341477668 |

全部 tensor 通过容差，但全部整 tensor 都不是逐字相同，不能写成“bit-exact replay”。72 个 raw PRICE argmax、40 个原 ACT 研究 recommendation 均保持。原资格结果中，72 个有限 F32 点对的 exact-Fraction 胜者稳定证书也全部通过：原最小胜者间隔 0.0013256072998046875，大于本次全体最大的两倍 logit 漂移 1.6689300537109375×10⁻⁵。该证书只关于已保存的两个输出点，不能推广到其他权重或未来样本。[protection_guards.py](source/protection_guards.py)

此次还保存 72 个新 pre-GELU tensor，共 387,072 词。原 72 行捕获没有同位置的 pre-GELU 对照，所以不能给它报告“原值一致率”。这些新中间值是实际前向产物，不是由原 post-GELU 数值逆推得到。

## 执行、资源与计数

事件开始于 **2026-12-20 16:41:31.138 America/New_York（21:41:31.138 UTC）**，外层终态于 16:41:45.880 / 21:41:45.880，一次启动、exit 0、无重试。合同 SHA256 为 `3f8a9708d4ce17717e6b7965546ab42cf51ca98bf0258f3bbbee78d972424af4`；最终协议 `8732096f035cb4d79a50c05faf5efd06940fb03c5e18d5dfc0ca698c9c51cec2`；原 worker RESULT 为 `1765fa8e941d5244ad2dea3343d40d131999d64dcd5bc69942c94c5e5be20903`。

owner 合并 CPU **9.527347403 秒**（完整回收 child 9.45366 秒 + owner 样本 0.073687403 秒）；到终端身份闭合的墙钟 **13.894456066 秒**。周期观测 worker RSS 峰值 **694,439,936 字节**，不宣称连续峰值；原外层 1 GiB MemoryMax、worker AS4GiB、CPU45/46、owner wall75 秒、输出8MiB预算保持。

实际完成计数是 72 次 scorer.1、72 次原 scorer GELU、72 次 scorer.3，40 次 ACT tail，以及 40 次单独对原保存 ACT logits 的 v2 决策核对。40 次 tail 内部已经包含 40 次新 v2，所以 v2 总数为 80，不能把它们再加成 80 次独立完整 tail。0 拟合、0 梯度、0 encoder、0 新480读取、0 HIA owner、0 新候选文件。

原 CPU 数值环境为 Python3.14.4 / Torch2.13.0+rocm7.14.0 / NumPy2.4.1，单线程和 inter-op1、单核 affinity、nice15。123 个已资格数值映像加 Python ELF 进行了四遍完整哈希，逻辑读取 12,609,305,168 字节；不是物理磁盘 I/O 计量。构造前、构造后首个 head 前、全部 head 后三个原回执均显示 CUDA initialized=false、GPU descriptor targets=[]，没有关闭 FD。未调用可选 Kineto profiler；动态 native RNG 算子次数仍明确未观测，保留实际 RNG state SHA 与固定种子。

完整输出收集另计纯 I/O CPU 0.099742989 秒、墙钟 0.196996306 秒；保存值统计与文件审计另计 CPU 0.446107709 秒、墙钟 0.450980972 秒。这些均不计作新的模型推理，计时排除最终回执写入。[AUDIT_COST.json](AUDIT_COST.json)

## 完整保全与复核入口

原完成输出共 **343 文件、3,410,580 字节**，其中 worker manifest 列出 338 项，另有 manifest 自身和 4 个 owner 文件。每项都在远端原位置核 SHA、封装后再逐成员读取，随后按固定版本的 43 个区块完整取回，本地再次核全部 343 项。原收集 ZIP 为 2,816,300 字节，SHA256 `ac465bb25ad7eda658a0741048d285065ba3f75126ec031b7db3b022b792eefd`；收集前后原文件和 stat 均未变。

完整私包保留准备、973 原输入、base/adapter/ACT0 原字、原模块依赖、批准与源码、全部新中间张量、原终态、传输身份、只读审计与历史对照。公开目录仅发布源码、身份及聚合统计，不包含原样本、隐藏向量、模型参数字或设备原始回执。完整包的数量和 SHA 见 [ARCHIVE_INDEX_PUBLIC.json](ARCHIVE_INDEX_PUBLIC.json)。

[audit_saved_outputs.py](audit_saved_outputs.py) 用 Python 标准库核查准备 996 项、输出 343 项，并从保存字汇总表格；它不导入 Torch/NumPy，不运行模型、拟合、RNG 或新参数界。原 source/profile 身份齐全不等于在任意机器上已数值合格：多 GiB 安装库的实际文件体以原 123 映像 profile 绑定，不作为这些小私包的内嵌依赖。

旧 `scorer1_baseline_preparation_v1` 保留环境中断时的 incomplete 历史；本报告对应后续完整 R2 冻结与这一次实际成功事件，未改写旧记录。当前完成的是可信基线与保存值诊断，后续标签契约核查和上游编辑仍是分开的任务。
