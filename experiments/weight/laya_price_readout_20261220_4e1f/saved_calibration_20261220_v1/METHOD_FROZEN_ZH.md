# PRICE480 保存概率的固定校准描述：准备方案

本方案尚未执行评分。此评分事件的模型前向、encoder、拟合、梯度、随机采样、权重编辑和部署调用均为 0。作为输入来源的唯一 V2 捕获已真实完成 480 次前向；其完整 24,141,882 字节归档 SHA ad69eeac03729a768bf370587390d50c9615041c8000b4da3e8f15bf3889343e 已逐块、全包、6305 ZIP 成员 CRC/逐 SHA 核验，并保存 Library f539d6cf2df88191a40284bc29def4c5 v0。这里的 0 前向只指本评分事件，不抹去原捕获成本。此前 PSI 拒绝事件与成功 V2 捕获保持原身份。

## 固定问题和四个输出

分别报告原训练 PRICE32 与其余历史 PRICE480，不合并成一个泛化分母。480 是原 512 行中排除训练32后的全部剩余行，已曝光、非随机抽取、非未来 holdout。ACT40 不加入 PRICE 总体。

固定四项：

1. latest_raw：原捕获保存的七类 F32 softmax 概率。
2. latest_fixed_calibrated：原 candidate 内已经冻结的 v3 校准器，直接应用到相同保存概率。
3. frozen_train_prior：原训练32的 Laplace-1 prior，保持原字面数值。
4. uniform：固定七类均匀分布。

不搜索任何温度、偏置、混合系数、阈值或新模型。唯一校准 profile_id 为 8090d993d55edf69e86639f053f02c78325e3f0e01f4351a76ba85ea89a9ec3c，model_weight=0.0397510467570488。中心均值、prior、上界和全部 fit_spec 均取原 candidate 219353 B / SHA4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9；adapter 是 94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0。

原公式为 q=normalize(prior-alpha*mean_training_raw+alpha*normalize(raw))。alpha 已由旧32行固定，本次不重估。来源函数会验证非负截距与 profile digest；没有 clip、概率下限或错误兜底。旧历史 training_measurement 中 raw1/32、calibrated9/32、prior9/32作为原保存记录单独引用，不能和本次使用 capture72 保存值的新描述混为一次计算。

## 原始数据、运算与身份

V2 原 kernel 实际保存了 raw_price_probs、price_logits、X、H 和其它输入/ACT 中间量。本描述只读每行 receipt 与两份 28 字节概率/logit 文件；不重算 softmax，不调用 scorer 或 ACT。训练32使用原 capture72，SHA275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180；480使用新 manifest SHA137ffc6f3bc65253f8e7bcec0f9206c2f1f94f555fc771336d4989cceee23cb5。两次运行数值镜像与9个头部张量已绑定，不声称跨运行 encoder 输出逐字相同。

所有 receipt/概率/logit 文件在任何评分之前完整 SHA 验证，并作为不可变 bytes 快照消费，避免后续重新打开路径改变输入。按原 binding 核对480顺序、row_id/input_id/target，按原校准训练摘要核对32行集合，两组互斥且并集512。480 的 parent_correct 和 frozen_parent_probs 必须为 null；parent 的未捕获预测继续为 null，不以 latest、prior 或数学重构替代。

执行原 resident_price_calibration_v3.py 的 _probabilities、_maximum_weight、validate、apply；原函数 AST 从完整已绑定源码中抽取，并保存 AST 身份。还使用原 integrity 的 ContractError/canonical/digest、row_accounting 的四个训练计数常量和 resident_price_baselines.py 的 probability_metrics。fit、forecast、模型导入和其它 AST 不执行。仅 Python 标准库，禁止导入 NumPy/Torch。

## 完整描述与计数

每个 cohort、每个固定输出报告 hits、accuracy、平均多类 Brier、平均 NLL、无限 NLL 数、七类真值/预测频数、7×7 confusion matrix、按真值类 recall（无该类时 null）。原 NLL 定义保持概率为0则无限；不引入隐藏 floor。

固定三种配对差：calibrated−raw、calibrated−prior、raw−prior。报告平均 Brier/NLL 差和 Brier 逐行负/零/正计数。差为负表示损失更小；这些是历史描述，不是独立统计检验。完整保存512行四项概率、预测和损失，不根据结果筛样本。另检查保存 raw logits 与原保存 softmax 的 argmax 是否一致，差异如实记录，不静默改写预测。

准确计划：512行保存概率读取，512次原固定校准 apply，2048次原 probability_metrics。原校准 validate 的内部检查不算重新拟合。0模型、0encoder、0梯度、0RNG、0权重写入、0native编辑、0订单。不给置信区间、随机化p值或“480独立样本”显著性，也不选优晋升。

## 资源和单次执行

准备采用原本地 Python 标准库环境，绑定真实 interpreter、math/_struct 扩展及 libm/libc 的命名镜像；这不是完整 OS 闭包。CPU10/11秒、整个owner墙钟30秒、AS256MiB、worker观测RSS128MiB、输出4MiB、单文件2MiB、启动空闲盘至少128MiB。owner记录自身与已回收子进程的 CPU 合计采样，以及以 /proc start ticks 观测的整个进程墙钟，后者有时钟tick量化误差。CPU 字段在终态后置源核对与最终日志清单之前采样，报告将保留这个计时边界，不冒充精确覆盖退出清理的 CPU；资源监控与失败门保持原准备源码。没有按输出项分摊运行时间或宣称直接法速度优势。

最终 contract/源码/输入清单和 Library 在执行前冻结；独立 ROOT_RELEASE 与 protocol 必须引用实际 contract SHA。run目录 create-only，唯一owner、唯一worker，不自动重试。失败/部分结果/终态解析错误全部保存。此准备尚无 release、run目录或实际评分。恢复后的输入、工作源码、运行环境、方法与历史回执已经一并冻结；两个工作源码与先前未执行 checkpoint 完全同 SHA，路径迁移只发生在准备器与最终合同。

## 解释边界

raw 分类阴性不能覆盖 calibrated 的原事实；校准提高命中也不能被称为权重修复。prior 来自同32训练标签，不能和自然历史总体 prior 混淆。480实际parent未捕获，不能宣称比parent改善。任何下一步 scorer1/3 编辑、完整联合可达界数值或新未来报价采集均需单独冻结；本次不修改既有模型或生产准入。
