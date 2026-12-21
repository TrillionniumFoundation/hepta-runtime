# HCSN 对齐后教师与十组干预：冻结源码 R2

原提交433d2b70保存执行前冻结方案。随后唯一R2事件已实际COMPLETE：teacher资格通过、1357/1495保持；十个干预全收回，但五个add均低于raw、五个leave均低于teacher，quality_admission=false。新增16445 forward、0训练／test。完整原结果、成本和边界见[完成报告](completed/REPORT_ZH.md)与[聚合](completed/AGGREGATE.json)。下文保留原冻结方法，不能将准备状态误读为当前终态。

## 固定问题与方法

先使用已完成的 576 个排列距离诊断所选的唯一排列：下层 P=(0,1,2,3)，上层 Q=(0,1,3,2)。本事件不重新搜索排列，不使用新测试集，不训练、不拟合标签。1495 个开发样本已曝光，不能称为独立泛化评价。

首臂仅资格化 aligned_anchor：11960 个特征词须按 [0,1,3,2,4,5,7,6] 与原教师缓存逐字相等；14950 个 logits 使用预先固定的 64eps 误差界，argmax 变化必须为零。这里检查的是保存的最终特征和 logits，不是旧完整轨迹逐字复放。

只有教师资格通过，才执行 cell_bias、gain_logits、links、initial、readout 五组的固定 add-one / leave-one 共十个干预。input 与 offset 未受本排列改变，不重复做原样移植。所有正确率下降、零效果与失败都会保留；没有依据结果挑选臂或扩大误差门。

完整成功上限为 11×1495=16445 个前向、1315600 个 law step、10524800 个 cell update。原基线只复用已保存输出并复算指标，不新增基线前向。三种固定参照共 49335 个 pair-row 比较；这些比较不是独立样本。官方 14 臂测试名单不变，质量与生产准入均为 false。

## 来源、修订与保存

R1 已经审阅和保存，但尚未派发。R2 只在新写的 aligned_attribution.rs 之前添加仓库要求的 594 字节 Apache 2.0 / Copyright 2026 Muvon Un Limited 注释，后续原全文、其他四源和 METHOD 均未改动。原 hcsn_qvi.rs 是经根代理明确要求保留原字节的科学快照。R1 保留为 superseded_before_dispatch，不计为运行或科学失败。

ROOT_STATIC_REVIEW、ROOT_RELEASE、SOURCE_MANIFEST 和 R2_STATIC_CHANGE_REVIEW 给出冻结身份。PROTOCOL_PUBLIC_PROJECTION 是公开说明，不能用来启动原私有事件。完整输入、旧逐行输出、模型字节、最终协议与历史预包保存在私有 Library；这里没有发布它们。

执行环境为原 desktop / rustc 1.95，同一核与编译参数。CPU 合计上限 60 秒、owner 140 秒、systemd 150 秒、外层等待 165 秒、h 180 秒；独立 cgroup 一核与 1 GiB 内存、单文件 16 MiB、目录 32 MiB。只执行一次，首个失败保留。
