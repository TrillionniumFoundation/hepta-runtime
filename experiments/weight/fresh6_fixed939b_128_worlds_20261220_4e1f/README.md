# 固定 939b 候选的 Fresh6：128 世界完成结果

原唯一评估事件已完成。本目录发布原 11 份执行源码、聚合结果和之后的纯 I/O 独立复核；不包含新增训练、Actor、DP 或重新抽样。

- 128 世界：64 IID、64 OOD；每世界两套原固定 law。统计单元是世界。
- 939b 相对 576 的四端点样本平均 root 收益为正，但 IID 每套 law 均有 7 个下降世界，OOD 均有 3 个下降世界。
- 四项预声明配对 sign test 的 Holm 调整 p 值为 0.1731410026550293、0.1731410026550293、1、1；均未在 0.05 拒绝条件非零符号对称零假设。该检验不等价于均值检验。
- 原 49 世界的逐点非降性质没有推广到本轮 128 世界；所有反例、旧 939b 构造失败及完整成本均保留。
- 全部 128 世界已加入 4240 曝光账本，之后不能再被称为新 holdout。

完整结果与范围见 [FRESH6_COMPLETED_REPORT_ZH.md](FRESH6_COMPLETED_REPORT_ZH.md)。`AGGREGATE_RESULT.json` 保存精确分数；`ROOT_CONTRASTS.csv` 仅作可读展示。`collect_completed_readonly.py` 仅校验保存输出和精确统计，不运行 Actor、law、DP 或随机生成器。

Library 报告和完整私有事件归档身份见 [ARCHIVE_INDEX_PUBLIC.json](ARCHIVE_INDEX_PUBLIC.json)。这些是模拟世界结果，未证明 Trader 未来市场收益或生产准入。
