# Fullnorm582 保存数据独立审计

本包只核验已完成 DIRECT_RIDGE 的原始保存证据。审计器不导入原 exact_reference，而从每个 F32 原词精确扩宽到 binary64，以 as_integer_ratio 独立恢复 I，再用 Python 整数重算完整 S、D 和阈值交叉乘。它验证全部 582 输出及原调用、输入、租约、封闭 SQL 与 artifact 字节。

原 CPU norm_report 门仍是必要前置；新增整数门只对这一个已保存候选成立。恢复状态来自冻结源码和保存观测，不声称再次观察已退出进程的 RAM。模型、forward、训练、SDK、native、VM、RNG、旧 72 或未来 WATCH 监督读取均为零；完整保存矩阵的整数检查有单独真实计数。

源码冻结后仅一个受限 H 进程。真实退出与归档最终完成前不能宣称整体成功。公开资料只包含聚合与哈希，完整原件和能力引用只进私有证据包。
