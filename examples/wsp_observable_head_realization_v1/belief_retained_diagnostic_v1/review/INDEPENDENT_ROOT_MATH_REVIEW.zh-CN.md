# 根 Belief 合同独立源级审查

对象：Runtime commit33e737a1996219f1a822e214e1cddf2308ce0b6e 的 THEOREM_AND_DIAGNOSTIC.zh-CN.md，5207 B，SHA256 3f1a0634107d6c7cadc644851cfa73c7a468e751ae08f9b86335cf6edb6ef9ac。已读原 joint_deploy、joint_task、legacy_task、完整 actor 选择器、new32 world 记录器与 law_graph 生成源。

结论：声明范围内数学通过，无阻断项；原数据缺口须保留。

- bank[7]确为 non-GRU 第三个 horizon6、第二个 threshold0 的模型统计量。表递推不读费用/预算/传感器状态；不等于未知真law posterior，不保证表随机性或跨平台逐词不变。
- Oracle.posterior 在固定 law 下只用 tick 与成功 due-time 历史。failure 外生；REPAIR 恢复 sensor，不重置物理过程。这不允许从完整 Q 状态删除 nuisance，也不推广到状态依赖失败或未知 law 推断。
- tick5 WAIT/REPAIR 对应 completion 信息相同，但原 A 的 tick6 first-index 动作可能不同，故必须保留 reward 差；各 action 的精确 normalized 测度不同则不能强行使用共同 p。
- D bias 列为0；hidden48 满有理秩确实只允许常数 reference logit。奇素数非零 minor 的证明有效；模零和阈值SVD不能证明低秩。未读 H 或求秩。量化/饱和/clipping/epsilon 仍是更宽问题。
- D 的伪逆投影式是精确正交投影表达式，不是已实现的稳定算法、损失或 NDU 保证。概率平均的 Brier/CE Jensen 结论要求类内固定 posterior 与共同预注册权重；不保证逐状态或不同 law 占用权重同时改善，logit 投影并非概率平均。
- new32 world.py 实际只保存 whole-world mass+bank SHA，没有逐行 bank/mass。因此本首轮明确 BANK_ROWS_NOT_RETAINED，只诊断原神经 p/z 与两 teacher 列，不从 teacher/hash 重构 bank，不增加 forward。
- 当前源码仅一跳 stored reward/fee 账目；未读取 H/VALUES/RISK/NPZ/checkpoint，没有新后缀分布、DP 或风险保护结论。原32已暴露，全部是 development 诊断。

本次审查0保留数组、0模型/exp/DP/solver/秩/候选。另一次五模块 AST 解析不 import 科学函数，也未执行六个预注册 toy。最终仍由根读完整源并决定单次实际 GO。
