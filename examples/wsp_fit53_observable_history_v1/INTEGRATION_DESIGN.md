# 只读观察接口与后续实现设计

## 实现状态

observation_contract.py 是可审源码草案，尚未执行、AST parse、导入或安装；没有更改 original Owner、feature encoder、checkpoint 或 HIA runtime。仅使用标准库 dataclasses/math/struct，没有文件、网络、模型、oracle、训练或求解器入口。数字检查只涉及有限性、整数与 binary64 字节一致性，不计算新概率或 oracle 标签。

project_current_state(public,state) 返回 frozen ObservableView；audit_completed_receipt(public,receipt) 审计已经完成的非终止 Owner transition。两者不调用 Owner.step，不获取新观测，异常只中止本次投影，不写输入字典和模型。

## 字段与来源

绑定原 joint-current-at-due-fixed-deadline-v1：deadline=target_tick=6、budget=3、READ delay=1/2、六步 public 日程。输入字段集合按已读取的 frozen joint_task.py 检查；其他 schema 拒绝，不回退到旧 source-time 语义。

| 字段 | 含义 | 边界 |
| --- | --- | --- |
| tick,budget,broken,pending source/due | 可见控制状态 | decoder broken 不是物理 reset |
| elapsed_word,charges_word | 原 binary64 little-endian 字节 | 不引入 epsilon 或新时间单位 |
| successful_history | 完整 source、due、symbol、reliability | 仅成功完成记录 |
| signed_observation_by_due_tick | 六个 −1/0/+1 | 0 表示无成功记录，不表示观测值 0 |
| presence/positive mask | 两个 6-bit 整数 | positive 是 presence 子集 |
| public_schedule | 原公开物理/观测日程和费用 | 不含 world id、packet 名或 hash |
| physical_reset/barrier telemetry | 固定 UNAVAILABLE_IN_BOUND_SCHEMA | 不解释成事件未发生 |
| oracle_law_identity_present | 固定 False | 不使用 truth_raw 或 evaluator 标签 |

完整成功记录保留 source_tick。对当前物理 Belief 更新，给定 public 日程后 due-time symbols 足够重建原观测序列；原源码也按 due-time 更新。新编码只是旁路，没有数值证明其成为新的充分状态。

packet 元数据这里只检查对应列表有六项，不做文件、签名或内容认证。完整原路径与摘要校验仍属于既有 Owner/外层绑定；结构一致的伪造 receipt 不会因此被认证为真实采样。其 ID/hash 只作审计元数据，不进入模型特征。

## 静态错误路径

状态投影拒绝字段/schema/固定时域错误、非有限值、布尔充当整数、无效延迟、未来/重复/乱序成功完成、成功记录超过三次、pending 不满足 source≤current<due 或固定延迟、broken 与 pending 同在、完成 reliability 原 word 不符、last-symbol cache 与全 history 不符、成功及 pending 数超过已消耗预算，以及终止或含 submitted 标签的状态。

回执审计还拒绝非法动作，或属于 STOP/SUBMIT 的终止回执；tick 非恰好前进一步；READ 预算差不对；elapsed/charges 不满足原运算顺序；非 due 边界出现 completion/source_opened/observation_tick；完成字段类型不对；failure 不是显式 bool 或同时带有效 observation；history 不是因果追加；decoder/pending 不符合原 successor。

所有校验位于返回 view 前；临时对象不写外部状态。上述是静态源码说明，没有运行错误路径资格，不能写成“测试全通过”。

## 最小接入方式

第一阶段仅在既有 Owner.step 返回后，旁路审计原回执并保存其不可变身份；也可在调用原 represent 前投影同一 state。异常作为观察合同诊断，不悄悄改 state，不以 oracle 补齐。

原 85→48→4 数值路径单独保持。将来启用六维 history 支路，需单独固定输出、权重 mask、编辑半径和收益门。直接给 W1 零填充新列后改变矩阵尺寸可能改变 BLAS 累加顺序；实数相等不等于机器位级兼容。

HIA 最小接口可先承载明确整数宽度的 tick/预算、pending source/due、decoder 标记、presence/positive mask，先验证范围后构造只读 struct。F64 日程/费用/可靠性按绑定格式保留。这个 ABI 是设计，不是已编译 HIA 程序；实际实现还要审 overflow、first-tie 与先校验后写入。

## 真实 reset telemetry 的最低合同

当前模块不提供可以由 agent 随手置 True 的 physical_reset 参数。若传感器确实提供 barrier/reset，至少先固定：

- 来源和可信解码器身份，物理 renewal/barrier entry/任务 epoch 的区别；
- event_tick、received_tick、覆盖窗口、延迟和缺失语义；
- 完整覆盖窗口内确认“无事件”与 UNAVAILABLE 的区别；
- 查询 epoch 起点，以及 reset 是否改变该查询的历史；
- 重复事件、同 tick 次序和 tie 规则。

缺少这些信息时，只能建模事件 likelihood 和 latent mode posterior。观察到 decoder REPAIR 不能映射成物理 reset。

## 联合 Belief 与 Continuation Q

只有模型假设和先验已经通过 policy-input 审核后，才可复用表推进维护两个 33-vector 和 evidence：每次成功读数先保存各自未归一化质量 Z，再更新条件分布和 law weight。对同一历史使用同一 prior；不能按 evaluator 的真实 L 初始化或切换。

零质量、下溢、未覆盖 law 和模型失配都必须作为明确结果，不能把一个浮点分量下溢成零当作精确不可能。未来可用有界区间或已审核 log-domain 算法，但本包没有新 exp/log 数值。

Continuation Q 要在共同 Belief 上做观测更新与未来策略选择；简单平均两套各自知晓 law 的最优 Q 并不等价。NDU 验收先固定 Bayes/robust/多 law 目标和费用，再比较真实完整策略。本包不改变旧实验、标签或门。
