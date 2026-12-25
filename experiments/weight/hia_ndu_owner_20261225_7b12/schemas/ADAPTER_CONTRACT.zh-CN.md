# 新确认结果接入数值核的边界

`NDU_EVIDENCE_EXCHANGE.v1.schema.json` 是有理数证据交换格式，不是已部署生产 API。当前 `NduQualityGate` 只解释固定的旧开发研究；新确认应新建可信 evidence adapter，继续调用相同 `budget_contract.pack` 和相同 HIA 选择核，不必重写评分算术。

可信 adapter 必须先验证 owner 的完整当前 head 与冻结 binding、每个 checkpoint 与参数对象、数据分割、评估源码、概率律、协议和证据工件身份，然后冻结规范 JSON 的 policy/evidence SHA。父模型和所有候选顺序应在所有 law 中一致；同一参数对象不能分配互相矛盾的记录。模型 identity 只是字符串时，不能置 BOUND。

每个指标用有理数字符串 `[lower, upper]`，例如 `["123/1000", "31/250"]`。转换关系是 `mean → mean`、`pooled_loss_CVaR95 → cvar`、`expected_calls → calls`；研究价格的分子与分母是显式整数。调用 `pack` 时下界向下、上界向上。不要先转 binary64 后再假称保留了原精确统计。

`evaluation_complete=false` 不置 COMPLETE。`edit_cost.status=unknown` 不置 PRICED，也不能用零填补未知成本；显式预注册的零研究假设只在该研究范围内算已定价，不延伸到生产成本。`coverage_receipt_sha256=null` 不置 COVERED；只有可信验证覆盖证据后才可要求并设置该位。逐项边际置信区间不自动成为跨候选、指标及两 law 的同时覆盖。

每个 law 独立计算混合分布 CVaR，再调用原生核。上层全局约束要求同一候选在所有必需 law 合格。若各 law 的最佳候选不同，不能把任一单律 winner 直接称为共同最优；需要显式冻结跨律聚合规则，例如在同时合格集合中最大化最小下界，并保存各律完整原生结果。此类聚合仍仅覆盖枚举候选，不是全权重空间最优证明。

消费 native 结果时验证代码租约、confirmed termination、完整只读输入和输出工件、返回码、policy/evidence 身份和候选 ordinal。质量失败交给同一参数 owner 的逆补丁路径；评估结果不完整或执行状态未知应保留原 reservation，不能伪造成功或放松身份检查。
