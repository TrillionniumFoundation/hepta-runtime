# Laya 参数到观测量依赖绑定

本包绑定2026-12-20现场读取的Laya checkpoint与实际前向源码，供8节点参数作用域预检消费。没有新增模型前向、训练或设备服务修改。

## 文件和身份

- dependency_binding.json：hepta.weight.dependency-binding.v1；6个精确adapter tensor，8节点7边。未知tensor和未登记主张拒绝。
- provenance.json：common.py Git blob/SHA-256、9份实际源码摘要、每条边的源码位置与固定上下文。
- checkpoint_identity.json：base与adapter复合权重身份；内部sha256是canonical components映射摘要，不是该JSON文件的SHA。
- tensor_map.json：实测dtype/shape/offset；2,379个因子系数与3,968个有效矩阵坐标分开。
- numerical_identity.json：已查证的dtype契约、两类不同温度、native与bootstrap身份；不是完整新运行环境测量。
- metric_label_correction.json：纠正旧摘要将PRICE CE误标为ACT CE。
- behavior_context_partial.json：真实可用字段与未闭合字段；不能当完整BehaviorContext交给owner。
- expected_dependency_masks.json：独立核对的闭包掩码，供核对native核与host解释一致性。

## 计算图

节点顺序为encoder、raw_PRICE、ACT、PRICE_calibrator、served_PRICE、raw_Brier_utility、native_neuron、bootstrap_comparator。encoder聚合type embedding和2层decision head。raw_PRICE影响ACT confidence特征，detach只阻断梯度；ACT-only不影响raw PRICE/Brier。PRICE校准只影响served PRICE，不回注当前ACT，也不改变训练raw-Brier utility。native neuron仅进入独立bootstrap comparator，不能冒充Laya内部电路。

graph_u64_decimal必须是字符串"36028797287412742"（0x80000010003406），位编码source*8+dependent。它超过JavaScript Number精度，不可经普通Number往返；Python内部转换精确整数。闭包包含touched本身：ACT 4→4；PRICE 2→54；calibrator 8→24；native neuron 64→192。

## 数值与指标纠正

实测temperature buffer为F32[3]=[1,1,1]，DecisionModel.forward不消费它。ACT inference另用冻结温度2688.9150390625：先将logits转float64，再softmax(logits/T)，超过10*T的margin触发abstention。两者不是同一对象。

历史measurement.parent_ce=2.352705989032984、candidate_ce=2.3504293709993362是32行PRICE交叉熵，来自F.cross_entropy(p, PRICE target_class)，不是ACT CE。PRICE Brier为0.9836789630353451→0.9829791057854891。ACT另有40行80步；不能将PRICE改善改称ACT改善。这些是历史训练行成绩，不是独立测试结果。

predictive utility消费raw Brier：instant=-loss/n，discount=exp(-delta_anchor_ms/3600000)，交给native evaluate_recursive_utility。历史值-0.24927276745438576不等于平均Brier，也不是已验证的全局收益。裸ndu、global_ndu、pnl等主张没有注册。

## 固定推理图与重新拟合

本图要求相同输入、样本/标签/anchor顺序、折现，固定PRICE calibration profile与ACT温度。重新fit PRICE calibration时，raw_PRICE还影响calibrator，那是另一个图版本。原loader校验profile.adapter_sha256与candidate一致，权重编辑后还需有效的新candidate/profile绑定。图可达只说明可能影响聚合观测量，不证明提升；不会把图截断至8节点。

公开文件不含凭据、账户身份、设备私有路径或订单内容。
