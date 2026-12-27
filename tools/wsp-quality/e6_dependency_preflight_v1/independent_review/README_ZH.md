# E6 派生权重依赖预检：独立只读审查

在已声明的窄合同中，没有发现本次组件的实质实现缺陷。审查读取固定 4 场景的保存观察、实际父/B17/工程候选、11 份冻结文件（其中 7 份原始来源）；没有重新执行 NumPy、SciPy、Torch、Actor、生成器、矩阵指数或世界评价。`REVIEW.public.json` 与审查源给出精确身份和检查范围。

## 字段角色与拒绝路径

原 joint exporter 的 renewal 工厂使用默认 `learn_boundary=True`，以 8 个 raw 值生成 bounded physical 参数。在 reliability=1 时，物理参数和 drive 生成 3 个 Q，再由 dt×Q 的指数产生 12 个转移表。原联合导出的 coordinates 是固定归一化坐标，不应误用 kernel 的独立 `coordinates()` 接口按新 boundary 再缩放。

冻结 NumPy 策略实际用 network、转移表、coordinates、confusion、family 与 n_grid 计算结果。core.raw、core.physical 和 core.generators 并不在每次预测时自动重建转移表。Rust 仍对其中一些字段做额外准入校验，因此“非数值执行字段”不能等同于“消费者完全忽略的字段”。FIELD_MAP 明确允许这两个角色重叠，符合原源。

| 保存场景 | 独立核对 | 可支持的结论 |
|---|---|---|
| 原 E6 父依赖回放 | 父 canonical 身份、全部来源、3 个 generator 与 12 个 context 的保存误差汇总及固定容差 | 此次实际独立数值方法与导出值在预设容差内相符 |
| 实际 B17 | network 仅 17 个 F64 词改变，均在 belief 最后一行/偏置；完整 core 与其他顶层字段相同 | 继承同一父 core；该分支没有重新证明 baseline 的物理正确性 |
| 只改 raw[2] | 实际 raw 词改变，但可执行投影完全相同；外部 JSON 自报 quality=true 仍拒绝 | 不能把未改变策略计算的元数据补丁称为功能修复 |
| raw[2]+1/4 并重建 | network 与其他顶层值不变，raw/physical/generators/tables 全部绑定新候选，重新检查全部 context | 派生表一致性允许进入隔离评价，仍无能力提升结论 |

拒绝分支不把外部 receipt 当授权。混合 head/physics 修改、其他顶层依赖变更和不满足 raw 来源变更的物理补丁，在此窄 profile 中均拒绝。head-only 的 `ready_for_isolated_evaluation` 也不是质量通过或生产许可；结果明确保留 `baseline_dependency_consistency_verified_in_this_call=false`。

## 数值合同

预设绝对容差为 physical 2e−14、Q 2e−12、P 2e−11。实际父记录的最大误差分别为 0、1.8735013540549517e−16、2.4646951146678475e−14。源码使用完整数组的逐元素绝对差最大值，覆盖每个 33×33 Q 和 12 个完整转移矩阵，没有仅比较矩阵摘要或行和。

本次独立审查读取 49005 个已保存矩阵数值词，并核对全部 context、候选身份与保存的逐 context 误差汇总。父回放时的完整临时 replay 数组没有单独保存，因此这些历史误差是由已绑定源码和观察支持的执行结果，本审查没有再次计算 expm，也不能声称独立重算了每个误差值。

协议中的 Q 范数估计方向正确：31 个活动节点时 dx=b/16，σ≤0.8、b≥0.8 给活动对角绝对值 σ²/dx²≤256；有效 generator 的行绝对和≤512。它只是工程预算解释，不推出所选浮点容差是严格全输入误差界。IndependentLaw 的 learned-boundary 物理变换与原 exporter 一致，但 SciPy expm 不是原 Torch matrix_exp 的逐位恢复。

工程候选的 materialize 和复核使用同一独立数值实现，第二次完整检查为零误差属于自洽性；它不是另一个独立求解器验证了模型质量。NumPy/SciPy 版本约束也不等价于证明所有同版本构建、BLAS、libm 或浮点环境逐字相同。

## 成本与保留范围

保存的原执行合计 3 次 law 重建、9 次 generator、36 次矩阵指数，其中原父 3/12、工程 materialize 与复核 6/24。完整资格进程及等待的 inspect CLI 子进程 CPU 为 1.59914 秒；该数包含导入和执行，不能用内部 rebuild 小计替代。原结果未调整容差，父和 B17 输入哈希保持，Torch/Actor/world/显式随机调用均为零。

本次新增工作仅为只读源审查与保存证据核对，内部 CPU 与含导入的审查子进程成本分别列出。没有增加原生调用或重复先前 gauge 实验。本审查不扩大到任意模型格式、全部异常、任意并发文件修改、全局数学误差、实盘表现或自动生产晋级。
