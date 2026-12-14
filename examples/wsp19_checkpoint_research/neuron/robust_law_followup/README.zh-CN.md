# 已暴露 fit53 schedule：区间 law 保留门槛的机制诊断

## 结论与范围

在首轮已暴露的 IID/0、OOD/0 两个 schedule、共 1,004 个合法状态上，完成了固定候选的精确有理数区间 gate 诊断。**不使用 independent law 构造的固定 ±.05 概率 / ±.1 terminal reward 区间，在这两个 world 中实际包含两种 point law。Gate 筛选后的策略在两种 law 的全部状态均无退化。** 但固定区间在 OOD/0 拒绝了所有修改，显示保证与可用性之间的代价。

这是二阶段、已暴露数据的机制诊断，不是新 holdout 效能实验。Gate 输出的是逐状态策略表，**没有编译成神经网络权重**，没有部署、更新 checkpoint 或执行交易。Oracle envelope 使用 independent law，明确只作为条件保证的控制组，不能包装为可部署不确定性估计器。

## 冻结身份

独立协议 `PROTOCOL_FROZEN.json` SHA256：

`6ece0e594fabd5f87e946723ee2247ea8a3eed0e4a58a7a4c1fa62734420f4ac`

Guard 源码快照 `vendor/robust_policy_guard.py` SHA256：

`9f6877a1ae641a0a1d438e4abfb0ba998c5e51f7be1e722dadf6e9de8485f6e2`

候选固定为首轮的 `direct_ridge/learned_head` 和 `own_law_exact_DP`，主对照仍为原训练 A。实际动作在 remap 前逐 hash 匹配首轮记录，未因二阶段结果重拟合或改变候选。二阶段协议不修改首轮协议。

执行前遇到共享磁盘 ENOSPC，运行文件尚未写入、未开始 policy forward。根任务只清理已完成可重建实验的 venv 后恢复空间；未删除 checkpoint、证据或他人工作树。之后按原冻结协议完成执行，无研究参数变更。

## 区间构造与 law containment

固定区间先由 learned law 单独构造，再计算 independent law：每个后继概率加减精确 `1/20`，截断到 [0,1] 并与行 simplex 相交；两个 SUBMIT terminal reward 加减 `1/10` 并截断到 [−1,1]。STOP=0、continuation immediate reward=0 和每条分支 fee 保持精确。不能把 known-zero STOP 的人为不确定性引入控制目标。

Oracle envelope 对两种 point law 的各概率和 terminal reward 取 min/max。它必然包含两个已知 point law，但包含的是一个更大的矩形集合，忽略了同一 posterior 下 CALL/PUT 互补等相关性，可能保守。

两种 interval 在两个 world 上对 learned、independent law 的 containment 均通过：reward 违反=0，概率违反=0，fee 不匹配=0。这个事实只覆盖这两份已知、完整枚举的 point law；不能推断任意新 law、真实 packet 或市场都在这些区间内，也不能根据此结果反向宣称 ±.05 / ±.1 有普适统计覆盖率。

## 实际结果

下表 root Δ 均相对原训练 A，采用精确 row-normalized rational DAG。所有 gated 策略在两种 law 的全状态最小 Δ 都恰好为 0，负值状态数均为 0。

| World / 区间 | 固定候选 | 候选改动作数 | Gate 接受数 | Learned root Δ | Independent root Δ |
|---|---|---:|---:|---:|---:|
| IID/0 / 固定半径 | Direct | 107 | 13 | +.2478874281 | +.2555097609 |
| IID/0 / 固定半径 | Own DP | 204 | 13 | +.2478874281 | +.2555097609 |
| OOD/0 / 固定半径 | Direct | 7 | 0 | 0 | 0 |
| OOD/0 / 固定半径 | Own DP | 100 | 0 | 0 | 0 |
| IID/0 / Oracle | Direct | 107 | 64 | +.2092242286 | +.2180854095 |
| IID/0 / Oracle | Own DP | 204 | 111 | +.2496702219 | +.2586181778 |
| OOD/0 / Oracle | Direct | 7 | 2 | 0 | 0 |
| OOD/0 / Oracle | Own DP | 100 | 58 | +.0257528543 | +.0188373518 |

固定半径在 IID/0 对两候选均接受相同的 13 个 READ 动作修改，改变后继价值并使 31 个状态严格获益；其余状态保持同值。在 OOD/0 它全部回退到 A，所以不能把这一行说成 OOD 效能提升。

未经 gate 的 own-law DP 在 independent law 中有 IID/0 的 5 个退化状态（最差 −.0557476052）和 OOD/0 的 51 个退化状态（最差 −.0308827998）。Oracle-gated DP 消除了这两组退化，同时保留正向改进，说明条件 gate 的机制有效。

Direct 原候选在 OOD/0 的 independent root Δ 为 −.1103528388，9 个状态退化、最差 −.2209572325。固定 gate 拒绝所有修改后完整保留 A；Oracle 只接纳 2 处修改，让 4 个状态获益但 root 保持不变。

IID/0 的 Direct oracle gate 接受动作更多，root 收益却低于固定 gate。这不违反定理：门槛保证的是**相对同一 baseline 不退化**，并不保证两个不同 accepted-action 集合之间单调，也不声称得到鲁棒最优策略。最优规划仍是独立研究问题。

## 精确算术与原浮点 law 的差异

为满足有理数概率行和严格等于 1，按冻结协议把每个 binary64 概率精确转 Fraction，再除以该行 Fraction 总和。两种 law 分开归一化。不是简单把原浮点数组称作“精确概率”。

| World / law | 原 row-sum 最大偏差 | 最大概率改变量 |
|---|---:|---:|
| IID/0 / learned | 1.6945e−14 | 8.0127e−15 |
| IID/0 / independent | 9.5757e−16 | 4.8072e−16 |
| OOD/0 / learned | 9.6562e−14 | 5.0634e−14 |
| OOD/0 / independent | 3.8025e−15 | 1.6701e−15 |

完整策略价值相对原未归一化 floating DAG 的最大差，小于 1.96e−14。所有 gated 策略在原浮点 DAG 的全状态最小 Δ 同样为 0、低于 −1e−10 的状态为 0。该数值回放支持本次映射，但形式证书仍严格限于归一化 rational DAG；未替代 native HIA 机器浮点认证。

完整状态按 tick 稳定排序，所有边指向严格更大的索引；每个状态剔除非法动作并保留 local→original action 映射。状态排序和动作映射均 hash 绑定。分支 fee 使用原 binary64 `charges_after−charges_before` 的精确 Fraction，未忽略观测失败或不同分支费用。

## 数学审阅

`MATH_REVIEW.md` 给出了独立代码审阅与证明。核心是：先求 baseline 在区间 law 内的值上下界，再仅接纳满足 `candidate Q lower ≥ baseline V upper` 的动作。每个接纳动作在每个包含的 law 中都有非负 baseline advantage；通过有限 DAG 反向归纳，所有动作同时替换仍保持每个状态的完整策略值不降。

代码的 box-simplex 极值按 `child value − branch fee` 排序，包含 outcome-dependent fee。未发现条件定理或该实现的数学反例。它是充分条件，可能拒绝实际有益的修改；未验证的真实环境 containment、fee 不确定性、Fraction 位数/计算预算以及神经权重落地仍是后续义务。

本轮 8 个 gate 运行均逐检查每个接受动作的 exact lower advantage 非负，并在所有包含的 point law 中逐状态核对完整策略价值。总耗时 2.488531 CPU / 2.517805 wall 秒；单次 gate 约 .023–.039 CPU 秒，不包括整体生成和检查成本，不能外推大模型吞吐。

## 重放

依赖首轮 `fresh_law_audit` 的冻结输入与 private direct checkpoint。应复制本目录到新同级目录，保留 `PROTOCOL_FROZEN.json` 和 `vendor`，避免覆盖 create-only 原始证据，然后运行：

```bash
env OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 python -u run_followup.py
```

`RUN_STARTED.json` 固定运行源码身份。`RESULTS.json` 含两 world 全部候选、全部区间、containment、原始/归一化价值和成本；`certificates/*.json.gz` 是详细检查记录。本目录无权重数组，新结果未推送，交根任务统一整合。

这一步闭合的是“所声明区间确实覆盖这两个已知 law 时，门槛能在真实历史 checkpoint 派生 DAG 上阻止退化”的有限机制证据。没有闭合未知 law 覆盖、泛化收益、原生运行时、最优规划、weight-only 编译或 NDU 目标。
