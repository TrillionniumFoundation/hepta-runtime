# 原 provider 的观测、故障、修复与提前提交分支覆盖

原 fit53 训练候选的完整资格中，固定 old_00 下两策略都 WAIT 六次后 SUBMIT_0，Q/Belief 变化没有改变行为。因此另行冻结确定性软件探针，覆盖此前未运行的分支。冻结提交 `e7b2d331b1f08b465a0c0a26dfbb648136591dd3`，私有协议 SHA256 `85ee1161082f122a6a23cf1bc39ef1ceb0f8be43a1cb0d5fb98f15180ff222b6`。单次执行 exit 0，2.122 秒，未修改原 Actor、原 provider 或数值合同。

## 用已知头结构构造行为程序

每个探针仍为完整四张量、4,324 字的 F32 safetensors。将 w1、b1、w2 置零后，原 Actor 四维输出退化为 b2。原始代码仍执行物理表示和两层网络前向，没有替换 predict，也没有在 evaluator 中伪造 action 或 completion。

六动作分数是 `[0,q_wait,q_read,q_repair,1-2p,2p-1]`，`p=sigmoid(b2[3])`。b2=`[0.5,2,1.5,±1]` 给合法动作 READ、REPAIR、WAIT、目标 SUBMIT、STOP 的优先级。`abs(2*sigmoid(1)-1)≈0.4621<0.5`，所以在时间未耗尽时继续 WAIT，deadline 后依符号提交 0 或 1。其余探针以 `[-1,-1,-1,0]` 检验 STOP 的原 first-argmax，用 `[-1,-1,-1,±1]` 检验 tick0 提前提交的两个通道。

这是已知架构上的人工构造软件程序，不能写成从未知 checkpoint 自动发现电路，也不是训练候选的质量比较。它使同一原 Actor 与实际 `provider.episode` 经过非平凡状态路径。

## 实际覆盖

五个程序各用已公开的 seeds 0..15，共 80 个完整 episode、272 次原 Actor forward、80 次完整四张量 parse。16 条 tape 与已保留的原运行逐项相同。运行前检查了已知 tape 的 failure 位置，这是透明的软件覆盖选择，不是新鲜科学采样。

| 观测项 | 次数 |
| --- | ---: |
| STOP / WAIT / READ / REPAIR | 16 / 94 / 96 / 2 |
| SUBMIT_0 / SUBMIT_1 | 32 / 32 |
| 正常到期 observation | 94 |
| 两个 tick 延迟的 READ / 一个 tick 延迟的 READ | 94 / 2 |
| 无 observation 的 failure / broken→repaired | 2 / 2 |
| X0 与 X6 标签相异，提前提交仍使用真实 X6 | 10 |

已验证 delayed READ 不得提前完成；仅在 due 注入正确 observation/reliability；failure 不产生 observation 且设置 broken；REPAIR 清除 broken 并收费；STOP/SUBMIT 不推进时间或泄漏未来。费用按原 binary64 输入转成 Fraction 独立累加，终点费用落在预声明的浮点误差包络内。奖励用真实 X6 标签独立核查，utility 与原终点评价公式一致。

没有 owner 调用、新 Campaign slot、新 alpha ledger、新科学熵或生产修改。构造探针不替代此前训练 parent/v2 比较；其观察收益差仍是 0。

## 闭合范围

实际软件分支覆盖缺口已闭合：延迟观测、故障、修复、两个提交通道和提前提交标签均实际运行。完整轨迹 SHA256 为 `e28e462cb4701d986e6de67192753bcdaff7dfe174187e8150b885811dd336cc`，所有程序文件与逐步输出均保留。

这不提供未知任务泛化、训练模型收益、市场收益、自动最优编辑规划或完整发布 gates 的证据。正常拒绝后的 native restore 已由前一个完整 fit53 原生链验证；本实验专注 evaluator 的状态与观测语义，没有新增统计预算。
