# 新32风险分布的对抗式语义审查

结论：在冻结协议所声明的“原存储概率精确归一化图 + 存储 posterior 的终端 Bernoulli 核”上，没有发现费用重复扣除、提交方向颠倒或把条件期望奖励当成随机事件收益的具体实现错误。该结论来自逐字源码与代数推导，未执行 Python、toy、数据、图、模型或数值验证。冻结22文件未改变。

## 对应的真实任务事件

原 joint_task.py 明确 target 永远是 sign(X_6)，READ 观测完成时刻的隐藏符号，提前提交也不把目标改成“提交时刻的符号”。Oracle.posterior(state) 调用 future_mass(state, target_tick=6)，因此 risk.py 取 graph.posterior 是固定 deadline-six 事件的概率。

原 evaluate_terminal(state, fixed_deadline_label) 定义：STOP 毛奖励0；猜对 +1，猜错 -1；utility=reward-state["charges"]。终端 successor 只设置 terminal/submitted/pending，不增加 tick 或费用。因此在选择终止动作的源 state 上直接使用其 charges 是正确的，不漏收或重复收一个终止动作费用。

出处：历史 commit5669aa349fde9eb0b6692dbfaa55a1b9897f6e69，tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_task.py，SHA51139ba57004f2a5d69381af2f781b3717404318f122d8b6bec8416004efffa5，函数 successor / Oracle.future_mass / Oracle.posterior / evaluate_terminal。

## 条件均值与事件分布

原 audit.law_graph 保留 posterior y_i，同时存储 action4 的 float(1-2*y_i) 与 action5 的 float(2*y_i-1)。原 task_graph.backward_values 和 finite_value.values 把该已存储数字作为终端“条件期望奖励”，这是价值递推所需的量。它不是一个随机的实际 ±1 回报样本。

新 risk.evaluate 对 action4 使用 correct=1-y_i，对 action5 使用 correct=y_i；正确事件的 payoff 原子为 +1-C_i，错误事件为 -1-C_i；STOP 为 -C_i。后续计算 variance、negative probability、CVaR 时使用这些随机原子，未把原存储条件均值直接当作确定终端回报。这样避免了“均值正确但风险被抹平”的常见错误。

各臂的环境奖励和 posterior 都来自同一个 A 绑定 law_graph，不来自该臂的 belief 输出或预测 Q。B35 改变置信度只能通过动作选择改变实际分布，不能直接抬高环境奖励。

对应源码：
- run_audit.py blob a713d62f29a0293eae1a69884f1df762bd9ce0ec，SHAa6f4fb24c706c989ae716a95a619b032b7bb3f08840dd41cea48492fe0012821，law_graph。
- 原 task_graph.py SHAc76e7e477f2001455f7d21ba0e1de3d0364fe759cb7a15c75668834e204e10ac，backward_values。
- finite_value.py blob3dfa919c31e531a1d1a5d6f7771d22d15fc16764，SHA4f889c30d1b09b3c33c30f3ba5d2d2bf0998fc03d8a233a658a89813bac9883c，values / outgoing。
- risk.py bloba2b0573acf55cbac3ed56c1624d1a63017381300，SHA1fee1a7f472339d983850c0491a9a06d469c691ae293fa1e9e3974ea982e6266。
- world.py blob086d0804c0678a8b6af6b18e75e7d12119986c64，SHA1845186a0a89185bea691f4d751f0cb0493ade7c020d5a8fdc355e27cfc17b46。

## 不重复扣费的归纳证明

记 C_i=F(存储累计charge)，f_e=F(存储单步fee)，q_e 为 finite_value.outgoing(...,"normalized") 的同一精确归一化概率。原主价值满足 V_i=sum q_e(V_j-f_e)，终端 V_t=F(r_t)。

新分布的 continuation 递推只混合后继分布，不再减 f_e。其原子已含终端累计 C_T，所以这里再减 f_e 才会双重扣费。

设 eta_e=f_e-(C_j-C_i)，delta_t=E[R_t]-F(r_t)。记 M_i=E[R_T-C_T]，H_i=E[sum eta_e]，D_i=E[delta_T]。终端有 M_i=V_i+D_i-C_i。若后继成立，则

sum q_e M_j
= sum q_e[V_j+H_j+D_j-C_j]
= V_i + sum q_e[eta_e+H_j] + sum q_e D_j - C_i，

最后一步使用 sum q_e=1。故全图 M_i=V_i+H_i+D_i-C_i。相同归纳给出 E[sum f_e]=E[C_T]-C_i+H_i。

risk.py 同时递推这四个期望，并对每个原始状态执行 Fraction 等号，而非只检查根或非零占据状态。delta_t 不会静默省略：float(1-2*y) 与精确1-2F(y)可能不同。负 eta、负 delta 均原样保存。

## 风险和时间的边界

1. 按 payoff 升序取恰好1/20质量，边界原子精确切分，得到 lower-tail CVaR。negative_probability 使用严格 payoff<0；expected_shortfall_at_zero 是 E[max(-payoff,0)]，不是损失条件均值。方差是精确二阶矩减均值平方。

2. 加 C_i 的未来增量版本是每个 state 内的常数平移。均值与CVaR应同移，方差不变；相对零的负概率/shortfall可以改变，因此两种版本都保留。

3. 每个合法 continuation action 只推进一个 tick，原枚举最多三分支，tick≤6。每条路径只在最终所选 STOP/SUBMIT 上产生一次奖励，不在每个中间 state 重新抽一次事件。后继分布混合正好表达这个规则。

4. 不同臂得到的是各自固定策略的边际风险分布。对两臂风险指标作差不是它们在同一条隐藏轨迹上的 payoff 差值分布；当前协议没有声称识别这种跨策略反事实 coupling，也未输出“胜过另一个臂的概率”。

5. 归一化后的转移和存储 posterior 不保证等于某个无限精度 CTMC/滤波过程的完全一致后验。它们明确定义了一个有效有限轨迹+终端核，本包只对此核给精确结果，不给真实CTMC、市场、未知law风险证明。raw-word 价值另列，不对其非单位质量定义概率/CVaR。

6. learned 与 independent 分别固定整条轨迹，四臂政策不输入oracle law id。全状态结果不能用候选占据删减；每law独立最优或独立选臂不在本协议范围内。

## 下游原生适配器语义提示

旧20-call adapter 的 absolute_terminal_charge 扩展保留的是存储终端奖励 F(r_t)，加的是费用 eta 与 -C_i。新风险核则采用明确 Bernoulli 事件 R_t，因此额外出现 delta_t。这两个对象只有加上该修正后才能精确对齐。旧适配器不是错误，但其区间不应直接改名为新 Bernoulli 风险均值。

“20 native integer-DP calls、0 new Python/Fraction/binary64 reference-DP”是准确工作计数；不能不加限定写成整个任务“0 DP”。

## 审阅状态

冻结协议blob3955c5d0e2c8a24bf3c2e1eb8c60beb61d60e2d9，SHA79940d1959f71668ff9526118689b63f1cd842e633a904106bf555f8109d7918；本审阅不修改其阈值、候选、种子、数据角色或预算。八项toy仍未执行，不把这个静态证明写成真实32日程通过。
