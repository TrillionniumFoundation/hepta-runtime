# WSP25 已知 law 权重规划：独立审阅恢复版

## 交付说明

本文件从保留的审阅笔记恢复此前已向主代理汇报的只读数学与源码审阅。共享 scratch 重置后，原文件及源码目录不再可见；此次只重新交付文字，没有重新运行模型、MILP、编码用例或源码哈希资格检查。下列源码身份与检查结果属于先前观察，不冒充本次重新验证。恢复版使用新哈希。

原审阅文件记录 SHA256：`8e31633197b337c931c8af0338ff84250558cc44b70759f2ce673b2169c70e36`；原 receipt：`56e89e2f2bc27c7acfd5a579495722bd5c9c0bb477d93b163c1221ddc5ceb9e5`。无法从现有笔记还原这两个旧文件的精确 bytes。

审阅对象的冻结协议 SHA256：`3b38a8872eba37a1a8e6732f53691be4aa2c13f264abe18a1b166c8d400a7425`。

| 文件 | 先前核对的 SHA256 |
|---|---|
| planner.py | 824125040fe7d36f7982dd4187019917ea99dba999dcfc9cd8cabc7c1ac889fc |
| run_planner.py | 97f5d8ef81ba01b1b8a5684f9dfda73e9b483abe6c0df68a62468e5833ecd63f |
| fetch_source_bundle.py | fe700d2a7ff713123c216dd9a125deb33105e58709807d0a03318eccf550e1e6 |
| freeze_protocol.py | 2ac50bff3a920710e2ac9a76e3e3dd457c39dbf95da12f9f327cd93045c750bb |

**结论：在有限 DAG、冻结表示、已知 point law、正确共享动作顺序和完整数值验收的条件下，未发现阻塞数学错误。** 此审阅不包含尚未读取的真实搜索结果，不构成未知环境、未来数据或全局 NDU 最优性证明。

## 1. 策略变量与表示合同

每个状态使用一个动作 one-hot z(s,a)，所有 law 共用它；147 个可编辑 Q 参数（3×49）也在所有状态、world、law 之间共用。每个 law 分别具有价值变量 V。因此优化的是同一权重实现的同一确定性策略，并分别评价它在各 law 下的价值。

H、Belief、合法动作 mask、转移图、terminal 规则和费用冻结。H 必须来自实际固定 forward 的48维 hidden 加精确1的 bias 列。先前修复后的 prepare 显式检验 H(n,49)/theta(3,49)/base_scores(n,6) 的形状和有限性、bias=1，各 law 每状态动作数量一致。runner 绑定两个 world、两种 law 和 root0=实际 initial。动作长度相等还不足以证明动作语义相等；其顺序来自同一原合法动作生成器，这一源码身份亦须保留。

状态图必须覆盖所有合法动作可达状态，不能只收 baseline 已访问轨迹。转移、合法性或 H 若随新权重变化，上述冻结 affine 建模就不再完整。

## 2. score big-M

若所选动作相对竞争动作的 score 差为 d+c·δ，且 |δ_j|≤R，则 M=max(0,m−d+R||c||₁) 保证：

`c·δ − M z ≥ m − d − M`。

z=1 时得到 d+c·δ≥m；z=0 时由参数盒下界自动满足。固定项 d、bias 坐标及所有非零可编辑系数不能漏掉。完全固定的动作对按原 score 与最小全局动作索引的 tie 规则淘汰不可能赢家。

搜索 m=2^-16，实际保存重读后的原 forward 门为 m/2=2^-17。这是预先声明的验收余量，不是已证明的舍入上界；通过 m/2 不能宣称属于理想实数 m 类。正 margin 可能排除 baseline 或其他原 argmax 可实现策略，因此没有 incumbent 或数值不可行不证明不存在更优模型。

## 3. 有限 DAG 的 Bellman big-M

每个 law 逆拓扑计算精确 Fraction 值域：

`L_s=min_a[r_sa+Σ_o p_sao(L_child−fee_sao)]`；

`U_s=max_a[r_sa+Σ_o p_sao(U_child−fee_sao)]`。

动作自身界记 l_sa/u_sa。对 L≤V≤U，e_sa(V)=r_sa+Σ_o p_sao(V_child−fee_sao) 必处于 [l_sa,u_sa]。故：

`V_s−e_sa(V) ≤ (U_s−l_sa)(1−z_sa)`；

`e_sa(V)−V_s ≤ (u_sa−L_s)(1−z_sa)`。

z=1 时强制 Bellman 等式；z=0 时已由全局界保证。代码 upper 行加 M_plus z、lower 行减 M_minus z 的符号正确。outcome-specific fee 必须位于对应概率加权项中。

one-hot 加有限 DAG 使选定策略的 Bellman 解唯一；逆拓扑归纳证明 V 是完整新策略价值，而不是固定旧 continuation 的单步近似。环图、遗漏后继、概率未归一化、参数依赖转移或费用会破坏该结论。

## 4. 全状态保留与严格解析剪枝

所有状态、所有 law 都要求 V_s≥V_s^A，不能只检四个 root。可以把 V 的下界收紧为 max(L_s,V_s^A)。

若某动作在任一 law 的精确乐观界 u_sa<V_s^A，则它不可能满足保留约束：一旦被选择，V_s=e_sa(V)≤u_sa<V_s^A，矛盾。因此可把共享 z_sa 上界设为0。须用 Fraction 的严格小于；相等不剪。剪枝后原 L/U/M 仍有效。此剪枝本身不删 baseline 动作，因为 baseline 子价值≤U，故其 action upper≥baseline 值；正 margin 条件仍可能排除完整 baseline 策略。

主代理在首次真实搜索前落实此剪枝，保存旧 toy 回执，并只对同一个两状态×两 law 用例重跑一次。先前记录的枚举最优11/20、动作[1,5]与 MILP 相同。更新回执 SHA256：`c1456626d1cbe3153eb6181fb7b689398156e74c2707e6d484859cf3a75d8dde`。本次恢复未重跑。

## 5. 浮点搜索与实际验收

精确求解该 MILP 能在理想 affine score、参数盒与正 margin 类中优化四个 root 的平均已知-law价值。实际浮点 HiGHS 仅作候选搜索；其 status、bound、gap 不是 Fraction 形式最优证书。向外舍入 rhs/M 不能自动证明所有浮点系数构成精确可行域外包。

冻结科学预算为一次120秒搜索，无第二次调参、裁剪修复或扩大支持。搜索盒1/16−2^-32，实际保存后硬盒1/16。超时无 incumbent 不等于无解；有 incumbent 则只能按既定门验一个候选。

验收须重序列化完整原 artifact，重读并核对 Q 字段和所有未修改字段；用实际存储字的 Fraction 值验证 box/norm；运行原完整 forward 重算全部旧状态动作及 m/2 margin；重新以 Fraction 计算两个 law 的完整策略价值，逐状态零容忍拒绝任何退化。不能用 MILP V、预测目标、solver 容差替代。源文件保持不变。

非退化不等于严格改善，后者须另报正 root 增益。两种 point law 的共同保留不能自动推广到任意逐状态混合转移。每 episode 先选择一整套 law 的混合是各已评估价值的线性组合，属不同假设。

旧 guard 策略未必满足新盒、正 margin 和两 law 保留类，不能自动作此 MILP 的可行下界。该目标与旧 min-norm/ridge 拟合不同，不能宣称同目标训练胜负。

## 6. 审阅范围

先前审阅记录核对四个代码哈希、32个历史/研究源码绑定和更新 toy 回执；审阅者未执行真实 MILP、训练或模型 forward，未修改主代理源码。此次仅恢复文档。真实搜索日志及最终 Fraction 门应由执行方另行保留，不能由本审阅预告成功。
