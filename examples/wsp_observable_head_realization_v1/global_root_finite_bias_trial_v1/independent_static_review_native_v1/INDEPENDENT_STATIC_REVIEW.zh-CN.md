# 固定 12 点全局根目标 runner：独立静态审阅

## 结论

**PASS_STATIC_SCOPE_ACTUAL_BINDING_PENDING。** 对冻结 manifest `1834f0082500618861ce15f87339098ed8fc5b81` 所含 28 文件的独立静态审阅，未发现会改变目标、候选支持、收益／风险计算或阶段准入含义的实质缺陷。建议根节点按原合同绑定实际路径、Python/NumPy profile 和既有资格回执后推进；本审阅本身不是执行授权，也不是科学 PASS。

本轮仅读取 Git 原文、核对字节/SHA、作源码与角色元数据推理：0 Python 源导入、0 AST/资格重跑、0 原始 Hepta 数组读取、0 checkpoint/forward/DP/solver/native/host/provider 调用、0 ref 修改。原 10 项资格的状态由已存实际回执负责，本审阅没有重复运行。

## 身份和输入计数

28 个文本文件全部逐字节/SHA 对上 manifest；SOURCE_SEAL 的 27 项成员加 seal 自身与平面目录合同一致。固定协议为 7,759 B / `bc3fc1d48ae25bd50d89b6a151430d1b669981cefbfa03b3ebcebfc599efb431`，seal 为 3,930 B / `628d4d24d761f6628a664e5691b4deaa9a2169a58ce788931db37df6e9e9a428`。

| 阶段 | 原角色组成 | 角色数 | 原字节合计 |
|---|---|---:|---:|
| A | 5 全局角色 + 32 × (INPUTS、FORWARD、SUMMARY、H49、两 law VALUES) | 197 | 46,478,451 |
| B | 2 全局角色 + 32 × (INPUTS、FORWARD、SUMMARY、两 law VALUES、两 law RISK) | 226 | 186,402,025 |
| 合计 | 两阶段各自的角色读取 | 423 | 232,880,476 |

`Roles.get/finish` 的 seen 集合、精确路径集合、逐角色大小/hash与最终计数使这些声明闭合。最大单角色 A 为 890,085 B、B 为 4,681,441 B，均小于原 16 MiB cap。A 的规范化 role-pin JSON SHA 独立核为 `97a4c6c56855d42ce0d1d9d6d9570d8fbba3a03bef47dd682196e2318e9b0566`。自有 spool、阶段控制、Actor 源、profile 及候选读回另列，未混进 423 原角色。

## 数学和选择

1. **原点确实使用 exact H dot。** `data.reference` 对原 48 个二进制浮点词作精确 Fraction 点积，再加原 bias；STOP/terminal 保留原 score 词。它没有用 `qA_stored + t` 冒充数学 affine 截距。全部 15,066 原点 first-legal-index 标签门在任何候选 DP 之前完成；不一致时返回明确 mismatch，B 的状态门不接收它。30,132 个原 A 值仅作 Bellman 直接代入，没有另构造 baseline DP。

2. **12 点与 top-2 无隐藏筛选。** 顺序固定为三轴、半径 1/64 后 1/16、负后正。正方向向下取词、负方向向上取词，均朝父本舍入；按实际存储词差验证半径，零差保留父词及 signed zero，按完整三词 tuple 去重。参考值使用所有唯一非基线点；只按正 deltaJ、较小实际词差、原 ordinal 选最多两点。没有先加四组均值、T 或逐态 Safe 门，也没有因结果追加第三点。

3. **固定 law 价值递推正确。** `prepare_law` 检查每个合法/非法 action 的完整行、所有 successor 严格向后且 tick+1、非负 p/fee；将原 F64 p 精确转 Fraction 后每行归一。终端取原 stored reward，继续行为为 sum p × (V_child − fee)。倒序递推因此等于该固定归一化有限 DAG 的策略值；两 law 分开贯穿整个轨迹，没有逐状态换 law。等权 64 根均值等于四个各含 16 根的组均值的等权平均。

4. **参考筛选与机器评价明确分工。** 参考 affine 选择只是候选生成。B 对全部已选点用原 Actor 实际动作重新求值，并报告与参考标签的所有差异；差异不被当作零，也不拿参考收益代替实际收益。A+B 最多 896 次候选 value DP、421,848 次 value 状态更新；B 最多 128 risk pass，与代码计数门一致。

## 单词编辑和原 Actor

四个外部原源码身份全部独立核齐；全文查看原 `joint_deploy.py`，并逐段核对原两层 public_features 与 `run_compile.actual_policy_class` 的 factory。原 factory 选取 prior_mass、NumpyPolicy 和顶层赋值；新 `original_actor` 保留同一选择及 predict 内原两个 MatMult，未导入原 optimizer/teacher。原 public_features 所需命名闭包齐全。

`edited_model` 只改一个 `network.b2[axis_action-1]`；从实际首写 gzip 读回、解码和核词后，把该唯一字段还原再比较全 canonical 父本。因此其余网络、Belief、encoder、core 和元数据不变是完整内容检查，不只是支持集声明。原 A gzip 不覆盖。

B 每状态先执行 A，再执行最多两候选；A 的六分数、动作、belief/logit 全词和全 world mass/bank 摘要必须对原件相同。每个候选实际 predict 的有限性、维度与合法 first tie 被检查，最多 45,198 次完整 predict。profile 前后绑定 Python/NumPy、NumPy core、全部已加载 threadpool 数值库的哈希/API、单线程环境与 affinity。候选 mass/bank 相对 A 的差异明确只是报告量，不伪称独立 H 审计。这些门只验证本次有限候选，不提供全 Q147 box 的 BLAS 舍入证明或 terminal 机器常量证明。

## Bernoulli 风险与混合 CVaR

原风险模块逐字保留：submit 的真实事件为 stored posterior 下的 +/-1 Bernoulli，STOP 为 0，随后减累计 terminal charges；没有把 conditional terminal reward 当成每条事件的确定 payoff。`RewardMatrix` 只恢复原二维索引。继续分布按与 primary 相同的精确归一化原边混合。

逐态恒等式为

`risk mean = primary normalized V + expected fee eta + terminal reward roundoff correction − current charges`。

因此 primary stored reward/fee 值与 terminal-charge 风险不是被误写成同一对象。原 A RISK 的全 metrics hash、root 分布和 root metrics 验证，加上 30,132 个已存恒等式代入，足以支持这里的复用；没有重新运行 A risk DP。

`mixed_root_metrics` 先把每组 16 个完整根分布以 1/16 混合、合并相同 payoff，再按排序切开 1/20 尾部原子。因此门控使用的是混合分布 lower-5%-CVaR；原逐 world CVaR 平均另作 descriptive 字段，未参与错误替代。CVaR 越高越好、ES0 越低越好，代码符号正确。所有风险 cap 失败都会中止接受，没有截断或采样代替。

## 阶段 owner 与接受范围

source 精确集合、同 source 实际纯资格、root 绑定解释器和依赖目录先检查；run_root create-only 门在唯一 Popen 前，源码无删除该门的路径。B 在 child 计算前要求 A owner 的 CHILD_SUCCEEDED、exit0、reaped、stage A 与 evidence 路径一致，再核 A COMPLETE/RESULT/manifest、原池和固定 selected actions。

A 无正参考点或原点标签不符时不进入 B。实际已选候选必须全部完成后才选接受者。子进程 alarm、科学验收时间和 owner wait/reap 分开；COMPLETE fsync 明确处于收尾窗口。失败/未知保留原 owner/partial，未设置数值重试。

LOCAL_RESEARCH_ACCEPT 要求实际 deltaJ>0、四组 primary 均值不降、四组混合 CVaR 不降和 ES0 不升；个别 root/状态允许退化是原合同的明确选择。variance/Pr<0 仅报告。只有已曝光的 32 worlds、固定 12 点；不推出一般 NDU、未知 law、新分布泛化、全 box 最优或自动生产 adoption。

## 必须保持的实际边界

本源的实际 executor/profile/路径仍由根节点绑定；原点 exact 标签门、A 完整 machine word 门和风险 cap 是否通过只能由唯一实际运行决定。静态通过不预填这些运行结果，也不要求增加本合同外的新测试或新科学工作。
