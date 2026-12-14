# WSP34：完整终端动作合同的实际验证

## 结果

事前冻结协议并经根审阅、Git 发布后，WSP34 只执行一次。它按原顺序重放全部 1004 个状态，复核 WSP33 的 73 个相反严格 submit 标签，其中 28 个状态没有合法 continuation。28 个状态的合法动作都恰为 {STOP(0), submit0(4), submit1(5)}，两种 law 下的零 STOP 与 submit 反对称收益合同全部通过。

| 项目 | 实际结果 |
| --- | ---: |
| 状态扫描 / NPZ 数组物化 | 1004 / 6 |
| 相反标签 / 有 continuation / 无 continuation | 73 / 45 / 28 |
| 合法动作集恰为 {0,4,5} | 28/28 |
| 逐 law 的 STOP 收益为零 | 56/56 |
| 逐 law 的两个 submit 收益互为相反数 | 56/56 |
| graph 与 snapshot 合法终端收益逐存储词对照 | 6024/6024 |
| 随机 minimax regret 证书 | 28/28 |
| 确定性三动作 minimax regret 证书 | 28/28 |
| maximin 终端期望收益证书 | 28/28 |
| checkpoint / forward / solver / native / 参数写入 | 各 0 |

两个 world 分别有 459/545 个状态、26/47 个冲突、12/16 个无 continuation 冲突。原首见证与聚合计数一致。两种 law 都有 1004 个严格标签，0 tie、0 排除。来源：evidence/run/RESULTS.json。

## 三种目标

固定一个已核对状态。将 law 定向为 A/B，使 submit1 减 submit0 的收益差为 a>0 和 -b<0。反对称合同给出 A 的 submit 收益 (-a/2,a/2)，B 为 (b/2,-b/2)，STOP 均为零。

任意相同的 law-blind 随机动作分布 p=(p0,p4,p5) 可用 q=p5+p0/2 表示其收益。因此 STOP 在期望收益意义上等价于各半两个 submit。

1. **随机 minimax 条件 regret：** 两个 regret 为 a(1-q)、bq，最优值 L=ab/(a+b)，由 q*=a/(a+b) 达到。取 λA=b/(a+b)、λB=a/(a+b)，每个合法纯动作的加权 regret 都恰为 L，故任何混合策略最大 regret 至少为 L；p0=0、p5=q* 的 primal 使两个 regret 都等于 L。
2. **确定性 minimax 条件 regret：** submit0、submit1、STOP 的最坏 regret 为 a、b、max(a,b)/2，最优值是 min(a,b,max(a,b)/2)。两个 submit 的 min(a,b) 不能直接沿用。
3. **Maximin 终端期望收益：** 两个收益为 a(q-1/2)、-b(q-1/2)。同一 λ 对所有纯动作的加权收益为零，给出全混合策略上界零；STOP 或半半 submit 达到零。

冻结验证器对全部 28 个状态生成并核对了这些精确有理数证书，没有调用数值优化器。随机 regret 最优 q 与 maximin payoff 最优 q 一般不同；这里也没有把每个状态的概率见证实现为模型权重。

## 对权重规划的意义与边界

同一固定输入若必须共用一个 law-blind 动作分布，任意权重修改都无法同时达到两个冲突 law 的终端 oracle 收益。该结论不说明单 law 的 Belief 不可修复，也不说明单 law readout 容量不足。规划器首先需要区分 law 加权期望、最坏 law 收益与最坏 oracle regret，目标不同可能要求不同编辑。

28 个状态分别可达的最优动作分布，不自动构成同一个有限参数模型可同时实现的权重候选。仍需跨状态表示约束、共享权重、完整 forward 与实际价值验收。

逐态最坏 law 与固定同一 law 下的全局总收益最坏值也不能互换。即使只含终端状态，逐态 minimax 最优不自动是全局 minimax 最优；在完整系统中还存在 continuation、访问概率变化和状态规避。不能把这些点态 regret 直接相加成全局 NDU 下界。

证明仅针对保存的 binary64 期望收益经 Fraction 精确提升后的数值、固定状态、两种 point law、相同 law-blind 动作分布，以及已核对的全部三个合法终端动作。不覆盖未舍入 CTMC 真值、未知 law、额外历史信息、完整策略、新 holdout、模型质量提升或生产采用。

## 执行身份与证据

源码发布 commit：6490578d74392ec80276b3a54cc3cb0b3a405a48。
冻结协议 SHA256：39b0d106f1d36457239766304c1844500b9d62ff923377a89d36f81462e07d09。
唯一 H job：1a27519e25d-10ced-19b51，authoritative succeeded / exit 0，无超时、自动重试。
固定预算 60 秒、CPU 0；诊断函数墙钟 0.052075578 秒，运输回执墙钟 0.272705245 秒。

RESULTS.json 为 4882 bytes，SHA256 fe763bf63b85db9fcb6adbb07d0c54e05083bde09a4375d142d7d1c584db9518。
完整私有 ZIP 为 13009 bytes，SHA256 cf034e2b774a80e5655c8ee1691265e0419e40fe90e527e908f9549a83776de9。
私有精确证书 JSON 为 185961 bytes，SHA256 d77f509908a73c5cad3062bcd447f19d2b04a5f3b6f9f2414d869813c52f1c96。

后续归档复核只处理保留证据：10 个 ZIP 成员均与原保留文件逐字一致，9 个清单成员的大小和 SHA256 一致，协议/commit/完成标记/计数/范围标记共 15 项检查全部通过。此复核没有重新扫描原始数组或二次重算私有证书。原 WSP33 结果与 WSP28/WSP29 期望身份未改。

公开包仅含统计、公式、哈希、单次回执与归档核对源码/结果。精确状态、收益、策略概率和完整私有 ZIP 保留在原 attempt，供授权独立审计。
