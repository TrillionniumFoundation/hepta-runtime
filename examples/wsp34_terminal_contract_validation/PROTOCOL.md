# WSP34：固定终端合同与三种目标的精确证书

## 范围、输入与唯一预算

在固定 WSP30 快照上复核 WSP33 的 73 个跨 law 严格方向冲突，检查其中 28 个无 continuation 状态。逐 law 验证：全部合法动作恰为 {0,4,5}；F(r0)=0；F(r4)+F(r5)=0。F 是保存 binary64 字对应的精确 Fraction，禁止先做浮点和差再转换。

输入固定为 440923 B 的 WSP30 ZIP，SHA256 3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f，以及 WSP33 原 source/run_diagnostic.py、source/PROTOCOL_FROZEN.json、run_v1/RESULTS.json 三份精确字节。WSP33 原源/协议发布在 285714c2c2bdf57abc1a27974ea3bb54a3e51cf5，源与实际结果发布在 50faf73b7555130f05a858add8b44d013e693156。字节数、SHA、预期完整聚合表及新源码身份在新协议 JSON 冻结。

唯一语义扫描按 world 0、world 1 及各自原状态顺序覆盖 1004 个状态。各世界只物化 mask、learned terminal_rewards、independent terminal_rewards，共 6 个 NPZ 数组；H、scores、posterior、action 数组不读取。两图 JSON 用于状态/合法动作身份与终端奖励核对。数组身份、形状和 finite 检查属于输入验证，语义状态枚举只有一次。

先复核 WSP33 全九格标签计数、两个 world 聚合和原首冲突选择。新候选必须满足两 submit 合法、严格符号相反、动作 1/2/3 全不合法，必须得到全部 28 个；不按 gap 或结果选择子集。旧首见证仍有 continuation，只用于重放一致性，不扩充其证明范围。

预算：一次尝试、1004 状态、6 数组、28 候选、60 秒、1 CPU；0 checkpoint、forward、prepare、hidden-feature reconstruction、optimizer、native 调用和参数写入。outer 必须先核新协议/源码 SHA，并对整个科学子进程实施 60 秒硬期限；源内 alarm 与计时不能代替外部硬期限。失败不重提。准备阶段仅 ast.parse，0 科学模块导入、资格样例或状态扫描。

## 三种目标必须分别验证

令正 gap law A 的 dA=a>0，负 gap law B 的 dB=−b<0。三个动作概率为 p0,p4,p5，同一 law-blind 输入使用同一分布。q=p5+p0/2；STOP 与半半 submit 在两 law 下等价。

### 随机 minimax 条件 regret

以知道当前 law 的最佳合法终端动作为基准，RA=a(1−q)，RB=bq。最优值 L=ab/(a+b)>0，于 q*=a/(a+b) 达到。

取 law 权重 λA=b/(a+b)、λB=a/(a+b)。每个纯动作 0/4/5 的 law 加权 regret 都精确为 L；线性性给出所有三动作随机分布的下界。原始见证 p0=0,p4=1−q*,p5=q* 使两 law regret 都为 L。逐状态验证对偶归一化、三个纯动作的下界恒等式，以及原始可行性与上下界相等。

### 确定性 minimax 条件 regret

submit0、submit1、STOP 的最坏 regret 分别为 a、b、max(a,b)/2。因此包含 STOP 的确定性最优值为 min(a,b,max(a,b)/2)，只含两个 submit 的值为 min(a,b)。程序从三个动作的真实 Fraction 奖励形成 regret 表，再与各闭式式子比较，二者不能混写。

### Maximin 期望终端 payoff

两 law 的期望奖励为 a(q−1/2)、−b(q−1/2)。同样的 law 权重使每个纯动作的加权 payoff 精确为 0，给出全部随机分布的 maximin 上界 0；STOP 或半半 submit 给出达到 0 的见证。因此该目标最优值是 0，与 minimax regret 的最优策略目标不同，不能把 q* 直接称为全局 NDU 最优。

## 输出与失败

对每个候选记录合法集、两 law 的零 STOP 和反对称检查。合同失败时保留私有失败记录并完成固定扫描，不改数据、不补扫、不换候选。合同通过时用独立纯 Fraction 模块 terminal_certificate.py 生成并验证上述三个目标的证书。

公开结果只有重放聚合、合同/证书通过计数、固定公式、输入与私有证书文件摘要。具体状态、奖励、q、数值 regret 和逐状态证书只在私有 CERTIFICATES.json。异常保留 PARTIAL_CERTIFICATES.json 与公开 FAILURE.json。

退出 0 仅表示诊断完整记录。阳性结论必须同时满足 all_declared_contracts_verified=true、28 个合法集、56/56 STOP 零检查、56/56 反对称检查和 28 份每类精确证书。否则正常结果为 terminal_contract_failure_observed；输入/计数/运行异常进入 FAILURE。不存在“退出成功即合同通过”的推断。

## 证明边界与准备要求

结论只适用于固定状态、两个保存的 point law、相同 law-blind 动作分布及其全部合法终端动作。它不覆盖全部序列策略，不给出全局 NDU 下界；策略可能改变可达性、访问分布和 law 加权目标。它不证明单 law Belief 无法修、不覆盖未知 law、不代表未舍入 CTMC 真值，也不声称模型质量、交易收益、生产采用或全模型 HIA。

本切片不回写 WSP33 结果，不替换 WSP28/WSP29 旧失败或期望身份。新协议与源码准备完成后交 root 第二静审并发布 Git，再授权唯一实际扫描。不得先扫描再封存。
