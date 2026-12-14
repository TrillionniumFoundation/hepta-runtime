# WSP33：一次冻结跨 law 终端方向诊断的实际观测

## 结果与身份

本轮唯一扫描在已发布准备提交 `285714c2c2bdf57abc1a27974ea3bb54a3e51cf5` 之后执行。固定协议 SHA256 为 `0df45dce003740674758eb970af6cd3a3f827248dd7077c963ac3b0da6a10454`；输入是 WSP30 的 440923 字节原始完整快照 ZIP，SHA256 `3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f`。准备源、协议、封存单、launcher 与完整 ZIP 在执行前逐一核对；原 WSP28/WSP29 结果和期望身份均未改写。

| 固定顺序分组 | 状态数 | 两个 submit 均合法 | 两 law 严格方向冲突 | 冲突且可 continuation | 冲突且无 continuation |
|---|---:|---:|---:|---:|---:|
| world 0 | 459 | 459 | 26 | 14 | 12 |
| world 1 | 545 | 545 | 47 | 31 | 16 |
| 总计 | 1004 | 1004 | 73 | 45 | 28 |

[RESULTS.json](evidence/run/RESULTS.json) 保存完整的九格标签计数、输入身份和预算。两 law 在这 1004 状态都没有零 gap tie。按预先固定顺序选出的首个冲突是 world 0 / state 20 / global state 20：learned 标签 +1、independent 标签 −1，该状态仍允许 continuation。选择不依赖 gap 大小或最终结果；公开保留索引、标签与 context hash，原始状态和奖励见证保存在私有位置。

## 实际证明的范围

对于同一不含 law 身份的输入，两 law 要求相反的严格 submit 排序。若共享任意有限维表示 h，两行规范化约束为 h·β ≥ t 与 −h·β ≥ t；用精确对偶权重 1/2、1/2 相加得到 t ≤ 0，β=0,t=0 给出可达下界。因此这两行的规范化最优 margin 精确为零；即使 β 不受界也不存在严格正 margin。

这一证明定位的是跨 law 的相反 target，不是同 law 内的隐藏特征别名。它不证明单 law Belief 无法修，也不否定继续观测、STOP 或共享 NDU 折中策略的价值。模型质量/收益提升、未知 law 覆盖、完整策略最优性、自动权重编辑和生产采用均没有在本次诊断中得到证明。

首见证另有一次纯 Fraction 派生：对正 gap a 和负 gap −b，限制为两个 submit 的随机策略 q，最坏条件 regret 为 max(a(1−q), bq)，最小值 ab/(a+b)>0，于 q=a/(a+b) 达到。[公开派生收据](evidence/CONDITIONAL_REGRET_RECEIPT.json) 固定首次见证与本轮结果 SHA，记录精确等式/正性已核验；奖励大小、具体概率和数值下界保留在私有派生文件。该派生只读取已选中的一个见证，不重新扫描状态。

## 执行账与保全

[唯一尝试收据](evidence/transport/EXECUTION_RECEIPT.json) 记录 science_attempts=1、CPU affinity=[0]、exit_code=0、timeout=false。子进程 wall 为 0.217576775 秒，user CPU 0.086089 秒，system CPU 0.021522 秒；诊断函数内计时为 0.046545281 秒。固定上限为 60 秒，未通过人为等待制造长实验。

实际读取 1004 状态，物化两个 mask 与四个 terminal reward 数组，共 6 个数组；核对 6024 次图与 binary64 存储词转换后 Fraction 奖励的一致性。H 数组物化、checkpoint 加载、模型 forward、prepare、LP/QP、native 调用、参数写入均为 0。奖励语义是保存的 binary64 期望值对应的精确有理数，不能替换成未舍入的 CTMC 真值。

完整私有证据 ZIP 17049 字节，SHA256 `d6abd9d2bec03edc9b7a76965a658cf1629e42ff4f13a13e0b88028bed4710d3`，包含私有首见证，不能作为公开发布包。公开包采用显式文件白名单，仅包含结果、收据、运行 manifest、源与本说明。结果 SHA256：`94b25487e777a90d688731c629fba0adc48e7c2dc6553c2572e1d6fd40cc23f0`；没有重跑、覆盖旧结果或用新执行替代旧失败。
