# 原 32 世界的单次精确 head-free oracle 上界

这是独立 source_v1，尚未运行。准备期只读源码和已缓存的公开身份/计数；0 实际图数组读取、0 DP、0模型/H、0 solver/native、0 H/provider、0构建、0 ref 更新。原 66-call、cached-PDI、固定 LP/PG 与 fixed-single-LP 源均未改。

## 实际将做什么

固定原 iid_00..15/ood_00..15 的 learned、independent 两条 law，逐世界处理，每条 law 只调用一次逆序精确 Bellman DP，共64。DP覆盖全部原状态和合法动作。它允许按完整源状态和已知 law 选择动作，去掉共同 ObservableView/共同 Q147 等限制，产生评价上界。其 law 身份和 oracle action 不能作为部署策略输入。

公开64个 root的精确有理值、每条 upper−A、upper−既有标签参考值、四组均值及等权64根均值。完整 oracle V、oracle动作见证、所有 Bellman不等式残差存 private。动作是证明松弛最优值的见证，不会被包装成可执行权重或待采用模型候选。

原 A 是实际权重下界的来源，前提是编辑类包含原 A 且沿原已验证的缓存动作语义。已有单 C 标签仅作另列的参考值；未实现 Q147/F64 前不能提高实际权重下界。定理与边界见 THEOREM.zh-CN.md。

## 输入缩减与身份

读取原6个全局public、32个world public、32个INPUTS和64个VALUES，总134个payload、32,227,834 B，其中private96成员。原26,181,794 B ZIP另做一次整包SHA；检查恰192个regular成员，选择96个逐件CRC/SHA，不完整解包。32个FORWARD及64个RISK不读取。原232角色manifest和原parent A/public/source/profile/schedule绑定沿用既有身份。

A动作从两个VALUES读取，要求逐字相同且匹配原public full-forward action-word SHA；原模型实际执行来源沿原完整证据链，代码没有重新解码 score、重核 F64 first-tie 或抽取H。A所有 V/d 字符串均与原向量摘要交叉核验，然后检查全状态 Bellman残差、流残差和终端质量。

额外读取已有 WITNESS 3,810 B 与 PLAN 43,261 B，两件全SHA固定；只复核原 iid_00/245 REPAIR3→WAIT1 计划与对应两条旧见证，不重选类别或动作。全体消费视图和目标标签检查用于确保同一份既有下界参考，不能作为新的模型收益结果。

## 精确目标与范围检查

raw law必须恰有edges/terminal_rewards/posterior/probability_sum_error_max四键。每条合法继续行保留原顺序、重复边与零概率边，逐边概率/fee为存储binary64的精确Fraction，概率以整行精确和归一化。费用按原P折叠；不删eta、不再次扣charges。STOP0、两个submit为零边原奖励。负值保留，无clamp、量化或新缩放。

所有合法动作与所有原状态均检查，包含A不可达节点。所有后继须索引更大且tick恰+1；此处无模型输入状态增广、无新图、无新schedule。若出现不合条件、超预算、缺输入或任何残差失败，则整次结果为INCOMPLETE，不换法则/参数/阈值重算。

## 预定算术成本

以下操作数来自已冻结原public结构计数，运行时逐项核实；它们不是本包已执行的结果。

| 操作 | 固定次数/上限 |
|---|---:|
| 原状态 | 15,066 |
| law-state | 30,132 |
| 原合法动作行 | 113,374 |
| 原继续行 | 22,978 |
| 原边归一化与折叠fee乘积 | 各32,486 |
| 新oracle逆序DP | 64 |
| DP状态更新 | 30,132 |
| DP动作行求值 | 113,374 |
| DP边乘积 | 32,486 |
| 完成向量上的非递推证书行检查 | 30,132 |
| Bellman不等式检查 | 113,374 |
| 证书检查的额外边乘积 | 32,486 |
| A Bellman/flow残差检查 | 各30,132 |
| A被选边值乘积/flow累加 | 各≤32,486 |
| 原单类标签优势检查 | 2，额外边乘积≤128 |

证书检查只代入已完成向量，不再解一次DP；也不冒充由另一实现重新复现。solver_calls=0专指无LP/QP/MILP求解器；64次Bellman优化已经显式记账，绝不称整个程序“没有优化”或“只有metadata”。

## 运行与持久化

复用原 audit_common.py、audit_view.py 的完整字节，新增oracle_common提供单独计数/输出预算，不调用旧observable审计的fresh_counts或旧零DP门。原source不改。只需已选冻结profile的现有CPython stdlib（3.13.18或3.12.16）；实际provider、context、CPU和Python ELF SHA由ACTUAL_BINDING明确填入。runtime identity区分真实HeptaCompute镜像digest与root观察runtime manifest，不宣称原BLAS或H同一性。

预算1CPU、1GiB、CPU60s、科学验收80s、内层alarm90s、外部hard120s。80s是90s内预算的明确科学截止，预留10s收尾；没有把root的inner90扩成105。每个DP前持久写intent，回传计数分别记录。固定新目录exclusive mkdir，文件create-only+fsync；payload≤32MiB、公开≤1.5MiB、单文件≤16MiB、压缩前JSON≤64MiB，外部日志/收据另预留1MiB。

完整结果只在全部134数据文件、64DP、全体证书和全部计数通过后产生。失败保留partial和原intent，UNKNOWN不改key重试。早期失败或磁盘拒写可能没有FAILURE文件；外部owner必须保留请求/退出/超时收据。COMPLETE不覆盖外部非零退出或硬超时。此source交付未执行AST、toy或任何真实算术任务。

本评估器是 host Python/Fraction 源，不是 HIA；不新增endpoint/服务注册/生产采用指针。Colab3.13.18来自既有已收集并释放的metadata probe，不能当活跃租约或新oracle已执行证明。actual binding必须核该实际Python ELF；原NUMERIC_PROFILE仅是输入来源，不能声称与此新host/BLAS相同。


### 首次派发前的显式环境选择

协议允许两个已经观察到的精确ELF：Colab CPython3.13.18（6536120B / dc9c6efb…）或root local CPython3.12.16（13363368B / ffa91f4f…）。ACTUAL_BINDING必须唯一选择profile、provider与实际绝对路径，并通过该profile的完整版本/字节/SHA门。Colab要求已观察的/usr/bin/python3.13；local实际路径由root绑定，但必须匹配正在执行的同一解释器和冻结ELF身份。两个分支共享全部数据、算法与预算。

云优先是派发前的所有者路由选择，不是科学失败后fallback。首次科学开始或状态UNKNOWN后不允许换profile/新key再执行；32世界原目标、64DP总预算不因此增加。profile标签本身不证明provider，必须和外部owner实际请求/执行回执交叉绑定。
