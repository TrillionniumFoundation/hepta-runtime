# fit53 可观测历史、Belief 与跨 law 冲突：理论及源码核查

## 1. 已闭合的诊断边界

**把已有历史重新编码，不能解除原 73 个跨 law 严格终端方向冲突。** WSP33 的两行并不是两个不同隐藏历史恰好被神经网络压成同一个向量；它们共享完整的 policy-facing public、state 和 mask，而被两个不同的条件 law 要求输出相反的 submit 排序。任何只读这些相同输入、使用相同预先声明模型与先验的历史编码器或 Belief 算法，对两行仍然输出同一个值。这个结论不需要再训练、扫描图或调用 LP。[S1]

这不等价于“历史没有用”。历史增广可以暴露同一 law 内被压缩掉的可观测信息；联合 Belief 可以实现一个声明过先验的未知 law 决策问题；未来观测可以改变后续状态的最优动作。但这些问题都必须和原来要求同一输入同时符合两个 oracle 的严格标签分开。已有 WSP35 在相同隐藏表示上实现了 independent law 的全部 1004 个严格仿射方向，因而现有证据也不能支持“该表示连单 law 的终端方向都装不下”。该容量证书不保证 Belief 校准、Continuation Q、NDU 或轨迹收益。[S2]

| 已有记录 | 可支持的结论 | 不能由此推出 |
| --- | --- | --- |
| WSP33：1004 状态，73 对严格方向相反 | 原共同可观测输入上的共同严格终端标签不可同时实现 | 73 个同 law 表示别名 |
| 73 中 45 个尚有 continuation | 可以定义额外的未来观测/等待策略问题 | 45 个必能被未来观测修复或提高收益 |
| 73 中 28 个没有 continuation | 当前决策不能再取未来读数 | 其他目标的共同策略也不存在 |
| WSP35：独立 law 的 1004/1004 精确正 margin | 冻结有限表示足以实现这一组单 law 符号 | 实际序列化整模型、概率校准或 NDU 已通过 |
| 原 First-Passage 研究的相同物理坐标/不同历史模式 | 仅物理投影不能普遍恢复路径事件 | 当前 joint endpoint 任务已经丢失所需历史 |

28 个无 continuation 状态位于 deadline=6，是由既有数量与 legal 源码得到的逻辑推论：非终止状态 tick<6 时 WAIT 恒合法，而这些行的两个 submit 均合法。这里没有重新扫描这 28 行。[S1,S4]

本轮新工作只有源码阅读、10 项已有 SHA 比对，以及读取原来已经选定的 3269 字节 FIRST_CONFLICT.json。未读取新的模型、数据分片或留出集；未解码图或 NPZ，未运行 forward、solver、训练、指数函数、原生程序或 H process_start。完整读账见 SOURCE_INPUT_REVIEW.json。

## 2. 当前实际编码链

WSP30 的 prepare_world 通过 ActualPolicy 加载冻结 joint_deploy.NumpyPolicy 和 joint_task.public_features；历史源绑定到 hepta-private-ci 提交 5669aa349fde9eb0b6692dbfaa55a1b9897f6e69。这里描述的是该已冻结 fit53 研究快照，不能冒充 pocket4 当前生产进程的最新实现。[S3–S6]

对于 fit53 的表驱动解析分支：

1. 由公开 prior_distance 构造 33 状态初始质量。
2. 对每个已经过去的 tick，按公开 duration、drive 乘已存 transition table。
3. 从 state.history 查找该完成时刻的观测；成功完成后乘 emission，再归一化。
4. 形成 43 个公共特征、33 个质量坐标和 9 个预测 bank 坐标，合计 85 维。
5. hidden48 = tanh(W1 x85 + b1)，四个仿射 head 给三个 continuation score 与一个 sigmoid Belief。返回的六个 Q 分量为 STOP=0、三个 continuation、1−2p 和 2p−1。[S3]

因此，解析分支**已经读取全部成功完成的二进制观测历史**，不是只读取 last_symbol。history 是按 observation_tick 而不是 source_tick 使用的。仅加入一个“过去有观测”位或重放相同历史，并没有为上述 73 对输入添加新信息。

同一 NumpyPolicy 文件也有 GRU 分支；该分支使用每 tick 的 observation-present、符号、reliability 事件。这里的 33 状态表推进结论专指所绑定的解析 fit53 路径，不能无条件推广到 GRU 或其他 checkpoint family。

joint_task.history_features 已定义 12 维直接历史编码：六个完成 tick 的 −1/0/+1 符号和六个 reliability 编码，但它没有被当前 85 维输入直接拼接。由于本固定 schema 中 reliability 由公开的完成 tick 唯一给定，六个 −1/0/+1 坐标已经无损记录成功二进制读数的“有无与值”；其余六个 reliability 坐标在给定 public 下冗余。保留完整 source/due/reliability 原记录仍有审计价值。[S4]

现存 public36 已含 tick、预算、elapsed、charges、decoder broken、pending 与剩余延迟、last symbol/reliability、费用与失败概率、六步观测日程；joint 再加六个 drive 与 prior_distance。world id、packet 文件名与摘要不是神经特征。新接口也不把它们变成识别 law 的捷径。[S4,S5]

## 3. 观测语义与三个不同的 reset

### 3.1 当前 schema 实际观测了什么

READ 在 source_tick 请求，due_tick=source_tick+read_delay[source_tick] 完成。Owner 只有到了 due 边界才打开该时刻的 packet，并核对摘要、解码二进制结果。成功后 history 写入 source_tick、observation_tick、observation、reliability；reliability 来自 due_tick−1 对应公开时段。失败只改变 decoder 的 broken 状态，不能作为一次成功的二进制观测。[S4]

本轮读取的原 FIRST_CONFLICT 只有上述 state/history 字段，没有物理 barrier、hit、reset 或 hidden path 字段。它来自枚举图，public 日程使用占位 packet 元数据；这不是一条已经实际采集的内容/传感器轨迹。完整图中的 states、raw_edges 与 normalized_point_graph 同样是枚举的条件分支，不是 Owner 实际执行轨迹。[S1,S6,S7]

### 3.2 三个 reset 不可互换

- **REPAIR 动作**：当前 successor 只恢复 decoder availability、收取费用并推进时间。不重置物理 CTMC，不清除成功历史，也不重设 episode prior。
- **物理 renewal/reset**：IndependentLaw 的 lower/upper reference 状态以 recovery_rate 回到内部位置分布。这是隐状态动力学的一部分，当前 Owner 没有把它报告为可观测事件。
- **任务历史或计时原点重置**：例如“本 episode 曾否越过上界”与“最近一次已观察 reset 后曾否越过上界”是不同查询。物理位置返回中心不自动清空 episode 历史。[S4,S8,FP]

原 First-Passage 研究还专门添加过“进入诊断阈值后瞬时回中心”的新模型。该诊断与 checkpoint 原 reference recovery 不同，不能把其人工可标记事件当作真实系统已经提供的 reset telemetry。[FP]

## 4. 可观测增广的必要充分条件

令有限审计中的每条记录 i 具有可观测历史 h_i、增广 z_i=f(h_i)，以及目标允许动作集 A_i。存在某个确定性读出 g 满足所有 g(z_i)∈A_i，当且仅当

$$
\forall z,\qquad \bigcap_{i:z_i=z} A_i\ne\varnothing .
$$

必要性由同一 z 只能输出一个动作得到；充分性是在每个有限 fiber 中选交集中的一个动作。它是任意读出的信息可实现性条件，**不保证仿射可分、有限权重盒、机器舍入安全或优良 NDU**。

在严格二元方向中，A_i 是单元素集合，所以一个 fiber 内标签必须全部一致。原 73 对共享 h；对任何 law-blind 确定性 f，两个 z 仍相等，而两个允许集合不相交。即便给 f 一个无限精度 recurrent state 或把整个既有历史原封不动附上，矛盾仍在。

这里允许 f 使用事前固定的假设库、先验及公开日程。禁止按本行采用哪个 oracle 进行评估来改变 f；把 learned/independent 标签、truth_raw、evaluator-only deadline label 或文件来源偷偷附到输入上，只是在改变信息合同。一个已独立授权、预注册且现实可获得的模型库可以用于 Bayesian inference，但“参考代码里能读到 oracle 参数”本身不是这种授权。[S4,S9]

### 4.1 统计版边界

固定合法的 law-blind 观测策略，设两 law 下可观测历史密度为 p_0(h),p_1(h)，先验为 π_0,π_1。若两 law 在某个共同可达 h 上要求相反 submit，且其各自错选的条件 regret gap 为 a(h)>0、b(h)>0，则任意只按 h 选择 submit 的随机策略的先验加权 regret 至少为

$$
\int_{\mathcal C}\min\{\pi_0 p_0(h)a(h),\ \pi_1 p_1(h)b(h)\}\,d\nu(h).
$$

证明为逐 h 对选择 submit 的概率做线性最小化，再积分。若只讨论一个已知共同 h 的最坏两 law 条件 regret，最优随机化下界为 ab/(a+b)>0；WSP33 已对原首见证做过该精确有理推导，本轮没有重算。[S1]

要同时实现零逐 law oracle regret，目标动作集合必须在观测分布的共同支持上相交。完全识别 law、即观测分布可分离，是一个足够条件；它不是必要条件，因为不同 law 也可能要求同一个动作。只改可观测统计量的坐标表示，不能改变共同支持。

### 4.2 对当前有限读数的限制

冻结 IndependentLaw.emission 要求严格正的 2×2 confusion，因此每个隐状态下两个 decoded symbols 都有正概率。任何归一化隐藏质量都不能把其中一个 decoded symbol 变成不可能。若两个声明 law 都满足这一 positivity 条件、共用公开且与 law 无关的 decoder failure 机制，则每一个合法有限二进制读数序列在两 law 下具有相同的可能性支持；只读三次并不能保证确定识别 law。此处是条件性定理，必须验证实际假设库的 emission 与 failure 合同，不能从浮点 0 自动推断物理不可能。[S8,S4]

更多观测可能使 posterior odds 极端、减少平均 regret，或使后续状态的目标一致。它不保证消除原逐行、逐 law、零误差要求；对原 28 个截止状态更没有未来读数动作。

## 5. 合法 Belief 增广

### 5.1 单个已知 law

在已声明 Markov law、二进制观测模型与当前固定 endpoint 任务下，对隐藏 X_t 的条件分布，加上公开 tick、预算、pending、decoder 状态等控制变量，是未来预测与规划的充分状态。当前解析编码器已经按这一思路使用全部成功读数；误差可以来自 transition/emission 校准、有限表示压缩、head 或控制目标，不能仅由跨 law 反向标签定位为“少了一段历史”。[S3,S4]

### 5.2 未知但 episode 内固定的 law

若事前可用的有限假设库为 L∈{0,1}，应维护联合质量

$$
b_t(\ell,x)=\Pr(L=\ell,X_t=x\mid h_t),
$$

而不是把每个 law 的条件分布算完以后丢掉各自观测似然。每步先预测

$$
\bar b_{t+1}(\ell,x')=\sum_x b_t(\ell,x)K_{\ell,t}(x,x'),
$$

成功完成观测 y 后更新

$$
b_{t+1}(\ell,x')
=\frac{\bar b_{t+1}(\ell,x')E_{\ell,t+1}(y\mid x')}
{\sum_{j,u}\bar b_{t+1}(j,u)E_{j,t+1}(y\mid u)} .
$$

没有成功读数且失败机制确实与 L、X 无关时只做预测；若失败机制有信息，必须按其观测 likelihood 更新，不能套用这个简化。

等价实现是两个 33 状态条件分布 p_ell、一个 law 权重 w，以及每次归一化常数 Z_ell：w'_ell∝w_ell Z_ell。原代码只保留单个 mass 的归一化结果，归一化常数不作为跨 law evidence 保留。联合两 law 模型有 66 个非负坐标、65 个自由度；参数更少的近似压缩需要另证充分性，不能宣称任意一个 scalar Belief 足够。

联合 Belief 对同一 h 仍给出同一个输出。它改变的是合理的未知 law 决策目标，不会神奇地同时返回两个互相冲突的条件 oracle 标签。也不得使用 evaluator 选中的真实 L 来初始化 w。

### 5.3 为什么一个终端概率不足以处理 Continuation Q

混合终端概率可能足以计算当前两个 submit 的期望收益，却不足以表示信息价值。不同联合 Belief 可以具有相同当前终端概率，但对未来读数的预测、读数后的 posterior 分裂、费用和可用动作不同。正确的未知 law Q 应在同一联合 Belief 的更新上做动态规划：

$$
Q(a,b)=r(a,b)+\sum_o P(o\mid a,b)\,V(T(b,a,o)).
$$

一般不能以“按 w 加权各已知 law 的最优 Q”替代，因为后者允许每个分量在未来使用自己已经知道的 L。NDU 的全局验收也应绑定一个明确的 Bayes、robust 或多 law 质量目标；把彼此不相容的 oracle 逐行标签当作都可实现的硬门，不是权重优化器能修复的目标定义。

## 6. First-Passage 与 Reset 所需的状态

对原 endpoint sign(X_6) 查询，p 与 1−p 是互斥且穷尽的两类概率；当前两 submit 的互补结构在其合同下正确。若改问两个 threshold 的 ever-hit，则

$$
H_L+H_U=1-S+B,
$$

其中 S 为截至 horizon 还未首次命中的质量，B 为两侧都命中的质量。若问先命中哪一侧，则 F_L+F_U+S=1。不能把 endpoint 的互补 head 不加修改地解释成两个可能重叠的 ever-hit 通道。[FP]

若 barrier 事件全部可观察，两个 ever-hit flag 可确定四种历史模式；若只问 first side，需要 none/L/U 三种；若同时要 first side 与 ever-hit，需要 none、L-only、U-only、L-then-U、U-then-L 五种。模式更新只允许消费已经认证并且按时到达的事件。

若事件是 latent，不能创建一个声称已经知道其真实值的 flag。应维护联合 posterior b_t(L,X_t,M_t)。两 law、33 物理状态、五种路径模式的直接表示为 330 坐标，或针对查询证明过的等价压缩。推进需要带事件标记的转移核；仅有物理 endpoint transition matrix 通常不能恢复窗口内发生的 hit、先后次序或 reset 次数。一个在物理状态上表现为自环的 marked reset，甚至可能不出现在普通 CTMC 的 off-diagonal generator 中。

至少要区分三种观测状态：事件未提供、该覆盖窗口内确认没有事件、已观察到事件。当前 schema 只能诚实给出第一种。把 UNAVAILABLE 编码成“reset=False”会凭空排除真实发生过但没被观察的事件。

反例：一个过程曾命中下界后回到中心，另一个从未命中但同样位于中心。当前物理点相同、过去事件不同；任何仅依赖物理点的读出无法恢复两条路径的个体历史。若 sensor 实际观察了 hit，保留该 observation 可以解除这类信息丢失；若 sensor 没观察，则只能估计条件概率。原 First-Passage 数值研究支持这类物理投影反例，不证明当前二进制 endpoint 模型的 head 已经承担了该路径查询。[FP]

## 7. 最小可实施变更与尚缺数据

本包提供 observation_contract.py，作为未安装、未执行的只读接口草案。它检查固定 public/state 结构、完成时间、预算、pending、完整成功 history 与 last-symbol cache，输出：

- 六个按 due tick 编排的 −1/0/+1 观测坐标；
- presence/positive 两个整数 mask 和完整成功记录；
- 原公开日程与控制状态；
- physical reset 与 barrier telemetry 明确为 UNAVAILABLE；
- 对已完成 Owner receipt 的因果一致性审计。

它不打开 packet，不调 Owner.step，不调用 oracle，不推断 law ID，不读取 evaluator target，不写原状态或模型参数。它不是密码学认证器；原始 receipt 的可信来源与不可变文件身份必须由外层提供。静态错误路径和原生接入设计见 INTEGRATION_DESIGN.md。

这个接口可先放在 Owner 已完成 step 的回执旁或 represent 前作为旁路审计。当前模型调用保持原来的 85→48 路径；没有把新坐标拼进 W1。即使给 W1 零填充新列，也可能改变 BLAS 归约次序，不能未经验证声称位级兼容。任何启用新 head、联合 Belief 或事件模式的更改都需要独立版本、输入合同与实际质量门。

尚缺且本轮没有补造的数据包括：

1. 原 73 冲突的逐条私有见证清单；已有公开聚合与原首见证，但本轮没有扫描全部图。
2. 真实 Owner receipts/packet 解码轨迹及来源校验；枚举图不能代替真实内容观测。
3. 可观察物理 barrier/reset 的 sensor、事件时间、覆盖窗口、漏报/延迟合同；当前 schema 没有这些字段。
4. 正式可供 policy 使用的多 law 假设库、先验、TRAIN 校准依据和模型失配目标。oracle truth_raw 不自动变成可用观测。
5. pocket4 当前训练/生产 checkpoint 与此冻结 feature 链的身份等价性；本轮没有对此做新主机检查。
6. 新表征在未暴露数据、NDU 与轨迹收益上的效果。现有 fit53 与旧图都是已暴露研究材料。

PROPOSED_GRAPH_AUDIT.json 只提出一次读取两份已存 GRAPH gzip 的有限审计：核观察合同、逐条保留 73 对原输入相等证据，并在条件满足时做一次支持集上的有限 backward reachability。最多 1004 个状态、1 CPU、512 MiB、60 秒，磁盘至少 256 MiB；不读 NPZ/checkpoint，不重算模型、CTMC 指数或 oracle，不训练、编辑或读取新测试集。该协议尚无数值执行授权，也没有实现一个额外调度/上传系统。

这个后续图审计最多回答“已有 continuation 分支能否保证在某个后续状态遇到两 law 共同认可的终端方向”，不把 WAIT/READ 改变后的任务倒算成原即时 73 标签已修复。STOP 不进入这一命题，否则可以用停止逃避终端方向要求；NDU 和费用收益必须另行评价。

## 8. 来源与身份

所有源的 blob、SHA256 和读取范围见 SOURCE_CATALOG.json。下列链接指向既有源或不可变 Git 对象；本包没有改写原证据。

- [S1] WSP33 原结果及首见证身份：[RESULTS](https://github.com/TrillionniumFoundation/hepta-runtime/blob/50faf73b7555130f05a858add8b44d013e693156/examples/wsp33_cross_law_terminal_obstruction/evidence/run/RESULTS.json)。
- [S2] WSP35 原实际报告：[不可变结果 blob](https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/7ba19a5093ab687fb1265cd0abb57c1cfd74d638)；本包引用其既有证书，未重跑。
- [S3] [joint_deploy.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_deploy.py)。
- [S4] [joint_task.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_task.py)。
- [S5] [legacy_task.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/legacy_task.py)。
- [S6] [planning.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/planning.py) 与 [actual prepare_world blob](https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/3f20149de062b5d9f8ada6bd9baf3a7c34a98ee5)。
- [S7] [WSP30 原图保存源码](https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/22617c1eefbe9a1e1df15fac49ce54503f53ce54)。
- [S8] [joint_law.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/joint_law.py)。
- [S9] [run_head_edit.py](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/5669aa349fde9eb0b6692dbfaa55a1b9897f6e69/tools/hcsn/wsp_native_value_20261105/value_edit/vendor/frozen_joint/run_head_edit.py)。
- [FP] [原 First-Passage 数学构造](https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/5d04bbce1dc3476ec1a560b6f6a6f534b2821323)，[原冻结协议](https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/git/blobs/b62ace75c695f20c41fd9a8de3e96fe8c37cb6c4)。

公开文字只保留已有公开计数、源码身份与字段 schema；原私有 history 值、reward gap、packet 内容和完整图不在本包公开。
