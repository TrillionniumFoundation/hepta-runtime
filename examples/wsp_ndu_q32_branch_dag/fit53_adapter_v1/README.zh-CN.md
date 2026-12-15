# fit53 保留图到 HIA Q32 branching DAG：固定 20-call 适配器

## 当前交付状态

本目录提供实际适配器源码、固定输入身份、协议草稿和一次执行请求模板。这里没有执行适配器，没有解码任何新的 GRAPH/VALUES 私有数据，没有运行新 native、模型、参考 DP、优化器或旧资格。编译器与实际 native build 由 root 独立完成；此适配器必须先绑定原固定 78-call 资格的实际 RESULT/COMPLETE，才能将协议置为可执行状态。

协议草稿在入口即拒绝。填入真实资格收据后，应由 root 审阅、发布、精确读回，并独立授权一次请求；不能把源码审核或 build 成功称为 retained-graph 实验成功。

## 固定工作量

使用已经保留且整 ZIP 身份固定的三份归档：WSP30 当前 snapshot、WSP32 原 Q26 完整前向缓存、四臂 v4 实际证据。仅解码两份 GRAPH、四份 VALUES 和 22 份小 JSON 元数据；不解码 checkpoint、H、scores、NPZ。完整归档做字节哈希，不等于读取内部数组。

四组为 IID 459 状态 / OOD 545 状态分别在 learned / independent 固定 law 下的图。每组依次计算 A、Q26、B35、Q26_B35、RELAXED_MAX，共 20 次原生 DAG 求值，返回 10,040 个状态值。四个固定旧策略的 8,032 个返回区间与历史精确规范化值比较。所谓“0 新 DP”仅指没有 Python/Fraction/F64 参考 DP、占据 DP或图再生成；本次明记 **20 次 native DAG passes**。

所有原始状态、合法动作行、零权边、重复边及原序均保留。固定策略只改变合法 mask，不能以候选占据过滤受保护状态。每个世界的四份旧策略必须在两个 law 下使用相同动作数组；law 只改变环境图，不进入策略。RELAXED_MAX 允许各 law 独立最优，仅是共同权重优化的上界，不是可部署共同策略。

固定预算为一次请求、一个 scientific child、1 CPU affinity、每进程 256 MiB 地址空间、60 秒 CPU/合作接收界、外层 H 90 秒。256 MiB 空闲空间准入不下调，保留输出总预算 8 MiB。失败或超时不换 scale、图、样本、候选或预算。

## 源码职责

| 文件 | 职责 |
|---|---|
| common.py | 有界字节、Fraction 标量、唯一输出目录、fsync 日志与计数 |
| authority.py | 核对原 14 源、4 support、BUILD_BINDING/native image 和实际 78-call 资格，随后只导入已绑定 API/contract |
| retained.py | 精确归档成员集合、选择性解码、历史完成链、图/状态/动作/值身份和完整源状态保护 |
| encode.py | 固定 1/4 奖励缩放、精确 nearest-even、最大余数量化、20 个完整 ABI 包 |
| measure.py | 从整数 receipt 得出逐状态区间、与 Q26/A 的零容差比较以及四根全局上下界 |
| run_adapter.py | 先验证全部 20 个包，再加载现成 native image；每次调用前写意图、调用后保留 raw 输出及实际计数 |
| RETAINED_PINS.json | 三归档、所选成员和原世界身份 |
| REMOTE_ADAPTER.py / MAC_ADAPTER.py | 复用已实际成功的 Mac → 既有 rog-ts → 固定 CPython 运输模式 |
| QUALIFY_ARITHMETIC.py | 12 个事先固定的纯算术边界 fixture；未执行、主程序不导入，不重跑 78-call 资格 |

## 奖励和质量语义

原规范化图的环境价值为

\[
V_i=R_{i,a}+\sum_e p_e(V_{j(e)}-f_e).
\]

STOP 的环境奖励为 0；SUBMIT 使用该固定 law 保留的终端环境奖励。WAIT/READ/REPAIR 的即时 reward 为 0，费用来自原转移 fee。继续 Q 预测分数不作为 reward。

先用原精确规范化 \(p_e\) 合并费用：

\[
b_{i,a}=R_{i,a}-\sum_e p_e f_e,\quad
r_{i,a}=\operatorname{RN}_{even}(2^{32} b_{i,a}/4).
\]

费用不使用量化后的概率重新拟合。系数使用最大余数法；每行先取 \(\lfloor2^{32}p_e\rfloor\)，再按余数降序补足，余数相等按原边 ordinal。每个继续动作的整数质量严格等于 \(2^{32}\)，不暗中丢弃或补造缺失质量。原 literal raw probability mass 不一定为 1；它与规范化目标明确分开。

所有 kernel states 均以动作行表示。STOP/SUBMIT 是无出边的动作行，不把同一源状态提前缩并为 terminal state。原 ID 递增顺序保留，所以 RELAXED_MAX 的整数相等分数按原合法动作最先者选取。没有严格 margin 证明时，不宣称该整数选择与理想实数最优动作相同。

First-Passage/Reset 的效应已经包含在原固定环境 law/转移中。REPAIR 这个动作名不意味着修复了潜在过程的 Reset 电路；本适配器不重建、不更改这些环境语义。

## 从原生整数 receipt 到原规范化价值

记 \(S=2^{32}\)。本次图必须证明 tick 在 0..6、所有出边前进一 tick、最多 3 条边、费用 0..1/4、终端 reward 绝对值不超过 1。全部策略的原价值绝对值不超过 \(5/2\)。源码逐行核这些条件及已发布结构摘要，不用原生更宽的 1024 状态统一界冒充更紧图界。

在这些固定条件下：

- 原生乘法舍入 raw 误差至多 \(3h/2\le9\)；返回原单位后至多 \(36/S\)。
- 至多 \(h+1\le7\) 个 reward 词的量化，原单位误差至多 \(14/S\)。
- 最大余数行 L1 误差至多 \(3/S\)，转移传播至多 \(6(5/2)(3/S)=45/S\)。

因此对每个原状态、每个固定策略或 relaxed maximum，

\[
V_i\in[(4W_i-95)/S,\;(4W_i+95)/S].
\]

证明全文已在固定 bridge 提交 692d5b326f7a5baefe3e657a5565cd6c949c8614 下发布；本源码落实其输入条件和 95/S 分解。RELAXED_MAX 所选整数策略在同一规范化图上的 regret 至多 \(190/S\)，仍不推出它能由共同参数实现。

对每个状态，将此区间与原 Q26/A 的历史精确值比较：下界不小于基线才是 CERTIFIED_NON_DROP；上界严格小于基线是 CERTIFIED_DROP；其余均为 UNRESOLVED。历史精确的 zero/positive/negative 差另列。即使历史已经证明 Q26 自身零差，此次有限精度区间也不能凭这一事实冒称原生零误差或严格零容差通过。

## 四种价值对象

1. **规范化原 fee 图**是主目标。
2. **规范化 charge 差**：逐边核 \(\eta=f-(C_j-C_i)\)，每状态把区间扩大 \(h_i\max|\eta|\)；绝对终端 charge 目标再减当前 \(C_i\)。不把 F64 fee 直接称为精确 charge 增量。
3. **literal raw probability 图**：设 \(\epsilon=\max|\sum p_{\rm raw}-1|\)，再扩大
   \((11/4)((1+\epsilon)^{h_i}-1)\)。这是原始 stored words 对象，与规范化概率不同。
4. **旧固定策略的原 F64 求值**：可用原公开 WORLD 报告中精确 raw/normalized 及 original-F64/raw 最大偏差之和扩界。这只覆盖原同 arm/graph/profile 的历史结果，不验证当前平台新的 F64 DP，也不给新 relaxed maximum 赋予 F64 动作或值身份。

真正环境 law 误差、未覆盖状态和真实收益尚需独立证据；此处不把保留有限图的上下界写成真实 NDU 全局最优证明。

## 全局量的合法含义

四个根等权 \(1/4\)。同一已保留 Q26 策略的 native 下界构成一个共同可实现下界；每 law 的 relaxed maximum 上界之平均构成共同权重最优值的上界。二者之差是保守 relaxation gap。四个独立最优动作映射不被组合成“共享权重候选”，也不把独立 law 选择当成每一步可变的 rectangular law。

全部 2008 个 world-law 原状态均写出完整区间。报告同时保留固定策略的历史精确差值及这次原生区间分类。MEASUREMENT_COMPLETE 只表示规定测量完整，不表示全部状态通过保护条件，更不安装任何参数。

## 固定请求与失败保留

先在固定 task-owned source 目录 create-only 写入逐字封存文件；每件 bytes/SHA 都在包中。源码目录没有测试或模型副作用。协议的实际资格状态及 RESULT/COMPLETE 身份未填时，入口拒绝；不得临时绕过。

UNEXECUTED_REQUEST_TEMPLATE.json 复用已验证的 H Mac bridge。Mac H 请求不填写该 backend 不支持的 CPU/memory 字段；资源限制由 ROG 原 wrapper/child 明确设置。只替换根正式发布提交占位值；若此前仍是协议草稿，还须先完成 root 的受审资格身份填入并重新发布最终 request。

原子 transport 目录与 scientific attempt 目录都只创建一次，代码不删除。任何 launch/status UNKNOWN 仅检查同一 job、同一目录；不自动重复。原生调用前 fsync 意图，finally 总是同步实际 wrapper attempted/returned 计数；output bytes 在统计比较前保存。任何失败都保留已完成部分及上界。

80 秒是 remote 主体接收 timer；清理和最终回执 IO 在该 timer 之后。Mac 85 秒 SSH 等待和 H 90 秒窗口是另一层边界，不能称为所有远端后代已全局静止。超时只清理本 wrapper 创建的 child process group，不触其他任务。

SOURCE_PART/manifest 可直接由 root 发布。当前准备过程中没有执行 Python import、AST、12 个新 fixture、旧资格或实际 retained graph。
