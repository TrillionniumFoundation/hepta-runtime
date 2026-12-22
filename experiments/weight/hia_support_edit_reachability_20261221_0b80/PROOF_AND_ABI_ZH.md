# 原生父策略支撑可达性与权重编辑筛选

## 本轮目标

本核从已经绑定的父策略正概率支撑 DAG 和完整动作差异标记，计算根可达状态及其中被候选改变动作的状态数。它用于发现“许多离线状态动作修复，但当前根路径根本不会遇见”的编辑。

本轮实际输入固定为已曝光 iid00 的 278 状态，两套保存 law（independent、learned）、完整 e6 与 residual 动作；原件为本轮 residual_value_exposure/inputs，逐文件全 SHA 绑定。不读新世界、不重放 Actor、不做价值 DP、不更新权重或重新训练。

## 原生接口

`hia_support_edit_reach_v1(readbuf graph, mutbuf out) -> u32`，SysV x86_64 为四个 pointer/length 参数。借用缓冲区由宿主保证有效、互不重叠，输入调用期间只读。本轮实际宿主提供两个独立 mmap，输入页设为只读，完整页的 canary 和前后字节保全。返回值读取完整 u64，要求高 32 位为零。

graph 的 64 字节 header 是 8 个 little-endian u64：magic=HWSPRCH1、version=1、N、E、root、node_stride=24、edge_stride=8、reserved=0。接着 N 个节点，每个为 CSR start、end、changed（0 或 1）；最后 E 个 child index。边已经按父策略选择并按原保存质量严格为正筛出。允许重复边；可达状态仍只计一次。

N 的范围为 1..4096，E 为 0..16384。全部节点 CSR 连续且恰覆盖 E 条边；每条边必须 parent < child < N。所有节点和边在第一笔输出写出前验证。长度不符返回 1、header 不符返回 2、维度/root 不符返回 3、CSR 或 changed 不符返回 4、非严格 DAG 边返回 5。正常拒绝不写输出。这个承诺以合法同步借用为条件，不覆盖 caller 违反 ABI 或进程被异步中止。

out 长度为 64+8N。header 是 magic=HWSPRCO1、version=1、N、root、reachable_count、changed_reachable_count、first_changed、done。不存在 first_changed 时为 u64 最大值。随后是 N 个 0/1 可达标记。done=1 是最后一次写出。

原生代码仅用 checked integer、comparison、boolean、select 和 word-buffer 操作。没有概率浮点、递归、堆分配、外部数学回调或 Python 图遍历代执行。

## 单遍传播正确性

验证保证所有边从较小索引指向较大索引。清零全部标记后，root 标记置 1。按索引 0..N-1 扫描，当且仅当当前标记为 1，沿其全部支撑边把 child 标为 1。

归纳假设：扫描 i 之前，所有 j<i 的可达性已正确完成，并且它们的全部后继都已标记。若 i 为根或存在一条从已达父节点到 i 的边，则 i 被标记，恰构成一条有限根路径。反向地，任意到 i 的非空路径最后一条边来自 j<i，j 已在之前处理，所以不会遗漏 i。重复边只重复存储 1，不增加状态计数。扫描最终得到且仅得到正支撑可达闭包 R。

每个已达节点只在其唯一索引迭代增加计数；changed_reachable_count 恰为 |R∩B|。时间为 O(N+E)，输出空间 O(N)，机器栈大小由编译产物独立报告。

## 轨迹保持定理及边界

在同一初态、同一状态/记忆语义、同一固定转移 law 和同一支付规则下，设父策略 π 为确定性策略，候选 π' 的动作差异集合为 B。如果父策略正支撑可达闭包 R 与 B 不相交，则两策略从该根的状态—动作轨迹分布相同。

证明：根位于 R，故两策略初步动作相同。只要轨迹位于 R，两策略动作相同且使用同一转移 law；后继的正概率支撑仍在 R。按 DAG 时间顺序耦合，所有有限路径和 terminal/payoff 分布相同。零质量边不进入轨迹分布。可对两套固定 law 分别应用，不能把一个 law 的闭包结论外推为所有其他 law。

该核只检查 R∩B。模型状态表示、Belief、Call/Put 支付或输出传递改变时，“同一 law/支付/状态语义”前提须另行验证；源文件 SHA 相等也不能替代此语义前提。若是随机策略，须比较完整动作分布。当前图外的泛化、市场未来变化和生产收益均不在此结论内。

如果此次编辑只增加计算费用而不改变根轨迹，则严格正额外每决策费用会使包含该费用的 NDU 下降；该判断仍依赖明确的费用模型。单纯轨迹相同不能排除某种更便宜的等价实现具有工程价值。

## 固定执行计划

准备阶段只生成一次 HIA 源文本、复制既有编译器闭包、读取原图并按原父动作筛支撑边，用独立 deque BFS 得到预期字节。BFS 使用图队列，不复用原生拓扑算法。两个真实 case 之外，四个正常功能例覆盖汇合/重复边、terminal root、非零 root 和 root 自身改变；四个普通拒绝例覆盖短输入、反向边、非法 changed 和不连续 CSR。共 10 次目标调用，预期文件提前冻结。

执行阶段唯一 key 为 wsp0b80-hia-support-edit-reach-20261221-v1。一份 compiled ELF，仅一个导出。直接 HIA 后端产生机器码/对象，GNU ld 只链接。预计 assembly 1、verify 3、emit 2（compile 内部再发射）、compile wrapper 1，运行时动态计量核对；emit 2 不是两次候选搜索。只有编译器规定的 abort import。

隔离目录位于 /tmp/wsp0b80-hia-build，输出 create-only；持久 claim 永不复用。固定一 CPU、nice15、512MiB address space、CPU soft50/hard55 秒、worker wall60 秒、外层70秒、linker20秒，保留全部失败前缀。输入 pin、源文本、原生返回、完整输入/输出页、事件、ELF、机器对象、成本分别保存。有限功能资格不等同于通用 ISA 精化证明、完整权重规划器、live MCP 部署或生产准入。
