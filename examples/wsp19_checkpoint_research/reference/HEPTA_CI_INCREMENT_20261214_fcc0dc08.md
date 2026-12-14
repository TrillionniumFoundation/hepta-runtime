# Hepta private-ci 增量静审：fcc0dc08

## 结论与身份

这次增量改善 Planner 日志替换与 Engram 记忆检索的实现效率。没有发现新增的 Hepta Neuron checkpoint 参数读写、模型安装、训练步骤或采用授权；它不能单独关闭状态表示、Belief、Continuation Q 或端到端收益不足的问题。

固定审阅范围为 [03ee8cbc](https://github.com/TrillionniumFoundation/hepta-private-ci/commit/03ee8cbce7ad673a81c8c8cb616d5b96b19f75fa) 到 [fcc0dc08](https://github.com/TrillionniumFoundation/hepta-private-ci/commit/fcc0dc0884ac35ffb1685f84a2d038536606ffb8)。Git compare 返回 ahead 21、behind 0、4 个修改文件；21 是提交历史数量。head tree 为 3dfc029cb0d096fc10493c8f30ccb6ecae10fe00，提交时间为 2026-12-14 10:04:37 America/New_York（15:04:37 UTC）。compare 的 too_large 字段实际为 null，未改写成 false。

| 改动文件 | 净差分统计 | head 字节数 |
| --- | ---: | ---: |
| codex-rs/hepta-control-plane/src/planner_store.rs | +3 / −10 | 26352 |
| codex-rs/hepta-control-plane/src/planner_store_fs.rs | +24 / −12 | 12825 |
| codex-rs/hepta-memory-retrieval/src/engram.rs | +294 / −278 | 58225 |
| codex-rs/hepta-memory-retrieval/src/engram_tests.rs | +1117 / −39 | 84858 |

审阅读取了四文件的 base/head 完整内容、全部改动块、相邻生产边界及相关测试正文；另读三个未改变的依赖：planner_store_tests.rs、hepta-types/lib.rs、hepta-types/digest.rs。JSON 配套文件记录 11 份源码的 commit、Git blob SHA、字节数和 SHA256。此次没有运行 Cargo、Windows 产品、性能 probe、模型或 solver。

## 1. Planner：替换日志前关闭旧 active 句柄，保留写者锁

StoreFiles.active 从公开 File 改为私有 Option<File>。replace_active 先解析新 Header，再 take/drop 旧 active 句柄，保持同一个 StoreFiles 内的 writer.lock，发布替换文件后重新打开。发布或 reopen 失败会留下 None；active_len、追加和恢复路径返回 Poisoned。调用层原有 compaction/rewrite 失败置 poisoned 的逻辑继续存在。

这是针对现有 Windows 替换场景的句柄生命周期修正。本轮没有在 Windows 执行它，所以不能据此报告实际平台验证通过。记录、选择、撤销、外部签名 checkpoint 与文件持久化的语义没有在这个差分中新增。

对 WSP 的连接点是未来编辑规划日志的可靠持久化。它仍只拥有 owner-local planner 决策及观察回执，不拥有其他 owner 的 effect；日志里记录“采用某候选”也不等于获得模型安装权限。

来源：[planner_store.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-control-plane/src/planner_store.rs)、[planner_store_fs.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-control-plane/src/planner_store_fs.rs)。

## 2. Engram：每次验证后的借用建立索引，保留原动力学语义

新增私有 IndexedSnapshot：在当前不可变借用中解析端点为 u16 ordinal，并建立按 source 分组的 outgoing offsets。它仍对公开可修改的 snapshot 每次重新核对 generation、节点/边排序、端点与 digest，不把地址或调用者声称的 digest 当缓存身份。

settling 从 BTreeMap/StableId 反复查找改为向量与 source 分组遍历。静审核对的关键条件是：

- 4096 节点上限小于 u16 容量；缺失端点继续拒绝。
- 进入 expansion 前，整个 snapshot 已受 policy.maximum_nodes 限制；移除旧 expansion 内冗余上限不会扩大这条入口接受的数据范围。
- 有 support 命中的节点即使总 drive 为零仍是 seed；零权重边仍不扩展也不计入 eligible edge。
- 每轮先用旧 activation 累积 raw，再统一 sparse_select，未改为轮内即时更新。
- 按 canonical source 顺序散布 contribution，保留每个 target 的 checked Q32 加法顺序。
- 节点/边 ordinal 与 StableId/canonical edge 顺序一致，保留稀疏选择和路径截断的 tie 顺序。
- policy 结构、默认值、validation 与 digest 区块在这两个 revision 之间逐字相同。

这些条件支持“实现优化旨在保持现有结果”的判断，仍不是对所有输入的完整行为等价证明。这里的 SynapseV1.weight 是已有的、有界 Q32 记忆图数据；该改动没有产生一个直接修改训练 checkpoint 权重的新接口。

来源：[engram.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-memory-retrieval/src/engram.rs)。

## 3. 摘要与预算：减少额外缓冲，保持逻辑计数

snapshot/recall receipt 保持原编码字段顺序与 framing，改用已有 Digest32Builder 分块更新 SHA-256；flush 阈值分别为 32 KiB 与 16 KiB。它减少有效大对象的第二份完整序列化缓冲。阈值不是整个调用的内存上限，也没有消除原 snapshot/receipt 本身的内存。

traversed_synapses 改为 eligible 非零边数量乘 settling steps，先记录原逻辑工作量，再跳过 inactive-source 的实际算术。因此回执中的逻辑计数继续覆盖 inactive source；不能把这个计数当成本轮实测的速度、FLOP 或能耗收益。

产品上限未变：4096 nodes、32768 synapses、4 settling steps、2 hops、每 population 最多64 active、全体最多448 active、最多64 activation paths。Planner 的4096记录、128 MiB、32段上限也未在本差分中改变。它不改变 Colab/Kaggle 的运行预算。

来源：[engram.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-memory-retrieval/src/engram.rs)、未变的 [Digest32Builder](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-types/src/digest.rs)。

## 4. 测试源码实际提供什么

engram_tests.rs 从19个 test 增至25个；新增4个普通测试及2个显式 ignore 的性能 probe。新增普通测试覆盖：

- 77节点混合图，候选数量×hops×steps 的48组配置，对比 retained reference 与 indexed settling/recall；
- 修改 support/generation、重复或乱序 edge、缺失端点、非法权重与过小 policy bound 的拒绝和错误优先级；
- 流式 receipt 与平铺编码的 digest 一致性，以及修改尾部 support 后重新验证；
- relation、contradiction 与 support framing 的一致性和非法结构拒绝。

两个新 ignored probe 分别安排4096节点/32768边的50对交替 reference/indexed测量，以及448 active节点、229376 support events的20对交替平铺/流式验证。这里只读取了这些程序安排，没有运行它们或读取到对应实测日志，不能报告加速倍数、P95、内存峰值或通过状态。

未改变的14个 Planner 测试源码包括撤销跨 compaction、未锚定尾帧恢复、lost acknowledgement 幂等性、旧备份不能复活已撤销选择，以及配额拒绝。本轮也未执行这些测试。commit 描述中的“requalify”不能替代本轮可核验的执行证据。

来源：[engram_tests.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-memory-retrieval/src/engram_tests.rs)、[planner_store_tests.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/fcc0dc0884ac35ffb1685f84a2d038536606ffb8/codex-rs/hepta-control-plane/src/planner_store_tests.rs)。

## 5. 与当前权重编辑闭环的关系

| 领域 | 本增量提供的连接点 | 尚未建立的能力 |
| --- | --- | --- |
| 权重 | 保留已有记忆图 Q32 synapse 数据与确定性传播 | 训练 checkpoint tensor 定位、参数编辑或安装 |
| 状态 | 检索内部索引与 generation 重新验证 | HeptaTrader latent state、Belief 或 law 可辨识性修复 |
| 预算 | 保持逻辑 resource receipt 与既有上限 | 实测编辑/训练成本优势或 provider 新预算 |
| 采用 | Planner 文件替换生命周期修正 | 对其他 owner 的 effect 授权、模型采用与失败自动回滚 |
| HIA | 可供未来实现参考的 Rust 算法结构 | HIA 原生实现、全模型 native forward 或 Agent 原生权重闭环 |

本次变化应进入“闭环所依赖的基础设施改善”记录。真实 checkpoint 的权重可修复性、完整 forward 验收、固定 law 的全局 NDU 目标，以及直接编辑与训练的质量比较，仍须由各自实验和证书证明。
