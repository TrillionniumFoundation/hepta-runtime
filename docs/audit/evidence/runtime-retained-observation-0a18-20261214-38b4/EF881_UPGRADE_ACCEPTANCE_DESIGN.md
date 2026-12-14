# ef881 既存 Owner 升级观察：最小验收设计

状态：仅设计；本文件没有执行新的进程、Worker、权限试验或升级观察。源码依据是 Runtime `0a18ffd0b057c145601a8f5b039cf58c6c723a5d`，其 test-only 后继 `92241bbc2b2f18a6c246d4c80fc85857d7fa16cc` 未改变生产实现。最终源码及二进制必须使用后续实际完成正规化和四配置资格的精确版本，不把本设计当作该资格。

## 1. 首个不可省略的前置：真实同域前驱

必须先取得由真实旧版默认构建正常准入、正常持久化的完整 ef881 FrozenOwner。可接受的是有既存来源和原始记录的真实 Owner；不能修改 c703/5fa 原件的 catalog、profile、请求哈希或 subject 后冒充前驱，也不能将直接反序列化的合成 fixture 称为实际升级。

当前核实的 052 归档共 306 成员，其中 10 个 owner.json 条目只有 4 份独特原件，全部为 c703/5fa。没有已保留的实际 ef881 Owner 或其完整同域安装。本项当前因此是 NOT_READY，而不是待执行一次观察就能通过。

052 的默认编译确实内置 ef881，且正常 release publication 代码并非 c703 专属；但是它要求先有完整匹配 ef881 的安装、subject、entry、helper 和正常准入。只有 Python 旧工具配置、c703 全原生安装，或改写了目录摘要的 subject 均不能替代这些前置。

## 2. 最小真实正例的范围

选择一份**已经完成的、带原 request_key 的 hia_artifact Owner**。这个范围不需要新编译 HIA 程序、重新执行机器码或重新求解证明。

选择原因来自现有代码：

- provider:1032–1042 的稳定 mutation identity 是完整 `{tool,key}`。
- provider:1856–1862 用这个 identity 在当前 profile/manifest 选择前读取既存 Owner。
- hia_describe、hia_read 和 hia_inspect 没有 request_key；它们的只读 identity 包含原 profile/catalog。它们不构成这次跨目录升级的最小正例。
- 原 ef881 与当前 ecba 的 hia_artifact inputSchema/outputSchema 均逐字相同。当前 router 的输入检查仍应保留。
- 本资格只涵盖这一真实 mutation 的既存结果观察。不能由此宣布所有 11 个工具、未完成任务恢复、跨目录新准入、跨 namespace 迁移或旧 lease 清退通过。

## 3. 调用之前必须全部满足的检查

| 条件 | 必须保存的实际证据 | 不满足时 |
|---|---|---|
| 前驱真实来源 | 旧默认源码 commit/tree、原构建配置、工具链/依赖出处、实际 binary SHA/大小；完整原安装和 subject 来源 | NOT_READY；不提交请求 |
| 原 Owner 完整 | 原 Owner 原字节及 mode/size/SHA，原 request_key/tool、完整 transport body、PreparedRequest、参数/stdin、subject/profile/ledger capture、原 job ID | HOLD；不补写或重建 Owner |
| 原结果属于原作业 | 原 native JobRecord、request.json、started/exit/witness、完整 stdout/stderr、外层 report 与原请求/profile/catalog/code pins；其结果确为 completed | 非完成或无法核对则 HOLD，不假定成功 |
| 精确 ef881 域 | 原 profile/catalog、subject、report 均绑定 ef881；没有仅靠标签或目录名称判断 | NOT_READY 或证据不一致 FAIL |
| 新观察者合格 | 后续最终默认构建的源码、binary、完整四配置结果；内置当前 ecba 与唯一 retained ef881；不能使用 c703 编译选择 | NOT_READY |
| 同一持久 authority | 原 host、SSH target、controller state_dir、remote job root、Worker state root、execution mode 完全相同；原控制器锁已正常交接给唯一新观察者 | HOLD；不向新 namespace 发 mutation |
| 原身份未漂移 | 原 owner_key/job ID、完整 body、stdin、profile SHA、subject/ledger identity 前后相同 | FAIL；保留所有原件 |
| 当前配置可用 | 保留现有 HIA host/state 配置和观察权限；当前 operator catalog 由新默认构建正常接受为 ecba，原 Owner 仍为 ef881；不修改原 Owner 以通过配置校验，也不依赖删除 hia_worker 后仍能观察 | HOLD；不绕验证器 |

不同 controller state_dir 是新的 authority。当前实现没有跨独立 root 的全局 Owner 迁移协议，不能通过向新 namespace 发送相同 key 来检验旧观察。验收必须在任何请求发出前发现并退出这类不匹配。

## 4. 最小观察过程与正向判据

未来前置全部满足后，使用新默认二进制的公开 MCP 接口，对同一 `hia_artifact` 提交原来的完整 arguments，包含原 ef881 catalog 和原 request_key。不得由客户端重新发现目录后改写这些业务参数。JSON-RPC correlation ID 可以是新会话的 ID；它不属于 Worker 请求哈希或服务 request_id 域。

仅观察原作业，不触发新的 HIA 请求准入、release selection、Worker 启动或 helper bind。一次有限观察成功至少同时满足：

1. 新 controller 确实是新的已固定 binary，且读取的是原持久 namespace；不是旧进程仍在回答。
2. OwnerLock 读取的仍是原完整 Owner；返回的 native job ID、原 request SHA、profile SHA、catalog、Worker/backend/helper pins 与原始记录相同。
3. 公开响应为原始 completed domain result，并通过 retained ef881 的完整 input/report/output 检查；不可只核 status 或内层 request_id。
4. 原结果与原 Artifact 引用对应，原 inner request_id 保持服务自己的相关 ID；不追加 inner request_id == outer request_sha256 的错误约束。
5. 原 Owner、请求、stdin、terminal 输出/见证等不可变原件的字节不变；自己的 Owner/Job 库存中没有新增业务 owner 或 Worker job。
6. 历史分支没有调用 current-only terminal consumer；原 ledger state/journal/lease 不发生 RELEASE、重新 ACQUIRE/BIND 或 GC。
7. 原调用/观察预算、退出状态、响应、所有只读取证耗时均保留。不能只保存最终成功的摘要。

观察可能产生正常 controller 日志、只读 SSH 观察记录或文件访问时间。应分别记录这些正常观察副作用，不将它们混成新的 Worker 效果，也不能把“若干记录未变”夸大为整台主机不存在任何其他进程。

## 5. 必须保留的失效与退出判据

| 情况 | 必须的处理及结论 |
|---|---|
| 缺少真实 ef881 前驱，或只有合成/改写前驱 | NOT_READY；只保留源码/合成控制资格 |
| 原 Owner 文件缺失、截断、闭集字段/规范字节不符 | 在调用前 HOLD；不能让它转入当前首次准入路径 |
| 相同 key 的业务 body 有变化 | 明确拒绝；保留原 Owner；不能换 key 重试效果 |
| namespace/SSH/Worker state 改变 | 调用前 HOLD；不声称跨独立 namespace 防重 |
| 新目录或 Typed 字段混入旧 body/profile/report | retained 契约明确拒绝；不回退到当前宽 schema |
| 原 native JobRecord 暂不可用 | 原 `HIA_ORIGINAL_JOB_UNAVAILABLE` / pending 语义；原 key/job 保留 |
| 原 Worker 终态不成功 | `HIA_WORKER_TERMINATED` / pending；不得重新启动 |
| 原报告无效或外层身份变化 | `HIA_REPORT_INVALID` 或 `HIA_OWNER_BINDING_MISMATCH`；不承认 domain success |
| 原结果仍是 UNKNOWN，或连接/观察预算耗尽 | HOLD；保存原 operation 与观测成本；只允许今后观察同一个原身份，不创建替代请求 |
| 观察导致新 owner/job、重新选择 release、重新 bind 或调用历史 terminal consumer | FAIL；保存此次证据，不将重启后的成功结果覆盖它 |
| 碰到无法判断的环境/读取故障 | 标明 terminal unobserved/证据未取得；不能把读取失败改写为原业务失败 |

已经存在的合成单元控制应继续覆盖 same-key/body 不同、未知 catalog、Typed 新字段、旧输入/报告错配、current-only 发布/ledger/consumer、UNKNOWN 不启动。它们与上述真实正例分别计数。不得通过篡改真实 Owner、权限组合试验或人为破坏安装来制造“前驱”。

## 6. 通过后可以说什么

允许的最小结论：

> 在一个已固定源码和实际二进制的默认构建升级中，新 controller 在同一持久 namespace 内，使用同一 tool/key/body 读取了一份真实 ef881 hia_artifact 的原完成结果；没有创建新的业务 Owner/Worker job，原 lease 保留，历史结果没有获得 terminal consumer 或清退权限。

仍不允许的结论：全部工具升级兼容、跨 namespace exactly-once、所有 UNKNOWN 可恢复、旧 lease 已释放、原生整套 Worker 闭环、绝对安全。

## 源码与已读证据

- Runtime 052: `build.rs:9–27`、`hia_contract.rs:19–23`、`hia_provider.rs:200–284,639–694,1460–1518`、`hia_worker_release.rs:293–395`、`hia_release_owner.rs:378–400,486–514`。
- Runtime 0a18: `hia_provider.rs:1032–1117,1708–1785,1788–1872`、`hia_release_owner.rs:26–58,88–141,170–181`、`hia_contract.rs:121–131`。
- 原件与源码对照：Runtime Git blob `bd4bf49bc6464c17101febba90d2c71d4ce983d1`，30,787 B，SHA256 `d13f854f89f2a4e07960ecd57bda891481075696dc54ddce31e43eea3d9c2533`。
- ID 域说明：独立证据 commit `41df420bbf203bdb966556eace8899e952b2b149`；不要求独立域的 ID 相等。
