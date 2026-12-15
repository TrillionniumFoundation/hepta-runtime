# P1：保留型 HIA owner 的明确路由与原请求字节合同

**状态：隔离源码方案；未编译、未测试、未注册 MCP、未配置新 host、未启动任何调用。** 该包实现纯 Rust 的请求准备、历史绑定核对和准入决策。它不含进程执行器、SSH、Unix socket、Python launcher 或第二套 job registry。真正 dispatch 仍归现有 Runtime owner；已执行研究源完全不改。

## 要关闭的具体接口断口

当前 `src/mcp/weight.rs::call` 使用 `WeightCallParams` 的四个字段，却在发给 resident worker 前把 `request_id` 改成 `id`，并注入 `params.timeout_ms`。冻结 `local_adapter_v2/request_contract.py::envelope` 严格要求 `session_id/request_id/op/params`，只接受 patch/query，拒绝未知字段。直接把 local adapter 当作已有 worker provider 会失败。

本模块保持原四字段，明确选取 `local_hia_retained_v2` owner engine。错误 engine、未知 recipe、超出字段、额外 timeout、训练参数、调用者给定 executable 都在纯准备阶段拒绝。它没有失败后回退到 torch_sequential 的逻辑。

旧 worker 路径、序列化及历史 profile digest 不应改变。未来 Runtime 接线须在旧 `call` 修改 params 之前按**已持久化 session owner**选路，不能让工具调用者在 params 内临时选择 owner。缺少新安装时继续返回不支持/未配置；默认新 owner 表为空。

## 实现的数据流

| 函数/类型 | 输入来源与行为 | 明确不提供的权限 |
|---|---|---|
| `Call` | 与 WeightCallParams 同形的四字段；只接受 patch/query | 不能指定主机、代码、文件、verifier 或 budget |
| `OwnerProfile` | 管理员 owner 注册表；固定 session、generation、READY profile、源协议及已注册请求 | 工具调用者不得提交或替换此对象 |
| `RegisteredWire` | 原始请求文件的完整 UTF-8、bytes/SHA 和原 admission 文件身份 | 不重新生成批准请求，不把哈希当许可 |
| `prepare` | 验证整个 bounded catalog；生成保留原字节的 PreparedCall | 不创建 claim、不启动 job、不执行 patch |
| `decide` | 使用原 owner snapshot 和现有 owner journal 的观察 | UNKNOWN 不变成 absent；无自动重试 |
| `bind_original_job` | 仅消费现有 jobs owner 的可信返回 host/job ID | admitted 不等于 scientific PASS |
| `Decision::ReadOriginal` | 原 profile/host/process key/job ID 精确一致 | 当前 profile 改变也不重定向历史证据 |

新请求只有在当前启用的 owner profile 与原注册快照**全部相等**且 owner journal 确认 genuinely absent 时，才返回 `ReserveBeforeExistingOwnerDispatch`。此返回仍要求现有 owner 在 effect 前锁定 session、计入请求预算并以 create-only 方式持久化 intent。它不是可直接执行的命令。

若已有 reservation 但未看到 job binding，返回 `ObserveOriginalKey`，只携带原 key 和原 prepared-call SHA。不得凭缺失 binding 调用新的 start 或生成新 key；现有 owner 若不能解析原 key，应保留 INDETERMINATE。已有 job 则仅返回 `ReadOriginal`。新当前 profile 即使停用或 generation 变化，也不影响对原已绑定 job 的只读观察；新的 effects 必须拒绝。

## 原始 wire 与 MCP 语义分开

MCP 参数进入 Rust 后已是结构化值，本模块不声称保留客户端最外层 JSON 的空格。它逐字段比较该语义与 owner 注册的原 wire，并输出**注册时原请求文件的全部字节**，不附加换行、不去空白、不添加 timeout、不改 request_id。

v1 注册合同进一步要求原 wire 是本地 Python 的 canonical JSON。Rust 使用字段按字典序声明的结构体输出，不依赖 serde_json Map 的 Cargo feature 顺序。所有可变字段只有受限 ASCII ID、哈希和固定常量，没有浮点数；跨语言数值拼写问题不进入这个路由。重复字段、额外换行或未知字段即使重算元数据 SHA，也不能作为合格注册 wire。

仍分别保存 `canonical_request_sha256` 与 `wire_request_sha256`；在本版 canonical-only 合同中两者相等，但不能因此合并概念。冻结 Q26 fixture 为原 1,236 B 请求：

`c36ffdcd862a9329854223d79e4cbcae0a7a24a8570566e41a9a71a58ea57137`

effect admission 为原 436 B：

`d345b93849f0f42b01c6f47f1a9a392e6fa3e5a3eb4a943dba036ce09bc3c1ab`

两者仅为已公开控制元数据，没有模型权重。测试 owner 的 host、安装收据和 profile bytes=1 是明确的纯 fixture，不能当作实际 READY 文件或安装资格。

## timeout、资源与原 owner 的责任

`process_timeout_seconds` 仅在 owner 注册对象与 PreparedCall 中存在，不进入原 request params。改变它会改变 owner profile 身份和原 process key，不能用于改变已保留 intent。新注册最多 16 项，完整 owner JSON ≤64 KiB，request/admission 各 ≤64 KiB，prepared receipt ≤128 KiB；先用有界 writer 检查客户端 JSON，再 clone params。

**当前仍有一个不能省略的执行接线条件：** 冻结 Python backend 明确检查 singleton CPU affinity、RLIMIT_CPU≤30 秒和 RLIMIT_AS≤256 MiB。现有 `ProcessStartParams.cpu_quota_percent` 和 `memory_max_bytes` 不能单独证明这三项已落实。future engine resolver 必须复用已资格的安装/入口并提供原代码身份和这些资源约束的真实证据；本包没有凭一个 `install_receipt_sha256` 字符串宣称已完成。

因此本包不提供一个会直接运行裸 `adapter.py` 的伪完整 launcher，也不引入另一套 SSH 桥。正式 dispatch 在这些安装条件闭合前保持禁用。被选入的 entry 应验证原 request/profile/admission 文件 SHA 后沿冻结 adapter 的原接口调用；不能将 qualification 的故障注入入口当作日常 patch handler。

## 与 17 个 Rust 接口、F64 和 NDU 的关系

P1 只解决六个会话工具中的 owner 选路和 strict local-envelope 断口。其余 native artifact/forward/certificate 接口维持原 dtype 与 target contract；没有把 F64 checkpoint 送进 F32/F16/BF16 patch，没有浮点转换，也没有给原 F32 forward 冒充完整 fit53 forward。

完整 profile、物理 head、原始科学 runtime、world/law/state/coverage/goal 等绑定仍由上一份 typed boundary 与冻结 local owner 承担。本路由的 READY profile 文件哈希是 owner 配置身份，不等于重新测得的原 WSP32 数值环境。owner generation 比较只是 admission fence 的输入，仍需现有 owner session lock/不可替换记录；不替代运行中的 writer fence。

patch 的 11 controller + 2 patch 是**硬上限**，不是每次实际调用必然 13 次；query 的预算为 0。PreparedCall 的 scientific_pass 和 production_eligible 恒为 false。既有 13-call 故障窗口已由根发布原 RESULTS，本审阅者从固定提交独立读到其 11/2、一次注入和 ROLLED_BACK 报告；原 ledger/transcript 的独立审计仍待回收。本包没有将该报告升级为新安装资格，也没有改变失败路径旧 MANIFEST 是注入前截面的事实。

## 最小正式接线顺序及验收点

1. 将纯模块与 sibling tests 放入 Runtime 的 owner 子模块，保持现有依赖。独立 dev 资格先通过，不动冻结 local Python 源。
2. 在 config 加 default-empty 的单独 owner 表，不改变 WeightWorkerProfile 的旧序列化。profile 必须来自管理层，受原 host read/write/cwd/protected-path policy 约束；只允许有实际安装资格的 entry。
3. `weight_open` 在 owner 注册路径做 metadata session claim；此类 owner 没有 resident worker，不启动 `--serve` 或生成 worker.sock。不复用普通 worker open body。
4. `weight_call` 在旧 timeout/id 改写之前按原 session engine 分支，调用本模块；复用已有 owner 锁、create-only intent 和 `runtime::jobs::start_job`。没有资格的 engine resolver 返回错误，不能降级到旧 worker。
5. status/read 根据原 JobBinding 复用 `jobs::wait_job/read_job`；没有绑定则明确 unresolved。close 只关闭新 admission；不能假装存在 resident worker 或把取消当作回滚成功。任何对在途 job 的取消依旧交原 jobs owner，单独报告其观察结果。
6. 通过一组有界 host-control/mocked-owner 测试，再独立冻结一次真实集成窗口。它不继承本包的未来预算，也不重跑已有 48-call/78-call/13-call 资格。

上述接线点在 INTEGRATION_CONTRACT.json 逐项列明；它们尚未应用到 src/mcp/server.rs、config.rs 或 weight.rs。没有宣称 MCP 已注册、全部 P1 已验收或完整自主 WSP 已完成。

## 资格状态

22 个 sibling Rust 测试仅有源码：原 Q26 fixture 字节、旧 id/timeout 拒绝、同 ID 改 goal、完整 catalog、重复字段与换行、admission 绑定、query 零预算、generation/停用、UNKNOWN 观察、原 job host、外部预算、不支持 engine、路径、执行字段及大请求边界。

读取了固定提交 b7ef93ea309abedc6136d88a45a194562678d5b7 的 AGENTS.md、architecture、tool-authoring 和 weight owner 文档；Rust 源含必需版权/Apache 头、hard tabs 和外置 tests。**未运行 rustfmt、Rust compiler、Cargo、clippy、任何测试或主机命令。** 后续所有 Rust 资格只在配置的 dev 主机按独立 GO 执行，不在当前 workspace。局部资格不能替代仓库在两种 feature 配置下的完整 Done gates。
