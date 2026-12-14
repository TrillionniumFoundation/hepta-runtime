# HIA 权重候选的本地事务适配器

本目录把既有、已实际资格通过的 HIA 事务控制器接到一个可调用的本地命令。它接受 HeptaRuntime `WeightCallParams` 形状的请求，固定目标、特征流水线、证据所有者和原始参数程序，然后依次执行 inspect、plan、edit、verify、accept_local 或 rollback。这里没有注册 MCP endpoint，没有更新服务、生产采用指针或任何原有冻结核心。

## 实现与能力边界

| 层 | 本目录的连接 | 实际执行位置 |
|---|---|---|
| 本地请求准入 | 严格 patch/query 字段、操作员固定 profile、精确请求 admission | Python host |
| 证据身份与语义 | 原 WSP32 全链和四臂 B35 全链；固定 recipe，原执行者信任假设 | 已冻结 Python owner |
| 状态机 | 顺序、三门、不可变摘要、接受或回滚状态 | 已实际构建、资格通过的 HIA image |
| 参数写入与逆编辑 | 196 个 F64 视图内的预登记 expected-old 稀疏修改 | 已资格通过的 WSP18 HIA image |
| 完整 `.json.gz` 恢复 | 预先保留原始整文件，失败时恢复原字节并核 whole SHA | 已冻结 host artifact store |
| 请求日志 | 独占目录、精确请求、追加事件、原生调用转录、最终成员清单 | 新的 host journal |
| 生产 MCP | 原源码仍有其他 Rust 权重工具；此适配器未注册 | 本次不部署 |

控制器执行预登记政策，不搜索最优权重，也不宣称 GPT 自主发现电路或一般 NDU 最优解。Q26 的有限 world/law 价值保持范围和当前 profile 的完整 forward 继承原证据；旧 WSP28 的 H 不同及失败记录继续保留。B35 的拒绝根据已明确标记为事后重放的“相对共同 A，四组所有状态价值不降”政策；四臂原来的 `measurement_complete` 状态没有被改写成旧有采用 gate。

## 请求与权限来源

`adapter.py` 的外层字段恰为 `session_id`、`request_id`、`op`、`params`。Session 使用原 Rust schema 的 `ws_` 加 24 个小写十六进制字符；请求 ID 使用其合法字符域中的 64 位非零小写十六进制子集。这里只检查本地固定 session，不把同样的字符串格式当作远端 MCP session 身份认证。

patch 只允许两个固定 recipe：`q26_wsp32_current_profile` 和 `b35_fourarm_v4_allstate_non_drop`。调用方不能提供任意文件路径、证据所有者、metric、PASS、原生 image 或执行代码。`training.policy` 必须为 `inference_only`。五个现有 cohort identity 字段被保留并按具体 source、支持集、目标、流水线和依赖推导；这些摘要本身不证明模型质量。

本机操作员另行固定 profile 文件、profile SHA、精确请求 admission 文件及 SHA。profile 的 `READY` 只表示来源和接口已完成审核，仍不授予一次原生作用。Admission 必须绑定同一请求的原始字节 SHA、profile 和新源码协议。操作员应在已有授权范围内生成并运行此命令；源码中的布尔值或摘要不是签名，也不能代替执行授权。

## 完整特征流水线

原 CI Stem feature binding 的完整编码器语义用于设计约束：权重、tokenizer、预处理、投影、宽度、generation 必须分别绑定。此处没有移植 CI 代码、虚构 CI lease/authority epoch，也不把 F64 特征称为 Q24。

实际完整父 checkpoint 字节和 canonical 摘要作为保守权重身份；不假定只看某一层就足以复用缓存。原 `joint_deploy.py`、`joint_task.py`、`legacy_task.py`、`run_head_edit.py`、`checked_replay.py`、`planning.py`、原 policy class loader、当前完整 forward 源及 public schedule 都要有精确源码身份。43 维数值公共特征、33 维 mass 和 9 维 bank，经原 W1/b1/tanh 得到 48 维 hidden 后接 bias 1。Tokenizer 的 typed NA 仅指此固定数值推理路径，必须经源码审阅确认，不能因字段空缺而推断“不适用”。

当前 H 的两份完整字节摘要、world/state 数、固定两个 law、normalized Fraction 图语义、完整原数值 profile 与 generation 均有明确绑定。generation 是本地保留 snapshot 的内容身份，不冒称 CI 的递增 Generation。`authority_granted` 固定为 false。后台还交叉核对 runtime profile 确为所选原执行链的完整 profile；本次事务主机不执行模型，因此不冒充重新证明跨平台 forward 等价。

`prepare_profile.py propose` 只读取身份、源码、压缩文件字节及一份原 runtime JSON 元数据；不解码 checkpoint JSON、NPZ 数组，不导入模型。输出始终 `NOT_READY`，所有“已审阅”字段均为 false/空。操作员实际审核完整语义后提供另一个精确 review receipt，`activate` 验证全部身份后才产生独立 READY 文件。缺文件、缺来源或未审 typed NA 一律不就绪。提案生成器不是自己的证据审核者。

## 原生连接与失败语义

所有新 source、原 core、support、image、binding、选定真实 checkpoint、完整原执行 archive、owner source bundle、目标及实际物理支持集都在加载原生 image 前验证。后台只复用原固定核心和 owner；不重新编译，不执行原科学模块，不新增模型 forward、LP、DP 或训练。

一次单候选正常 Q26 为 9 次 controller、1 次 patch，B35 拒绝为 10 次 controller、2 次 patch。硬上限是 11/2，预留已接受后工程失败的清理余量。只有全部三个 owned gate 都 PASS，且实际候选三重身份一致，才得到 `ACCEPTED_LOCAL`。缺证仍是 ERROR 或准入不就绪，不会变成 PASS。

已知、完整返回的状态才可触发清理。某次原生调用未返回或 host 被隔离时保持 INDETERMINATE，不凭日志缺失推断未发生作用，不臆造逆编辑起点。真正回滚同时要求原生 inverse 恢复 196 词、完整 canonical 一致、原 `.json.gz` 整文件字节恢复；重新序列化/压缩得到相同参数不够。这里的完整恢复是一个隔离输出中的返回 artifact，没有生产 pointer 可切换。

## 日志与重复请求

操作员拥有的 journal 根目录必须为 0700。源码通过目录描述符、O_NOFOLLOW、单硬链接约束和前后 stat 核对读取本地文件。请求目录的独占 mkdir 是永久 claim；创建后任何中断都不得自动重新执行。

相同请求 ID、不同原始字节返回冲突。相同原始字节遇到已完成请求，仅验证原目录所有成员和终态；遇到缺失 REQUEST、COMPLETE 或任何成员错误，保持 INDETERMINATE。query 不加载 backend、不调用原生、不写原目录。结果中的旧 native 计数属于原请求；`native_dispatched_by_this_call=false` 表示本次仅核查。

原日志记录 native 前意图、返回后完整转录、控制 receipt、store history、三门 verdict 及完整成员 SHA。输出文件与父目录依次 fsync，最后写 COMPLETE。它不是跨主机共识，也不是对恶意同 UID 写入者的密码学认证。稳定、未被外部删除或替换的任务目录及受信任操作员/执行器是前提；目录消失不证明无历史作用。

## v1 历史资格（原目录）

v1 原目录增加的历史资格包含 28 项合成的 host 准入/journal 检查：严格请求、scope/goal/训练拒绝、完整 pipeline 字段和 typed NA、未就绪、精确 admission、独占请求、残缺/冲突、完整核查、重复/query 零 backend、成员改变/符号链接/缺终态的拒绝。合成 profile 的“已审阅”仅为控制 fixture，绝不是实际来源证明。

该 v1 历史资格不导入 backend、ctypes、模型或原生 wrapper；0 native、0 checkpoint JSON/数组 decode、0 solver/DP。不会重复原来三路径 48 次 native 资格。v1 当时先封存源码和请求，经根审后唯一执行。v1 原目录的 `launch_host_qualification.py` 只允许旧 `qualify_host.py`，预算为单进程、1 CPU、256 MiB、CPU 30 秒、wall 60 秒。此处仅记载历史，不表示 v2 再运行旧资格。v2 当前 launcher 只允许下面的新 `qualify_finalization_host.py` 共 8 项；实际 patch 命令仍需单独的操作员请求和原生作用授权。


## v2：发布前的工程失败窗口

v1 的 28 项 host 准入/journal 资格已在 commit 2ea6c31c2222fe9a2a246f734ff74ece1033f8b4 对应源码下实际通过，原始结果 SHA256 为 88d524d074238be813b095c22a94eaf1c8bfa124f713184544d031b760f0e32d。它不覆盖质量通过后、日志发布前的工程失败清理。原源码、结果及不完整事务不能被 v2 回写。

v2 用 EffectLease 把同一个实际 transaction 和原生 ledger 持有到发布完成。留存控制证据或发布 COMPLETE 之前发生已知工程错误时，仍可在原 11/2 上限内调用实际 inverse 和 host 原整文件恢复。任何未返回的原生调用、host quarantine、磁盘拒写或不可确定的终态可见性，都保持 INDETERMINATE。磁盘失败条件下不能承诺无条件持久回滚，原始 checkpoint 也从未被替换。

COMPLETE 先在临时文件中完整写入并 fsync，然后在永久独占请求目录和单写入者不变式下原子 rename 发布。若任何 COMPLETE 已可见，即便 malformed，禁止新增修改或 inverse；只允许认证原终态。发布后失去确认，可通过同一目录的完整只读 readback 确认原结果；缺证继续不确定。可信目录不被另一个同 UID 进程并发替换/删除，是这里的明确前提。

发布前已成功恢复但尚无 COMPLETE 的故障记录标为 RESTORED_WITHOUT_COMPLETE，并保存新的 failure state/history/receipts；旧的未封存 RESULTS 可以描述错误发生前状态，不能被当作终态。只有 COMPLETE+全成员清单通过的 query 才返回原完成结果。磁盘拒写可能连故障收据也无法持久保存，返回值必须保留此事实。

新增测试仅有 8 个明确合成的 host 故障窗口，检查 cleanup 调度、unknown 拒绝和终态 effect fence，不重跑旧 28 项。合成 transaction 的数字不是实际 native 调用，更不证明实际参数 inverse。新冻结的 qualify_precomplete_real.py 还提供一个单独、尚未执行的真实 Q26 窗口：在 9 controller/1 patch 的 local accept 后固定注入一次 pre-COMPLETE 错误，预期再执行 2 controller/1 inverse，总计 11/2，验证完整原 gzip 恢复且 journal 仍未完成。它需要 READY 来源、精确 admission 和独立 GO，不重复旧三路径 48 调用，不新增模型、求解、DP 或训练。
