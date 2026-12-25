# 既有 weight session 的类型化 generation 入口

## 源和目标

基线是 hepta-runtime `4e0225bf4d426743ee800189d326e4d68fed0a59`。已逐 Git blob 核 weight.rs、weight_native.rs、weight_config.rs、server.rs、worker Session/Dispatcher 和 artifacts/errors。原 AGENTS、架构和工具开发规范保留在 reference。候选文件只在本研究目录；没有改安装态、配置、旧 owner 或生产权重。

本次增加类型化 `weight_generation` MCP 方法，并委托给原 `weight::call(WeightOperation::Generation)`。原 profile、配置摘要、session/request ID、效应 owner fence、请求预算、Unix client、durable job、status/read 全部复用。原 generic weight_call 也走相同 generation 参数验证。native Rust client 的闭合操作列表相应追加；不增加第二个调度器。

worker 默认不绑定任何 generation authority。新 Session.bind_generation 只供受信进程内嵌入，不是 open/call 参数，也不从 JSON 导入类、代码、path 或 callback。它要求绑定原 session、provider model/backend、完整 owner、LoadProfile、原生 reducer 和质量 authority 身份。摘要只是绑定描述；源 admission、完整字节验证和执行权仍由原 owner 建立。没有配置安装这条可信绑定路径时，端点返回 GENERATION_UNBOUND。

绑定后 session 进入专用 generation 模式，只开放 generation、历史 artifact query 和 close，避免旧 probe/patch 继续使用过期 provider.module。新 generation 返回的也不是执行 ticket。完整模型 dispatch 的 generation ticket 接入仍是后续独立工作，不能靠修改 provider 指针宣称闭合。

## 请求域

参数只有 domain=pocket_six_f32_v1、原 binding SHA、一个带 kind 的闭合 command，以及原 timeout。命令为 inspect、observe、prepare、load、validate、publish、fence、recover_parent。prepare/load/validate/publish/recover 指向原 transaction ID 和原 inspect 返回的 expected descriptor。expected 包含完整 head SHA 与十进制字符串 control_word，禁止浮点阈值、JSON 精度损失和非规范前导零。无模型路径、raw weights、true quality、native facts 或 caller authority 字段。

validate 只消费绑定时已冻结的原科学证据。实际两份 144-call 候选仍是 false，本补丁没有改其 quality_receipt.py。fence 的 reason 只表示明确的隔离工作流请求，不伪装成科学质量失败。完整 SixTensorJournal、已验证父和同一 factory 由可信 adapter 固定，Agent 不能选择。

## 不确定性与旧 Dispatcher

现有 Dispatcher 会在调用前创建原 pending，再写 done；这一边界保留。新增 GenerationPending 明确表示原效应未取得权威完成：返回受控 UNKNOWN，但不生成 done，并立即把原 pending 加入内存 hold。除有限 inspect/observe、原 query 和 close，后继计算拒绝。掉电后也由原 pending 恢复这一 hold。既有 completed replay 先返回原 response，零重复调用；改变原 request body 仍冲突。

只有受信 executor 明确确认“不发布的完成拒绝”才能用 GenerationRejected。这不等于零成本，native 谓词或新实例加载可能已经执行，计数由原回执承担。进入 executor 后的普通异常、结果无法序列化、结果身份变化不能落成已完成失败，统一保留 UNKNOWN。硬 kill 无 completion 也不自动重跑或释放 lease。

## 有界 HIA reducer

新 ABI 为三 u64 输入、一 u64 输出，函数 hia_weight_generation_v1。不使用 buffer、模型 forward、堆分配或循环；HIA 做有限 phase、expected state、事实掩码和计数边界判定。宿主做完整 source/model/quality/graph 字节验证、IO 和单 SQLite 提交。把这些宿主步骤称为原生计算是不正确的。

第一个字低 4 位是 phase：active=0、prepared=1、loaded=2、qualified=3、fenced=4、unresolved=5。位 4..31 是最近已保留 generation，位 32..59 是最近已保留 epoch；位 60..63 必须零。这里是单调分配计数，不一定是当前已发布模型版本，后者由完整 head SHA 单独绑定。二者各限 [0,2^28−1]，不把原 u63 owner 的域静默截断。

第二个字是相同布局的 expected word，必须与第一个完整相等。第三个字低 8 位为 opcode 1..7，位 8..19 为事实掩码，位 20..63 必须零。事实只能由受信 adapter 在完整字节/原日志验证后构造，wire 不接受该字段；单个 packed word 本身不证明身份。各 opcode 要求精确掩码，拒绝缺位、额外位和允许/拒绝质量矛盾。

prepare 在 active 上保留新 generation/epoch；load 将 prepared 的计划状态变为 loaded；两种 validate 分别变为 qualified 或 active；publish 只允许 qualified；fence 可阻止 active/prepared/loaded/qualified/unresolved 并单调增加 epoch；recover_parent 只允许 fenced 且没有未决 pending，保留新的 generation/epoch。返回的是条件成立时的下一状态计划，不是模型已经加载/发布的回执。实际效应和结果仍必须在原 owner 中完成、复查并持久化。

失败以位 63 加错误码 1..6 返回，其他 payload 必须零；成功的高 4 位零。错误优先级为状态域、expected 不同、control 域、phase 不合法、事实集合不同、计数耗尽。所有加法和位移都有先验界，不能通过提高原 VM 上限解决。

## CAS 与 source adapter

新 `six_tensor_endpoint.py` 复用原 SixTensorJournal 和完整 false-quality 投影。`generation_journal_cas.py` 是原 v3 journal 的独立新 revision；精确差异只为六个原 mutation 加可选 admission，并在其原有第一个 SQLite `BEGIN IMMEDIATE` 内复查完整 descriptor。原 v3 文件不改，未传 admission 的原合同不变。descriptor 同时覆盖 head、两个分配计数、完整 pending record 与 published record；这样即使另一个进程完成 prepare/reject 后 head 值恢复相同，旧计数提案仍在写 intent 前拒绝。没有新增数据库或表来替代原 owner。

native proposal 在这次 CAS 前完成，期间可能已消费一个原生子进程。CAS 失败因此不能算零工作。adapter 未取得原 owner 完成则传播 UNKNOWN；实际完成的 fresh discard 是明确拒绝，完整费用由原回执计账。三字 ABI 不包含图或模型哈希，只有完整源/slot/请求绑定的 host adapter 可以创建 in-process NativeAdmission。Agent wire 无这个类型。

`Dispatcher` 保留原 pending/done；额外覆盖 executor 返回后 response 编码失败及 done 持久化失败的窗口。这些窗口在同一活进程也设置 hold，不能等到进程重启才阻止下一个计算。只有执行前的闭合 GenerationPrecondition 或已确认的 GenerationRejected 能写完成拒绝；executor 伪抛前置异常仍按 UNKNOWN 处理。

源审确认旧 `TorchProvider` 检查所有参数 device=CPU。新 adapter 不改变这项限制，也不把 ROCm 接收器搬到 CPU。默认 worker 因而继续 UNBOUND；未来配置过的受信 embedding 必须已经持有完全相同的 receiver 对象，并通过原 load profile/owner 绑定。完整 installed provider admission、发行与 registry 配置仍未通过本次研究资格。

## 固定资格范围

目前只恢复和编写源、生成差异与 HIA 文本；没有新 Rust 编译、HIA 组装/emit、VM/native 或 Torch/model 调用。后续先冻结全部源、已有 compiler closure 和唯一资格预算，存 Library，再由 root 独审放行。Runtime Rust 的完整门需按 AGENTS 在原配置 dev 主机运行，缺少该环境时只能明确报告未测，不能用离线 Python/HIA 通过替代。

冻结菜单分开记录：Rust schema/委托源码（完整 Rust gate 仍未执行）；复用真实 Dispatcher 的结构、历史重放、done 故障和 UNKNOWN hold 资格（provider/executor 是显式无模型 fixture）；SQLite metadata CAS 反例；新 HIA reducer 的 226 个独立表例。正式 HIA baseline/candidate 是同一新代码，因此计划 452 次 native、452 次 VM；再用原 owned-slot API 做 10 次标量提案与 2 次零新 native 的完成重放。原 owner 每次释放都必须取得其正式回执。

唯一资格不加载 Torch、真实 checkpoint 或旧 72/144 样本，没有新模型 forward、梯度、RNG 科学抽样或模型 publication。`six_tensor_endpoint` 的真实 ROCm 效应仍仅源码审，不能把结构 fixture 算成真实 adapter 执行。原生控制 slot adoption 只发布隔离代码，不是模型权重采纳。原真实两候选质量 false 不变。

固定预算见 PROTOCOL：新配置 Linux 资格主机、一个继承 CPU，父 stage 与 driver 同进程 hard CPU120秒，stage wall20秒、driver wall149秒、外层180秒；HIA context90秒，单 native child5秒，原512MiB child memory、64KiB/10M-step VM不提高。记录 staging/self/child/host墙钟及原 guard 重组装费用。缺完成或硬 kill 保留原身份 UNKNOWN，不重派。正向质量 publication 与发布后模型恢复需独立真实质量或明确 fixture 合同，本菜单不资格这些分支。

## v2 关闭路径修订

v1 在执行前源审中停止，资格派发、native、VM、模型调用均为零；原 freeze、完整包和停执行记录保留。v2 不改 HIA、226 表例、CAS 或原生菜单，只修订原绑定的关闭生命周期及对应结构反例。

关闭开始即设置 Session.closed，禁止模型工作；原 owner 尚未确认清理时不清 binding、不设置最终 detached。原生 owner 的关闭回执确认后缓存，provider.close 若无返回则保留 UNKNOWN，不因换一个请求 ID 自动再次调用 provider.close。两者完全确认才清引用。serve/stdio 为这个原 closing binding 保留历史观察，所有新执行仍拒绝；idle/EOF 不会暗中重复关闭。历史观察只读原日志与原 owner 状态，不重新载入模型、不产生执行 ticket。更细状态表和范围见 CLOSE_LIFECYCLE.md。

这里对原服务循环只做源码修改与生命周期 predicate 资格，菜单没有启动 Unix socket/stdio 进程，也没有 installed MCP 或 Runtime Rust 构建。结构 fixture 的“原 owner 后来确认关闭”不能替代真实模型正质量发布或发布后恢复。
