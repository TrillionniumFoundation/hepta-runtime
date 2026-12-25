# code-v4：只接未派发的1213条，复用已完成五片

# 轨迹 reducer：既有 512-case 上限下的完整代码资格

这是独立 code-v3 嵌套限额修订。原 `trajectory_owner_v1` 的源码、原请求、完整拒绝回执和 CPU/wall 成本原样保留：原工作负载 3,773 条被现有 `hia_context` 的 512 条上限拒绝，尚未导入任何程序、emit 或执行 native。新修订不能把这次拒绝当成功，也不是重发旧请求。

原 `transition.hia` 的完整 SHA 为 `7c584462194d1255701c145a1f1835c71e2b0875bbe72d551a316f32b20896d6`。原 3,773 条 workload、标签、参考值、396 节点/437 边覆盖和 16 个未来 lease 用例全部逐字保持。只按索引把完整矩阵切为 8 个连续、互不重叠、至多 512 条的上下文，最后一片 189 条；本次不重新调用 Python reference、Actor、DP、梯度或新世界。

每片仍使用原封 62649 编译器及现有 HIA worker：context、两次 import、Core admission、两次 emit、encoding、有限 evaluate。所有可执行或可变工具继续经过原 one-request worker 和原身份 envelope。只有 `hia_read` 分页走同一持久库的现有 `HIAAgentService.call`，仍由原 ToolClient 校验 schema、记录每个请求，并由原 Session 检查连续分页、完整内容 SHA 和上界；不自创编译器或 native loader。

全部 16 次 emit 的完整 ELF 字节 SHA 必须相等。全部 8 片实际 baseline/candidate VM 和 native 必须逐值匹配原冻结 expected；不能因为同源而推定机器码相等。正式隔离代码 slot 只在全矩阵完成后采用最后一片的原始 artifact、context、evaluation 和 verification receipts；这是为了避免第一片 context 的60秒期限在全矩阵结束前已到期。全部16份ELF字节仍必须相等。随后用原 `acquire_slot/invoke_lease/release_slot` 执行 16 个固定未来用例；不确定的 native child 不伪造 release。

原总资源界保持：单 CPU affinity，stage CPU soft/hard 90/100 秒，aggregate wall 180 秒、外层 190 秒；每上下文 wall 为 min(60秒,当前 aggregate 剩余时间)，保证 reference runner 按该剩余时间取整的 CPU≤60秒≤继承hard100；每 native child 10 秒/512 MiB。scalar VM 仍 1M step；无 foreign buffers，原 64 KiB/10M-step buffer profile 未改变。目标上界为 16 emits、7,546 VM 和 7,562 native calls。调用数不是进程数；纯 kernel CPU 未独立测得就为 null。若既定上限不足，则保留实际已完成片和原未知区间，不扩限、不自动重跑。

三字 ABI 与状态/游标/ticket 拒绝语义沿用原 `trajectory_owner_v1/CONTRACT.zh.md`。本修订只资格代码；`scalar_bridge.py` 和 `trajectory_owner.py` 不在本次执行源集合中，必须在实际 code qualification 已知后另行冻结、故障资格。宿主身份检查、全图 hash、SQLite 持久化不计作 HIA 原生。当前 live MCP 控制端、Linux 目标 worker 和本地隔离 embedding 是不同能力边界；本次不改安装、catalog、权限或生产 slot，也不授予实际外部行动权限。


## 保留 code-v2 原失败与预算修正

code-v2 首片的两次 emit 均完成，ELF 21928 B、SHA d14de9ab73bb57bf5b5708c24461da3e36d6787a2797019f94d50daea0788bbc 完全相同，Core admission 与 encoding 均通过。随后 baseline reference child faulted/exit1，0 completed observations；VM调用保守记[0,512]。原 service 未派发 native，故 native=0。其原stderr只留SHA，不能将当前源级解释冒充恢复的原traceback。完整原源、请求、结果和成本均已Library保全。

源级定位为父stage hard CPU100秒与原context剩余约177秒不兼容：既有 runner 设置child CPU=ceil(remaining context wall)，不能提高继承hard limit。本次每context收紧60秒、最后一片原context采用代码，总180/190秒及native10秒/512MiB保持。完整预算层级、耗尽与整数边界见BUDGET_HIERARCHY.zh.md；未修改compiler、runtime或旧请求。系统wall-clock异常不在静态无回拨上界证明内，失败保持未完成。


## 本次独立接续的具体范围

code-v3 原180/190秒阶段已终止，前五片[0,2560)全部通过（5120 VM、5120 native、10份相同ELF），随后第六片原context因total wall小于native10秒被正式拒绝。原worker70返回E_HIA_BUDGET完整终态，源码顺序证明该片尚无import/emit/evaluate，最后两片也未请求。不能把有dispatch但无终态的case用于本接续；这里没有这种新未知范围。code-v2历史VM[0,512]仍另列。

本次只执行原part5、6、7，即[2560,3773) 1213条；6次新emit、2426次新VM、2426次新native，最后16次future lease，总新native2442。旧五片不重跑、不重做Python reference。prefix_evidence只逐文件核验原995件完整包中的执行证据、完整VM/native返回和原workload expected。读回数值比较不是新的VM/模型推理。

全矩阵8片共有7546 VM、7546 native，连同future为7562 native；这些是跨阶段合计，不能冒称v4自身执行次数。全部16份共享ELF逐字相同后，才可采用最后一个新context及其原receipt。原v3 stage+desc CPU172.520476秒、wall174.855066419秒和launcher1.09447145秒保留；新阶段原样保留90/100CPU、180/190wall、context60、native10秒/512MiB，不增限。旧prefix完整包Library ID和SHA进入PREFIX_INPUTS；新源与INTENT也必须先外部保全。
