# 轨迹 reducer：既有 512-case 上限下的完整代码资格

这是独立 code-v2 输入分批修订。原 `trajectory_owner_v1` 的源码、原请求、完整拒绝回执和 CPU/wall 成本原样保留：原工作负载 3,773 条被现有 `hia_context` 的 512 条上限拒绝，尚未导入任何程序、emit 或执行 native。新修订不能把这次拒绝当成功，也不是重发旧请求。

原 `transition.hia` 的完整 SHA 为 `7c584462194d1255701c145a1f1835c71e2b0875bbe72d551a316f32b20896d6`。原 3,773 条 workload、标签、参考值、396 节点/437 边覆盖和 16 个未来 lease 用例全部逐字保持。只按索引把完整矩阵切为 8 个连续、互不重叠、至多 512 条的上下文，最后一片 189 条；本次不重新调用 Python reference、Actor、DP、梯度或新世界。

每片仍使用原封 62649 编译器及现有 HIA worker：context、两次 import、Core admission、两次 emit、encoding、有限 evaluate。所有可执行或可变工具继续经过原 one-request worker 和原身份 envelope。只有 `hia_read` 分页走同一持久库的现有 `HIAAgentService.call`，仍由原 ToolClient 校验 schema、记录每个请求，并由原 Session 检查连续分页、完整内容 SHA 和上界；不自创编译器或 native loader。

全部 16 次 emit 的完整 ELF 字节 SHA 必须相等。全部 8 片实际 baseline/candidate VM 和 native 必须逐值匹配原冻结 expected；不能因为同源而推定机器码相等。正式隔离代码 slot 只在全矩阵完成后采用第一片的原始 artifact、context、evaluation 和 verification receipts。随后用原 `acquire_slot/invoke_lease/release_slot` 执行 16 个固定未来用例；不确定的 native child 不伪造 release。

原总资源界保持：单 CPU affinity，stage CPU soft/hard 90/100 秒，aggregate wall 180 秒、外层 190 秒；每上下文 wall 至多当前 aggregate 剩余时间；每 native child 10 秒/512 MiB。scalar VM 仍 1M step；无 foreign buffers，原 64 KiB/10M-step buffer profile 未改变。目标上界为 16 emits、7,546 VM 和 7,562 native calls。调用数不是进程数；纯 kernel CPU 未独立测得就为 null。若既定上限不足，则保留实际已完成片和原未知区间，不扩限、不自动重跑。

三字 ABI 与状态/游标/ticket 拒绝语义沿用原 `trajectory_owner_v1/CONTRACT.zh.md`。本修订只资格代码；`scalar_bridge.py` 和 `trajectory_owner.py` 不在本次执行源集合中，必须在实际 code qualification 已知后另行冻结、故障资格。宿主身份检查、全图 hash、SQLite 持久化不计作 HIA 原生。当前 live MCP 控制端、Linux 目标 worker 和本地隔离 embedding 是不同能力边界；本次不改安装、catalog、权限或生产 slot，也不授予实际外部行动权限。
