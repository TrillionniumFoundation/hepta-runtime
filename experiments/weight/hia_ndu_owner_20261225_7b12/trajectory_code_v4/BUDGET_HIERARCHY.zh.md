# 执行前嵌套预算静审

以下是原封62649源码、复用worker及本修订launcher/stage的源码审计；未执行新的限额探针或VM。完整来源逐文件SHA由SOURCE_FREEZE绑定，包括513件编译器源码。

| 层 | CPU soft / hard | wall | address space | 文件大小 | 约束与来源 |
| --- | --- | --- | --- | --- | --- |
| launcher | 5 / 100 秒 | 子阶段wait190秒 | 2 GiB | 不新增 | code_workflow.py；stage可在同hard100下把soft改90 |
| stage | 90 / 100 秒 | alarm180秒 | 2 GiB | 32 MiB | preflight.py；singleCPU affinity、PDEATHSIG，继承给工具worker |
| one-request worker | 继承90 / 100 | 每次subprocess timeout90秒且外层180/190仍生效 | 继承2 GiB | 继承32 MiB | owner/service_worker.py；不扩大父资源上限 |
| 每个context | 不独立设CPU | min(60秒,stage剩余) | 声明512 MiB | 由runner限定 | code_stage.py；最多2 candidates、512cases |
| reference child | ceil(剩余context毫秒/1000)，soft=hard，最大60秒 | 剩余context时间 | 512 MiB | 8 MiB | hia_agent_service.py 的remaining_total_ms与hia_agent_runner.py；60≤继承hard100 |
| evaluate native child | ceil(剩余native毫秒/1000)，最大10秒 | 原native budget10秒且受context剩余约束 | 512 MiB | 8 MiB | 原execution_budgets与runner；baseline/candidate按原消费规则 |
| future lease child | 10 / 10 秒 | 原context的max_native_wall_ms=10000 | 512 MiB | 8 MiB | HIAAgentService.invoke_lease使用原retained metadata context |

stage信号计时和launcher190秒边界覆盖全部上下文、分页、编译、验证和未来调用，不能把8个60秒相加当新增480秒执行许可。CPU限额是逐进程限额，不宣称100秒是全树累计CPU；实际self/children成本分别保存。

## 整数和耗尽边界

stage剩余由monotonic差值转毫秒；若≤0，在新context前拒绝。剩余为0到1毫秒会截成0并拒绝。每个context取min(60000,remaining_ms)，故其参数是正整数且不大于60000。若剩余低于native10秒，现有context schema/预算逻辑会拒绝native wall大于total；保持失败，不更改约束迁就最后一片。

现有service用max(0,(deadline-time.time_ns())//1000000)求reference剩余。runner对timeout_ms≤0直接返回未启动budget_exceeded；正数时CPU=max(1,ceil(timeout_ms/1000))。在未发生向后系统时钟跳变的执行条件下，1到60000毫秒映射到1到60秒，包含整数整秒与60000边界，都不超过继承hard100。context耗尽不会把负值变成新的正执行额度。

原service context使用wall-clock、runner的实际deadline和stage使用monotonic。不能据静态上界证明任意系统时钟回拨时的context剩余仍≤60秒；本修订不改这项既有实现。异常时钟或资源错误须产生未完成结果并保留原请求，不将其当通过。180/190秒外层边界仍有效。

共享ELF各context的metadata身份独立，虽然字节SHA相同。最后一片完成后只用其原context与receipts采用隔离slot，避免第一片context到期；future lease始终由该原metadata中的10秒限制执行，不重建或伪造context。

## 两个旧失败

v1: schema超512，已证0emit/native。v2: 两次emit成功，但首reference子进程faulted，0 completed observations、VM调用[0,512]；原service未派发native，允许记录native0。v2原stderr只留hash；嵌套CPU不兼容是源与时间约束定位，不把新解释当历史原stderr。所有旧成本和未知范围保留。


## code-v4 接续

只对已有明确未派发证据的三个剩余partition使用本层级；所有预算数值保持，旧五片从原完整回执读回核验而不执行。旧v3总成本与新阶段成本分别报告，不能用新窗口掩盖旧窗口。
