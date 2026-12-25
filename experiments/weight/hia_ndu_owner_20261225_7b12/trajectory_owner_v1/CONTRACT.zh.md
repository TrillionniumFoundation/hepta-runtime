# 原生轨迹状态转换与已有 owner 接线

## 实际接口

已读 `hepta-runtime@4e0225bf4d426743ee800189d326e4d68fed0a59` 的 AGENTS、tool-authoring、architecture、`src/mcp/hia_contract.rs`、`hia_provider.rs`、`hia_tool_catalog.json` 与 `docs/HIA_AGENT_NATIVE_MCP.md`。十二工具是原十一工具加 slot_status，没有通用的未来 invocation MCP 方法。本次不改这些源、不改在线配置、不推定安装能力。

未来执行复用原封 `Hepta@62649f3b05e84ef1309837de52958ca6df8fb923` 的 `hepta/hia_agent_service.py::acquire_slot/invoke_lease/release_slot`。代码先走现有导入、Core admission、emit、encoding、有限 evaluate 和隔离 slot adoption。这个 adoption 只发布隔离代码版本。

新增 `NativeTrajectoryOwner` 复用原 `root_lottery_v1/lottery_owner.py` 的完整模型/两策略/质量门、一次根抽样、参数发布和 fenced recovery；`action` 与 `complete_action` 的确定性状态决定改由真实 HIA 结果驱动。宿主仍负责全哈希、物理 owner、原 generation/epoch、锁和 SQLite。不能把 Python/SQLite 持久化计作 HIA 原生实现。

## 三字 ABI

`hia_lottery_trajectory_v1(u64 state,u64 event,u64 edges)->u32`。没有数组、指针、堆、递归、随机或外部 I/O。packed word 不是图身份或执行权限证明。

| 字 | 位 | 定义 |
| --- | --- | --- |
| state | 0–8 | 当前 node，0 到395 |
| state | 9–11 | tick，0 到6 |
| state | 12–14 | cursor，必须等于tick；本域从tick0根开始 |
| state | 15–20 | legal mask，只允许49、51、55、59 |
| state | 21–23 | 完整策略选定的action，0 到5，必须在mask中 |
| state | 24–25 | episode phase：0 ready；1 done；2 fenced；3 unknown |
| state | 26–27 | ticket phase：0 none；1 issued；2 complete；3 unknown |
| state | 28–63 | 保留，全零 |
| event | 0–1 | opcode：0 issue；1 complete；2/3拒绝 |
| event | 2–4 | expected cursor，必须等于当前cursor |
| event | 5–13 | child，0 到395；511表示无child |
| event | 14–16 | child tick；无child时为7 |
| event | 17–63 | 保留，全零 |
| edges | 0–8、9–17、18–26 | 三个child槽；未使用槽为511 |
| edges | 27–28 | count，只允许0、1、3 |
| edges | 29–63 | 保留，全零 |

tick6 当且仅当mask49。action0/4/5为终止，count必须0；action1/2/3为continuation，count必须1或3。有效child小于396且互异。全图所有边的tick+1关系由完整closure核验；内核还独立检查实际观察child的tick+1，不从编号猜时间。

issue只接受ready/none、没有child，返回原node/tick/cursor与issued。complete只接受ready/issued；终止必须没有child，返回done；continuation必须命中完整selected edge集合，返回child及tick/cursor+1。

成功输出低8位为0，node在8–16，cursor在17–19，tick在20–22，action在23–25，done在26，ticket状态在27–28，29–31为零。拒绝输出只有错误码，没有payload。按顺序：1=state/动作/时间域；2=event；3=edges；4=非ready；5=ticket阶段；6=过期cursor；7=错误观察/终止。非准确整数在ABI边界拒绝，不接受float/bool转换。

## 原请求、票据与恢复

Agent调用owner方法，不能提交packed words来选择图。输入来自原33工件完整bundle、approved generation、完整396字safe/global策略、episode与ticket；E6仅作质量预算锚。owner/source/native qualification/图/episode/ticket全身份进入原request。调用前后和提交前重新核验closure与原episode字节。fenced generation不能交付或完成行动；普通新发布不取消仍approved的旧在途generation。

单SQLite事务先写pending与issuing/completing，再写native INTENT、取得原租约、写DISPATCH、执行、保存INVOCATION、正式release和完成回执。状态改变最后单事务提交。node/cursor/done来自native返回。没有完整native返回与release就没有成功ticket或推进。

同key同参数的完成重放不执行。pending只观察原INVOCATION/RELEASE/COMPLETION；三者齐、身份一致、episode/ticket未变时可提交原结果，0新执行。缺证保持UNKNOWN，不能重发。错误child可用新completion request_key更正；原key不能改child。每episode至多一张未完成ticket，并发者受同一物理owner锁控制；完成ticket不能被新key再次消费。

可重复嵌入接口：`action(episode,key,expected_cursor)`、`complete_action(ticket_key,child,request_key=stable_key)`、只读`transition_status(kind,key)`。返回均有`external_dispatch_authority:false`；实际外部行动终端消费仍需独立接线，本地票据不能绕过运行时权限。

## 有限资格与成本

复用原PROGRAM SHA `704b98950580cdff49f406718e6411b5b2265a9848897fdb3184de7f43ac52c8`。完整396节点、所有合法行动issue/complete及437边进入同一矩阵；另覆盖全部高位、非法node/mask/tick/action、重复边、阶段、ticket、cursor及错误child/tick。0新Actor/DP/梯度/世界/权重。

本次scalar VM保留原1M-step上限；不使用foreign buffers，也不改其64KiB/10M-step合同。本多分支程序不声称进入旧64-op Safe Core refinement域，不跑SMT，不将有限一致性当全域机器码证明。native矩阵、正式future lease和宿主故障分别计数。图夹具不是随机episode或payoff模拟；真实父初始化与OS根抽样另计。source/INTENT外部保全后唯一dispatch；未知成本保留null，纯kernel CPU不虚构。

实际当前MCP控制端的本地artifact工具与配置的Linux HIA worker是两个权限/主机边界。root观察到当前控制端scoped-directory的Linux拒绝，不会被本地Linux executor上的本次资格覆盖。本次不调用当前MCP的目录、权重patch或HIA工具，也不把源码F64支持当部署能力证明。
