# 从原生轨迹核到可重放的权重 owner

本增量把旧 root-lottery owner 的动作发放和观察完成接到真实 HIA 代码 lease。`NativeTrajectoryOwner.action` 与 `complete_action` 通过同一已资格机器码决定状态、游标、终止和 ticket 消费；宿主验证完整图、两策略、模型、源、物理 owner 和 generation 身份，并将返回结果持久化。没有新增线上 MCP 工具，也没有改变编译器、已有 VM 上限或生产参数。

## 已完成的实际结果

代码资格覆盖 396 节点、437 continuation 边：3078 个合法案例与 695 个拒绝案例，共3773项。baseline/candidate 共7546 VM和7546 native 调用逐项一致；16份独立 emit ELF逐字相同，额外16次正式 future code lease 通过并释放。观察到最大232 VM steps，静态保守上界245，原1,000,000-step cap不变。它是有限原图矩阵资格，不是全2^192输入域的 lowering proof。

独立冻结的 owner 阶段完成33次真实 native：13次沿用参数patch/两law质量门/根selector，20次新轨迹核。33个正式lease全部释放，27项检查通过。三个实际根episode各只取一次6字节OS draw；本轮primary draw实际选到safe，完整轨迹长度L=1。WAIT/READ/RESET覆盖来自明确标记的原global固定节点fixture，不能称额外随机episode或质量样本。

真实 primary 参数被旧已知law门接受；下一k48格点被拒绝且当前版本不变。随后只在新隔离owner内故意破坏已发布参数字，原owner先fence，再重新验证完整safe-k0父并发布generation4/epoch5。丢回复冷重放均0新native。恢复对象是support-safe完整域，不是E6策略；预算锚E6、事务父safe-k0、learned主J的角色保持分明。独立law的J比safe父更差仍是原事实。

## 可复用入口

`ScalarLeaseBridge` 绑定原代码资格和已采用的准确ELF，用现有`acquire_slot/invoke_lease/release_slot`。首次调用保存INTENT、LEASE、DISPATCH，返回后保存原INVOCATION和RELEASE。相同身份只观察已有回执；原调用不完整时不重发。未确认child termination不释放其scalar lease。

`open_trajectory_owner` 要求完整`Bundle`、`QualityAuthority`、原`NativeBridge`、完整implementation与新`ScalarLeaseBridge`。它不隐式迁移旧数据库，复制物理目录不会获得原owner身份。

```python
# 这些对象必须来自已验证的原bundle、源码及代码资格。
owner = open_trajectory_owner(owner_root, bundle, quality, native,
                              implementation, save, trajectory, create=True)
owner.edit("init-safe", {"generation": 0, "epoch": 0}, parameter(0), initialize=True)
current = owner.current()
owner.begin_episode("episode-1", current["current"], WORLD_SHA)
ticket = owner.action("episode-1", "ticket-1", 0)
receipt = owner.complete_action("ticket-1", observed_child,
                                request_key="completion-1")
```

`observed_child` 必须是原完整图的合法后继，终止动作必须为None。一个未完成ticket阻止新键绕过它。原native拒绝后的观察可以用新完成键纠正；原unknown只能沿原键观察。`transition_status`不提交或计算转移。所有ticket明确没有外部dispatch权限，示例不接broker或生产服务。

## 故障与边界

实际检查了native返回后丢回复、owner已提交后丢回复、native后完整图替换、dispatch前中断、请求重绑定、复制物理DB、独立连接file-lock排他、一次消费、恢复后的旧generation票据。两条注入的pending请求保持原记录，没有制造已执行完成。并发范围是本地独立连接，未证明分布式外部动作恰好一次。

阶段CPU计量：owner及等待的后代16.735131秒，launcher另0.058568秒，wall17.126902秒。纯native kernel CPU未测，保持null。代码资格四阶段合计306.037301 CPU秒，launcher另1.902933秒，wall310.009359秒；包含失败成本，但不含准备、审阅、归档。不能用kernel微秒声称整体加速。

旧code-v1因3773超过单context512而0执行拒绝；v2参考子进程失败保留VM[0,512]未知、native0；v3完成前2560后正式拒绝下一context；v4只执行明确未派发的1213余项，不重复已完成前缀。原未知和各预算失败均保留。新owner90/100 CPU、180/190 wall、2GiB AS，原native10秒/512MiB，没有扩大cap。

## 证据与剩余接口

`CODE_QUALIFICATION_PUBLIC.json`记录完整代码矩阵；`OWNER_QUALIFICATION_PUBLIC.json`记录实际owner结果；`OWNER_RETAINED_AUDIT.json`对原33个返回/释放回执作独立文件检查，0新执行。完整私有包保留源、模型/策略/PMF、数据库、原代码store和工件，位于Library，公开`CUSTODY_PUBLIC.json`只给hash/成员数。把其复制到新物理路径只恢复取证字节，不授予原owner执行权。

持久化、图解析和I/O仍在Python/SQLite；HIA实现的是实际轨迹决策和既有参数数值核。现装MCP平台/catalog与隔离62649不同，尚未把这些typed owner入口注册到现装agent工具，也没有外部I/O执行票据、全encoder原生执行、总体质量或生产promotion资格。本包不把上述未闭合接口算作完成。
