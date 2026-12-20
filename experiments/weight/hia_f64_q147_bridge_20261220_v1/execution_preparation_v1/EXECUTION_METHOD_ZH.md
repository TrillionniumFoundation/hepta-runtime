# F64 Q147 27 项原生门：执行合同

这是原 source-only 包之后的独立执行准备。原 14 源、52 compiler 均逐字不变。只在 root 完整阅读最终 worker、launcher、协议和实际 argv 后启动唯一请求。此前 source emission=1 不在此门重做；新实际 compiler/native/reference 仍为 0。

## 固定范围与实际计数

worker 调用已冻结的 fixture constructor 一次，构造 13 head + 14 patch = 27 项，按协议固定顺序执行。四个 head 正例合计 6 行，进行 4 次独立 exact-head reference；两次正 patch 各进行一个纯字节 reference。其余 21 项是固定拒绝例，不进行数值参考求解。所有 fixture、完整 expected output 和原始输入先保全，再开始编译。

首次构造同时生成两个明确标记 synthetic 的 gzip artifact，含不同的原始 gzip mtime；它们只测试 F64 字节和完整原件回滚，不是实际正 Q147 checkpoint。真正的原13452 H/参数/模型不读、不调用。

4 个独立 exact-budget 固定例与事务 core 的2个 prepare 共6次精确 F64 步长 helper 入口。事务 core 8 项检查复用 p01/p02 的实际 native snapshot/request/可信header/output记录，另加 native=0。其中7次 accept attempt（2通过、5明确拒绝）和1次 owner publisher mock；真实 owner publication/MCP=0。

使用 sys.setprofile 的纯调用入口观察器，以已冻结路径和函数名计数并施加上限；不替换任何 source/compiler 函数，不改 52 compiler。它同时记录 4 head reference 的 864 mul + 882 add，F32 widen/head helper 的上限均为 0；compiler 的一次 assembly、两次总 emit（外部一次，compile wrapper 内部重新 emit 一次）、一次 compile wrapper 均由真实入口计数。异常中保留已进入次数，不把“计划调用”冒充实际返回。

只构建一个新的 ELF，包含两个新 export。GNU ld 固定路径，最多一次 --version、一次 -shared link；20 秒总 compile wrapper 内部期限；保持原 parent-death guard。允许的 unresolved imports 为 abort/memset/memcpy；其中 memcpy 对应 patch 全验证之后的完整 head copy，无模型或浮点库 fallback。

## 每个原生调用的完整验证

调用前 durable intent 包含 ordinal、完整输入 pins、返回码期望和下一 intent 数；若进程在返回记录前消失，该项只能称“可能执行”，不得自动重试。所有 read-only 输入、完整输出、前后 canary 全字节核对。

正例必须等于完整 expected output，不归零任何字段；拒绝例必须整个 output sentinel 未改。p01/p02 的输出原字被直接传给 transaction core；没有再次运行原生编辑来生成第二份见证。

每次目标调用另外进行 3 次 fegetenv、1次 fesetenv，合计 81/27。资格门比较 MXCSR 调用前/后/恢复后一致；完整32B fenv另存原字，但不声称其所有字节相等。CTypes handle取得、parent-death prctl与目标调用分开；真正目标调用上限始终27。

固定函数入口的上限和完整成功计数还包括：fixture.all_cases=1、fixture.artifacts_once=1、synthetic gzip generation=2、synthetic JSON reads=4、synthetic head projections=4、transaction.prepare=2、transaction.accept_attempt=7、transaction.qualifier=1、transaction.owner_mock=1。所有计数必须在成功路径达到冻结值；超限或少项都会拒绝。

## 资源及进程终态

运行输出只放 /tmp/wsp601614-f64-native-bridge-run-20261220-v1；源码、协议和一次性 claim 放持久 workspace。原52 compiler直接从已有保全目录读取，不拷95MB旧binary或重建Rust。

固定 CPU8、nice15；worker与其子进程各有 CPU hard30s、AS512MiB、每文件8MiB、core0；parent在fork后限制为CPU10s/AS256MiB。child tree wall45s，outer timeout55s，异常终止收集至多5s。完整CPU资格按 worker own+reaped 与 wait4 两个累计观察各≤30s；两者重叠，不能相加。

launcher保留已资格的跨session PPID传递闭包和(pid,start_ticks)身份跟踪；GNU ld/guard启动独立session不会从观察中漏掉。50ms采样阈值不是内核累计cgroup配额；采样RSS和rusage峰值分别报告，不冒称cgroup内存峰值。正常两个command receipt是linker完成证据；未知或异常时只对观察过的身份终态作保证。

/tmp至少32MiB空闲，持久回执区至少1MiB。preparation Library实际保存成功、原字与xattr核对的回执必须在任何child启动之前就绪。

## 临时卷丢失不能触发重试

持久目录 f64_bridge_execution_claim_v1 在任何fork前 create-only，并写CLAIM。它不会被launcher删除。即使/tmp在环境重连后被替换，已有持久CLAIM仍阻止第二次启动。claim存在或未知执行只能同key只读对账；不能换key重跑27项。

终态小文件（worker RESULT、CALL_RESULTS、LAUNCH_RESULT）另镜像到持久claim目录；完整ELF、所有输入输出和日志随后立即归档并存Library。镜像资格与数值门分开：若镜像失败，LAUNCH_RESULT的数值结论原样保留，独立PERSISTENT_TERMINAL_MIRROR记录失败，launcher整体非零返回提醒保全；禁止重新运行数值工作来补证据。

## 结论限制

本门通过最多说明新 F64 原语与typed transaction core在这27个固定案例下工作。原始13452 H来源的独立审计由root负责；该输入来源审计与本功能门分别保存，不在此门重跑。

完整实际checkpoint保存H上的7批head和原argmax动作身份核对是下一个独立冻结请求。它通过后，才可根据既有有限DAG价值转移定理讨论复用原33world/66law值，避免新DP。当前不运行该实际映射，更不执行新H/Actor/optimizer/训练。

真实Rust/MCP owner的原子发布、quota、journal、取消后fence和生产接入仍待实现/资格。此门的publish callback仅为可调用接口和一个明确的失败mock，不把它称为已完成系统集成或crash recovery。
