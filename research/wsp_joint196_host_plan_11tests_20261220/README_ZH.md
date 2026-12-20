# Joint196 host Rust 计划接口：11 项隔离资格通过

一次冻结的离线、锁定依赖 `cargo test --lib joint196_` 已完成，恰好11项通过、0失败、0忽略；其余2,869项被过滤，不作全套CI声明。原始driver、systemd inner guard和outer终态均通过，722项源码及固定runtime输入在原driver前后完成校验。八项原owner/core/lock及两个原服务二进制保持不变。

## 实际新增能力

三个Rust模块提供已核验Joint196家族的语义目录；把完整196字投影成固定Belief49与可编辑Q147；将每个Q变化定位到动作、原张量、行列或偏置；绑定目标/路径约束、设计和问题身份、原协议、保存价值证据；直接产生既有typed gzip owner的PatchRequest和RestoreRequest。精确线性检查器使用BigInt比较所给binary64字的有理数解释，保持严格平局、次正规数和抵消情形。

11项fixture覆盖上述语义/字保护、完整头长度/有限性/身份拒绝、跨候选证据、非法或重复目标、约束来源进入计划身份、原owner subject的逆请求绑定，以及精确线性抵消、最小次正规数、非二进制RHS、常数平局和非法坐标。TEST_STDOUT保留原始测试输出；RESULT_PUBLIC为去除私有位置的明确聚合，并绑定原完整终态SHA。

这批测试只调用host Rust函数和原owner类型，没有真实owner写入、HIA、Actor、head、模型、DP或优化器调用，也没有安装新server或MCP planner路由。原服务二进制不包含此次新模块，不能把lib-test编译说成生产安装。host精确checker也不是HIA原生求解器，手工确认的目录不代表自动理解任意模型电路。

## 冻结与执行

完整准备包和root release补包均先于执行保存Library。隔离源码来自原719项MCP R4基座，仅在独立复制中修改模块声明并新增3个源文件，形成722项闭包。完整原源码、物理路径协议、release、准备回读、一次执行journal和完整终态均进入私有完成证据；公开protocol是逻辑路径转录，不能冒充任意目录可直接执行的原协议。

监督使用原byte-identical owned_mcp_guard：命令360秒、driver400秒、inner systemd450秒、outer h480秒；affinity0/1、CPUQuota200%、MemoryMax8GiB、KillMode=control-group。实际inner属性逐项通过，未触发清理或重试。

## 成本

Cargo编译与测试命令wall213.8812661669217秒，driver wall217.32575793983415秒，outer wall218.67717241495848秒。回收子进程CPU229.047727秒，driver CPU2.89322866秒；systemd报告inner cgroup总CPU233.069秒。这些是相互包含的不同观察口径，不能相加。fixture执行本身stdout报告0.02秒，不能用它替代完整编译成本。

RUSAGE最大子进程RSS为5,269,024KiB；systemd另外报告其计费内存peak243.5M，两者口径不同，均保留原值。两条非致命编译warning也保留：原有未使用receipt方法和新增字段native_HIA_calls的命名warning，没有通过事后改源或重跑删除它们。

原成功终态之后，一个额外的只读hash回读任务遇到launch_unknown，未取得成功回执；已按原身份fence为retired_unobserved，历史执行/CPU仍未知，不记作0，也不声称独立远端audit成功或进程静止已证明，没有换key重放。该可选任务不运行test/compiler/HIA/model，也不改原源码；它没有改写前述原成功事件。完成包保留此事件与管理回执。此次没有归档大型lib-test二进制，也不声称取得其成功字节回读；完整源与原编译/执行回执已保存。

## 继续保留的科学边界

保存的all49/连续theta结论只绑定相应已曝光设计；Fresh6的实际回退仍成立。所有quality_admission与global_NDU_promotion保持false。计划准备不重新计算完整约束或价值；真实gzip/head/non-Q、步长及原子事务门仍由原owner执行。若继续接入MCP，应使用operator-owned approved evidence登记，不能让Agent自行提交其“核准证据”。任何新模型、世界或权重方向仍需单独冻结和验收。
