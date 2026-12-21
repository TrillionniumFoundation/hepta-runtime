# Restricted Joint196 MCP：focused21 R2 的真实编译超时

R2 没有完成新 MCP 接入资格。冻结的 Cargo 360 秒墙钟预算耗尽，driver 对自有 Cargo 进程组执行 SIGKILL 并回收，原结果永久保留为 failed。该原因由原 receipt 明确记录，不能把 `-9` 猜成 OOM，也不能把编译尚未完成说成 21 项测试失败或通过。

R1 的 `json!` 宏语法错误已在 R2 只加一对括号修复。R2 保持 726 项完整源、21 个原断言、production 关闭、原服务二进制、Cargo 命令和全部预算。此次 stderr 记录依赖与主 crate 仍在编译，stdout 为空，未观察到测试二进制启动。所有日志完整；终态 726 项源码、runtime 与两份原 server 的身份检查均通过。

Cargo 墙钟 360.26123975776136 秒，driver 墙钟 392.2987033398822 秒，外层 394.9739751331508 秒。回收子进程 CPU 461.507082 秒，driver CPU 13.011193041 秒；cgroup 的 475.414966 秒与前两者重叠，不能再相加。加上 R1 的对应子进程与 driver 成本累计为 496.590208517 秒；准备、回读、先前 Rust11 和原 owner 的成本保持其各自账本。

没有新 server build/start/installation，没有 HIA 调用、模型 forward、Actor、DP、优化器或 owner mutation。已有原 owner/stdio 与 Rust11 资格不因本事件被改写；四个新增受限 Joint196 MCP 路由的集成测试仍未闭合。必须另行明确新事件与计算预算后才能继续，不能在 R2 目录自动续跑或改写失败。

公共目录保存原源码清单、最小测试修复、脱敏后的 Cargo stderr 与完整计数。完整原协议、原始日志、release、前后身份和预运行包在授权用户的私有证据中保留。
