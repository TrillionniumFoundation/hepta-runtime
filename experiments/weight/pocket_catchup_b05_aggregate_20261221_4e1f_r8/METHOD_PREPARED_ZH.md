# R8：以同一存活研究 unit 的类型化 D-Bus 属性作环境文件门

状态为 prepared-only，未授权执行。R6 与 R7 的零编译、零分类失败永久保留，不追认通过。R7 原 stdout 在 systemctl 259.9 的 `show --all` 下仍省略 EnvironmentFiles。独立只读活 unit 探针同时核对 loaded/active、unit Id 和 /proc/self/cgroup，观察到 CLI 缺键而 org.freedesktop.systemd1.Service 的只读属性为 a(sb)，实际 Get 返回 `a(sb) 0`。探针不是原失败 unit 的事后状态恢复。

新 guard 保留原资源、cgroup、终止规则，并显式要求同 unit loaded/active/Id 相同。随后用 Manager.GetUnit 解析同一名字的对象，再读取 Service.EnvironmentFiles。两个原始响应在解释之前以私有 metadata 保存；非零返回、stderr、超界响应、无效对象、未知类型、缺失属性或非空数组均拒绝。仅实际类型 a(sb) 且零项通过，结束时再次核自有 cgroup 未变化。没有缺键等于空值的分支，也不读取 EnvironmentFile 内容。

41 个原源码中只有 owner 与 launcher 改变；其他 39 个保持原字节。owner 变化仅为上述 guard 和 v3 事件字串，launcher 仅为事件字串。原 17 个工具/运行库 pin 保留，新增已实际只读核验的 /usr/bin/busctl（92776 B，df6999b51c9f774e871065ff8e7884cd1c72a3ff6b85418fe4269734f93fd60a），共 18 项；这不是完整操作系统动态库闭包声明。

原四份 R5 私有快照和派生 context、业务基线548B、观察分类、原 Replay/catchup 顺序、8 driver 与1分类计数、所有 CPU/墙钟/内存/输出门不变。没有新的 live 财务快照、EnvironmentFile 内容、broker、模型或生产动作。两个额外只读 busctl 子进程计入 owner 已回收子进程成本；不隐性扩大原预算。财务原字节仍只留 Pocket 私副本，不在本包。

这次准备只做字节复制、hash、两份 Python AST 解析和逆差分核对；未编译或执行分类。只有根审最终 release、完整 prelaunch 保存及独立 create-only staging/readback 后才允许一次新事件。失败不自动重派。
