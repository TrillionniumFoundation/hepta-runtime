# 固定 HIA 请求的本地进程恢复

这里检验同一端点、同一请求号在调用进程意外退出后能否安全恢复。只用相邻 `hia_device_recovery` 的 `phoneA` 标签、请求号 1 和预装的 `mix_bytes` 示例。没有设备连接、配对、自动降级或任意代码入口。生产路由保持原样。

## 复验

使用可信的 hepta-runtime 工作树和 Hepta `dce6ad09d80f1770a1151fac375a0557c23afaac`。在 hepta-runtime 根目录执行，`H` 指向 Hepta 根目录，`W` 指向独立可写的临时目录。

```bash
node experiments/hia_device_restart/run.mjs model "$H" >"$W/model.json"
cmp "$W/model.json" experiments/hia_device_restart/model.json
TMPDIR="$W" bash experiments/hia_device_restart/check.sh "$H" >"$W/restart.json"
```

完整检查需要 Linux、Bash、Node 22.13 以上带内建 `node:sqlite` 的版本，建议用 Node 24。无需 npm 包。SQLite 的实验性提示可能写入标准错误。允许创建本地进程和临时文件，允许一次性子进程向自身发送 SIGKILL。文件系统须支持 SQLite 进程锁、文件和目录的 fsync。协调进程只删除它自己创建的临时子目录。

两条入口均按路径、Git blob、长度和 SHA-256 核对固定依赖。在 JS 解释器中运行 HIA 前端和可写缓冲区后端，从同一份 `mix.hepta` 重新生成 Core、五目标对象和 C 头文件并比对 SDK 包。测试只解释已固定的 Core，并对照独立算术实现，不装载目标对象。固定向量的输入为 `0180`，初始输出为 `7ffec0`，掩码为 `0x123400ff`，种子为 `0xffffffff`，返回值为 249，完整输出为 `7d7dc0`。

## 持久化边界

请求记录绑定端点标签、完整版本提议、目标及 ABI、源码与对象和函数及包的身份，以及含缓冲区长度、输入、初始输出、掩码和种子的帧摘要。两个 Android 标签即使配置相同也各自独立。Linux ARM64 和 Android 的 ELF 即使逐字节相同也不可互换。已绑定请求遇到任一身份变更返回 `identity_conflict`，尚未绑定时由固定用例白名单拒绝。

SQLite 使用 DELETE 回滚日志、同步级别 EXTRA 和 `BEGIN IMMEDIATE`。只有事务把 `ready` 更新为 `claimed` 且提交成功的调用者才能开始一次本地计算。第二个事务会重新读取记录，避免沿用旧的可派发状态。结果与状态在第三个事务一起提交。恢复进程不能重建丢失的数据库，也不继承旧授权。

| 最后已提交的状态 | 只读检查 | 明确允许后再次请求 |
| --- | --- | --- |
| 无 | absent | 可准备并尝试一次 |
| ready | ready | 可竞争派发权 |
| claimed | unconfirmed | 仍未确认，不再计算或返回值 |
| confirmed | confirmed | 校验并回读持久结果，来源标为 journal |

`review` 只给状态。`disabled` 禁止派发和读取结果。`invoke` 表示一次新的测试许可，不实现真实身份或授权系统。单独的 `events` 文件只供测试计数，D 记录交给模型前的标记，M 记录模型计算完成。恢复逻辑从不据此决定请求成败。

## 证据范围

- 随包的 `model.json` 是内存模型的结果，子进程数为 0。它覆盖 10 个停止位置、100 次身份冲突或白名单拒绝，以及两个调用者的 22 种串行事务交错。停止位置包括三次提交前后、准备之前、派发标记后、计算后和已校验结果后。
- 只有完整检查成功输出的 `restart.json` 才是 SQLite 子进程证据。它要求启动 75 个子进程，核对 10 次定点退出的信号和标记，重启查询、禁用、变更身份及重复调用，并逐行对照内存结果。另让四个进程全部完成准备后同时竞争，要求唯一新计算者，最终回读来自日志。每组结束执行 SQLite 完整性快速检查。
- 结论限于共享同一份完好本地数据库并遵守协议的进程。已提交派发权但尚未发出时也会永久保留未确认，故只保证至多一次尝试。测试不涵盖物理断电、磁盘丢失、历史副本回滚、网络传输或真实手机执行。事件记录仅用于计数。
