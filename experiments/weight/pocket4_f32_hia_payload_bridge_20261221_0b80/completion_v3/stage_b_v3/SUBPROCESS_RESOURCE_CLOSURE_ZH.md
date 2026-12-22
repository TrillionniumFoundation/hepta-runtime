# F32 七工具子进程与资源闭包：v3 执行前源审

## 已观察的两次失败

Stage B v1（H job `1a29c86f468-d253-8720`）因启动所需描述符 309 大于继承的 hard 128 而失败；0 native、0 tool。v2（`1a29c8d915f-d253-87db`）已完成 initialize、tools/list，实际七工具合同逐字等于冻结合同，NOFILE 门已通过。它在第一个 rea_inspect_model 的解析子进程返回 `cannot establish model parser resource limits / Operation not permitted` 后 durable exit 1；1 tool、0 native、0 patch，generation-0 的完整 9988 B 保持不变。

v2 全部八个输出原件已独立回收，合计 688957 B，所有长度和 SHA 与原 OUTPUT_MANIFEST 一致；完整 MCP_TRANSCRIPT 为 663580 B。原事件仍为失败，原 Stage A 资格和未终结的 hia_read 请求不因此次文件运输而被重分类。

## 源码身份与限制

参考是 TrillionniumFoundation/hepta-runtime 固定提交 `323844955219b62b509b3e8b7bf3c1507b053544` 的正式源码。四份完整文件及 Git blob 已保存于 reference/，协议包含完整 SHA256：

| 文件 | Git blob | 作用 |
|---|---|---|
| rea_model.rs | c4ca13fde95ac5ab94cd7c4858d95a846cae9786 | inspect/read、descriptor、snapshot 解析入口 |
| rea_model_worker.rs | 79cbf4c48dd063b92b17d7b47e775614cba031e9 | 唯一受限解析子进程及全部 setrlimit |
| rea_model_session.rs | 3a2128513510f1c01ddf2c18d1d62106241a2186 | snapshot 创建及后续缓存查询/读取 |
| weight_artifact.rs | af46af453495ff4f23a50c0a4eb317c80303e828 | 原生字节 patch、inverse manifest、restore |

实际 Desktop 二进制仍是已核 SHA `de1c731e…9128c92` 的 63676760 B 独立文件，`source_commit_attested=false`。参考源码说明与实际错误一致的资源继承原因，不是该二进制的构建证明；不能据此推断它支持参考提交新增加的 F64。实际 F32 工具合同已由 v2 tools/list 全字比对。

## 七工具完整路径

| 工具 | 成功路径调用数 | 参考源码的子进程路径 | 预计 parser 数 |
|---|---:|---|---:|
| rea_inspect_model | 3 | inspect_model_artifact → execute_with_roots → worker::inspect_isolated | 3 |
| rea_read_model | 3 | read_model_artifact → execute_with_roots → worker::inspect_isolated | 3 |
| rea_model_session_open | 1 | open_with_admission → build → inspect_snapshot_directory → worker::inspect_isolated | 1 |
| rea_model_session_query | 1 | query_at → retained manifest/index::query | 0 |
| rea_model_session_read | 2 | read_at → retained index/chunk verification | 0 |
| weight_artifact_patch | 2 | apply_with_roots → inspect_tensor_descriptor → worker::inspect_isolated，再由同一 Rust Runtime 复制/替换文件 | 2 |
| weight_artifact_restore | 1 | restore_with_state → 原 manifest 生成逆向 edits → apply_with_roots | 1 |

13 次工具调用串行，正常成功路径源级预计 10 个 parser；这是静态预期，不是假造的进程观测计数。三次 inspect/read 针对事务父副本、lineage parent 和 MCP candidate。最终恢复的完整字节另由冻结 host 校验器核对，不能把它称为未发生的第四次 inspect。session 的两次读取用原快照，不再解析目录。没有 resident worker、网络 socket、weight_linear_forward 或神经模型前向。

## 实际继承与最小修订

| 层 | CPU soft/hard | FSIZE soft/hard | AS | NOFILE | 说明 |
|---|---|---|---|---|---|
| v2 Python 与 MCP | 10 / 12 秒 | 2 / 2 MiB | 768 MiB | 512 / 512 | 实际已失败，完整保留 |
| v3 Python 与 MCP | 10 / 25 秒 | 2 / 64 MiB | 768 MiB | 512 / 512 | 只给既有解析器继承足够 hard limit |
| Runtime parser | 25 / 25 秒 | 64 / 64 MiB | 768 MiB | 64 / 64 | 原 Runtime 自行设置；CORE=0，不改源或守卫 |
| H 外层 | CPUQuota 100% | 非文件软硬限 | MemoryMax 1.5 GiB，覆盖后代 | 不另改 | 75 秒 supervisor，原 60 秒 Python guard 保持 |

参考 worker 首先设置 AS，再设置 CPU25。原 hard12 无法提高到25；即使该项通过，原 FSIZE hard2MiB 也无法提高到64MiB。这是对该固定源的确定性继承检查；实际返回的通用错误没有逐 syscall 跟踪，所以报告不声称已抓获具体失败 syscall。原 source/binary 关系限制保留。

worker::inspect_isolated 启动同一 current_exe 的 rea-model-worker、清空环境、只继承已准入只读文件，设置 parent-death SIGKILL；Runtime 自有30秒墙钟和 stdout/64KiB stderr 上限。外层每个 RPC 仍只有5秒；未知回复不重派。MCP 子进程和其 parser 仍属于原 H 进程组/cgroup，不建立独立进程组或扩展清理权限。

完成 CPU24 秒仍是读取 SELF+已退出 CHILDREN 的 post-fsync 验收门，**不是所有后代的硬聚合 CPU 帽**。parser 可以在其自身生命周期中使用25秒软/硬限；总体仍受1核、60秒内部 guard、75秒 H 超时约束。RUSAGE_CHILDREN 是已 wait 子进程累计口径，不能把正在运行子进程或各阶段峰值混为实时总账。

Python Writer 的写前合计4MiB、逐文件2MiB和最终已确认输出8MiB不变。提高继承的 FSIZE hard 并未提高 Python Writer 配额；parser 的标准输出是 pipe，FSIZE 不是 pipe 体积限。Runtime 的独立不可变 snapshot/audit 开销按原合同另外披露，8MiB 仍是终末验收范围，不新增“所有 Runtime 写入硬限8MiB”的主张。

## 其余合同保持

native_stage.py、qualification.py、run_bridge.py 原字不变；20 个科学/资格输入原字不变；同 ELF、Core、33 用例资格，不重做 verify/evaluate。两次实际 HIA 返回寄存器仍是 MCP replacement_hex 的唯一数值来源；原生 inverse 与正式 restore 都必须恢复完整9988B。模型质量仍不合格、NDU未定价，生产不采纳。v3 是新隔离 root/epoch/key，v1/v2 不被覆盖；没有自动重试。

本目录仅完成源/元数据准备。PROTOCOL_DRAFT 的两授权字段均为 false；待根代理审阅后，只冻结状态、两授权和相应 launch hash 才能进行唯一事件。
