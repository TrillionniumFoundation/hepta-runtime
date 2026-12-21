# Qwen 原 job 等待修复：一次十例离线工程资格

本事件首次运行 **10/10 通过**，只有一个实际本地资格子进程，**0 真实 provider、模型、生成或评分调用**。它验证了新等待 helper 的固定控制路径；不构成完整云端 controller、正式服务可用性或模型质量资格。原科学 R2 的失败、超时和未知结果保持原样。

## 为什么需要修复

固定版本正式接口的 `Engine.run` 在一次启动后只进行一次 `_refresh`；本地退出码0可以返回合法的 `running`。原 controller 以本地 CLI 是否结束控制等待，并在 CLI 返回后立即要求权威终态，使一次合法早返变成 `NO_AUTHORITATIVE_TERMINAL`，继而主动取消原 job。该旧事件没有完整科学产物，不能被解释为32768 token或科学墙钟预算已经耗尽。

修订只观察原 job，不重新 submit/run，也不更换运行时、题目、随机种子或候选。每份完整状态仍核 job、payload、代码、endpoint、kernel、session、remote_dir 与单次派发次数；只有严格 stop proof 和终态身份满足原合同，才进入原收集逻辑。

来源为固定 `hepta_colab.py`（59339 B，SHA256 `0f6cd786bbe622fd3f45a9088cb5817cbaf098a6c19e296ebeebf31f65fb1417`）的 run、status、read 和 CLI 返回实现，以及固定 remote runner；完整来源身份见 [SOURCE_BINDINGS.json](SOURCE_BINDINGS.json)。具体 SDK 为什么提前返回仍不是这次离线资格的证明对象。

## 两项执行前发现与处理

独立静审 F01 要求明确拒绝 RUN 返回里已经观测到的日志越界、未回收子进程或原身份冲突，不能由后到成功 status 掩盖。合法但较旧的 RUN `running` 响应也不得覆盖已经确认的 terminal。非零或未知本地返回本身仍可以由同一 job 的权威状态闭合。

F02 则来自原 read33 的66字节错误：

```json
{"code":"contents_non_success_response","error":"IntegrityError"}
```

固定 provider 源表明该错误来自 Contents HTTP 非2xx，不能仅凭异常类名认定 job 身份冲突。修订仅在 `read`、exit2、本地/解析错误均为空且响应恰为上述两个键值时，沿既有错误路径停读 stream，并在后续原时隙观察同 job 的 status。reaped、512KiB 日志上限及其他身份门仍先执行。同一错误若用于 status/run、缺少具体 code 或带额外字段，不享此豁免；只有粗异常类名的 `IntegrityError` 仍保守拒绝。这项可用性限制没有被隐藏。

## 固定预算和一次性边界

正式 controller 的设计仍保留3900秒 cell、3650秒本地 run CLI、原绝对截止 `D−120` 和收集保留时间。正常 read 已刷新状态，不再无条件并发同频 status；read/status 合计最多256次、status最多128次，失败也计数。slot/host、文件、CPU和原科学预算均未被本次修订扩大。

实际执行仅为离线资格：子进程 CPU软/硬10/11秒，墙钟20秒，AS256MiB，单文件2MiB、输出8MiB。独立标准库 owner 限墙钟30秒，记录唯一子进程、完整回收成本和最终哈希门；持久 once claim 已写入，未重试。前后核验7份源码及17份原始控制/源码证据；这些输入不含任何待评分答案解析。

## 十个实际离线结果

所有 CLI、submit、run、read、status 和时钟均为显式脚本化 fake。下表的拒绝是预期安全路径，计为对应回归通过。

| 固定情形 | 结果 |
|---|---|
| run提前返回running，原job随后终态 | 通过 |
| stream传输失败，改用原job status | 通过 |
| 本地CLI错误/无有效响应，权威终态随后可得 | 通过 |
| 虚拟577.978秒早返，不重置绝对截止 | 通过；在虚拟3780秒拒绝等待，未把它记为实际计算墙钟 |
| status payload与原job不符 | 正确拒绝 |
| 云终态先于本地CLI退出 | 通过；一次假的本地CLI停止 |
| RUN日志越界被末尾timeout字段覆盖 | 正确拒绝 |
| RUN身份冲突，后续status本可成功 | 正确拒绝，不允许后到结果掩盖冲突 |
| 原read33精确内容错误 | 通过；停stream并观察同job终态 |
| 相同内容错误出现在status | 正确拒绝，不扩大read专用豁免 |

合计10个 synthetic submit、10个 synthetic run、141个 synthetic 观察（129 read、12 status）。这些数字全部属于离线脚本化对象，真实 provider 调用数始终为0。完整逐例记录见原字节 [RESULT.json](RESULT.json)。

## 实际成本与完整性

| 实测量 | 数值 | 范围 |
|---|---:|---|
| 完整子进程 CPU | 0.232286秒 | user 0.143649 + system 0.088637；已实际回收 |
| 子进程启动至回收墙钟 | 0.250975294秒 | 完整本地资格调用 |
| 子进程峰值RSS | 16826368 B | 本次唯一子进程 |
| owner自身CPU样本 | 0.048360785秒 | 已含末尾输入哈希及目录枚举，终态序列化之前 |
| owner加已回收child CPU样本 | 0.280646785秒 | 两个不重叠范围相加；不是全部研究成本 |
| 内部fixture CPU样本 | 0.122118287秒 | 已包含在上述子进程成本中，不能再次相加 |

实际 exit0、完整 child 回收、最终资源门与原源码/输入哈希闭合全部通过。原 owner 和末尾门记录保持字节不变，见 [OWNER_RESULT.json](OWNER_RESULT.json) 与 [OWNER_END.json](OWNER_END.json)。完整协议 SHA256 为 `952a53e65af87452a7e233948398d49c857030dcf519baf3a282a848575ea1be`；公开的 [PROTOCOL_PUBLIC.json](PROTOCOL_PUBLIC.json) 只是去除私有定位信息的投影，不是可直接执行的授权文件。

## 证明范围

本资格直接测试新 helper，使用 FakeSink，不动态覆盖完整 `run_cell` 的取消、artifact收集或科学续臂。原 caller 的关键函数进行了静态对照，四个原依赖字节未改；这些事实不能替代完整云集成资格。修复也不证明原墙钟足够生成32768 token，更没有产生新准确率或质量改善。

公开源码是本次实际使用的原字节。完整固定依赖、控制回执、原始准备修订、release、一次性标记与执行证据保存在私有完整包。精确复现需要相应授权输入与独立新事件；不得重用已经消费的本事件标记，亦不得把离线通过解释为新云任务授权。
