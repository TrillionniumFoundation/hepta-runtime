# HIA 原生参数编辑与持久参数所有者接入

日期：2026-12-22（America/New_York）。本次关闭了一个具体接入缺口：现有 HIA
租约固定的是代码代际，参数对象需要另一个完整、持久且绑定同一调用的所有者。
新增 `SnapshotOwner` 把完整参数快照、代码租约、原生输出、质量证据和逆向恢复
连接起来；通过实际 Hepta one-request worker 与独立 consumer 进程验证。

本次是功能集成资格，沿用已冻结的 READ49 候选与 305-world 质量评估；新模型
前向和反向传播次数均为零。该候选依然因质量不足被拒绝，没有生产采用。

## 实际执行结果

最终科学执行使用固定 Hepta commit
`329f2fa161091262ae6f24bff91256a66047e4f5`，ROG Linux x86-64、Python 3.14、
GNU ld；外层通过 HeptaRuntime 的受限持久进程接口运行。每个 worker 调用均校验
真实安装的 worker/backend/catalog 身份，并保留输入、完整响应与进程退出记录。

| 检查 | 实际结果 |
| --- | --- |
| 固定身份的 one-request worker | 20 个独立进程 |
| 参数 owner / consumer | 24 个独立进程，其中 1 个明确故障注入退出 73 |
| v9 工作负载 | 4 项；forward、inverse、末项非有限值、未编辑坐标失配；VM/native 完整字节一致 |
| 同一父对象的并发发布 | 2 个独立进程竞争，1 个成功；败者进入 invoke 的次数为 0 |
| 原始请求精确重放 | 返回持久结果，invoke 次数为 0 |
| 实际编辑 | 49 个原始 F64 字；147 个其他字保持 |
| 完整逆向恢复 | 参数代际 0→1→2，恢复全部 196 个原始字 |
| 代码回滚后的固定租约 | 新 acquisition 见代码 generation 0；原 generation 1 租约继续完成原参数 inverse |
| 调用方准入后修改共享对象 | 修改原参数引用、代码租约与补丁列表，不改变已冻结调用；同样恢复完整父对象 |
| 持久意图后进程退出 | 参数身份不变，保留 reservation；原 key 为 E_WSP_UNKNOWN，新 key 为 E_WSP_BUSY |
| 其他拒绝 | 请求体冲突、错误质量 artifact、过期或伪造参数身份、已释放代码租约 |
| 最终驱动墙钟 | 13.476288743 秒；这是功能检查成本，不是训练或质量收益基准 |

最终安装身份：worker `dbc6ba2d8e0723f5cc6e5a827bf875dde17688988125a778d56afbc7c761e08e`；
backend `3169c6de033d124fd2fbdbe3f7d0db82ac223a8e886483001636dbe16c0b828e`；
catalog `28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f`。

第一轮较小资格也通过，保留在私有证据 `run-v1`。第二次宿主启动返回 unknown，
原 job status/read 无目录；随后对精确原 request digest 做了正式 retirement fence。
该历史执行结果仍记为 unknown。独立只读观察记录原 systemd unit 为
not-found/inactive/dead、ExecMainPID=0，且未出现对应业务目录。最终采用新的
attempt 和独立输出目录 `run-v3`，没有重放被 fence 的原 launch identity。

## 同一对象绑定与原子性

参数 head 含 generation、epoch、完整 artifact reference、字节长度、质量状态和
reservation。`BEGIN IMMEDIATE` 中同时核对完整 head 并持久记录唯一请求体摘要；
之后才调用原生核。并发方不能在同一旧快照下再次取得空 reservation。

HIA `wsp_f64_words_stage_v1(readbuf, mutbuf) -> u32` 接收完整当前/预期参数和
有序补丁。所有输出写入发生在完整快照、旧字、索引、有限值等检查之后。实际
子进程为缓冲区分配独立存储；调用方只提供字节快照，不提供进程指针。所有者
再核对冻结代码 lease、全部输入/输出 artifact、精确替换结果及计划候选 SHA。
只有核对成功，才在一个 SQLite 事务中一起发布新参数 head、版本和请求结果。

请求完成后的同 key、同 body 读取持久结果；不同 body 不能复用 key。调用方
可变对象在入口按规范 JSON 编解码冻结，随后 journal、native call 与发布来源
使用同一份值。故障发生在完成提交前时，原 head 的参数内容不变，reservation
保留，系统拒绝重跑未知操作。未知意图需要原执行身份的正式对账；本组件不会
为了恢复可用性而自动清空它，也不会将未知结果算作通过。

质量检查由受信任宿主回调解释不可变证据，不接受 Agent 自报的 accepted 布尔值。
本次回调校验原评估协议、结果、输出 manifest、aggregate、父/候选参数 SHA，
确认 305 worlds 已完成，再检查两个 law 的收益、生产 NDU 与状态/尾部非回归条件。
失败后使用 stage 时的同一代码 lease 对同一候选生成 inverse，且逐字比较全部父
参数。新参数 generation 2 恢复父对象内容；代码 slot rollback 本身不会撤销参数。

这证明了上述事务协议的有限实现边界，并提供真实并发与故障反例检查；它不构成
未声明输入域上的编译器精化证明、模型质量证明或跨主机共识证明。

## Native 与宿主职责

| 部分 | 实际执行层 | 本轮接入范围 |
| --- | --- | --- |
| F64 完整快照检查、字级补丁、inverse | HIA v9 → 直接 x86-64 机器码 | 本轮通过真实 worker、借用缓冲区、代码 lease 与参数 owner 调用 |
| 表示冲突/读出遗憾下界扫描 | 先前已资格的 HIA 数值核 | 保留相邻 readout_preflight 结果，本轮没有把它冒充完整状态表示分析器 |
| 策略一步优势与调用充分条件扫描 | 先前已资格的 HIA 数值核 | 上游状态/价值与来源仍由宿主准备；本轮未重新资格 |
| 有限路径 Q32 递归值 | 先前已资格的 HIA 数值核 | U[i]=clip(instant[i]+RNE(discount[i]×U[i+1]))；完整 NDU 目标与 owner 仍在宿主 |
| 有界完整分布均值 / CVaR | 先前已资格的 HIA 数值核 | PMF 形成、尺度/区间转换和风险口径选择仍在宿主；本轮未并入质量回调计算 |
| 编译前端、worker 协议、验证调度、直接后端实现 | Python；GNU ld 链接 | 实际使用当前完整源码身份，未声称编译器自举 |
| artifact 保留、代码租约台账与加载/调用边界 | 现有 Python HIAAgentService + 子进程 | 此轮实际调用 acquire_slot / invoke_lease / release_slot |
| 参数 owner、SQLite CAS、请求去重、冷启动恢复 | 新 Python SnapshotOwner | 已实现并实际验证；不是 HIA 原生存储子系统 |
| 候选语义理解、补丁规划、完整 DP / Belief / First-Passage / Reset / Call-Put 归因 | Agent 与研究宿主 | 不在本轮原生实现范围 |
| 科学评估解析、跨 law / NDU 质量判定 | Python 受信任证据回调 | 复用已冻结评估，无新增模型质量证据 |
| 生产 checkpoint 加载器、实时推理消费者、训练服务 | 现有系统 | 没有改动或接管生产模型 |

## 默认线上部署缺口与适用范围

现场默认 `hia_describe` 的可读 backend artifact 仍声明 Core v1–v8 与 scalar ABI。
其 catalog 为 `61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8`，
不同于本次完整源码的 v2 buffer / v9 部署身份。默认工具路由没有被替换；本轮
通过 HeptaRuntime 持久执行工具运行隔离、固定身份的原生 HIA worker。没有将 v9
改标为 v8、绕过准入、修改全局配置或抢占现有消费者。

仍需正式的版本化 release、profile 激活及回退程序，把合格的 borrowed-buffer
worker 和参数 owner 暴露为生产消费者接口；还需将模型加载器绑定到 owner 的
质量状态与参数 artifact。当前 `quality_pending` 参数属于 staging，不是生产
采用。完整大 checkpoint、F32/safetensors 参数布局、多主机协调和生产 NDU
偏好配置尚未在这个 196-word F64 接入案例中验证。不能据此宣称完整 REA、
所有模型内部电路自动理解、全 HIA 自举，或所有研究 blocker 已关闭。

## 文件与复现

`wsp_parameter_owner.py` 是可复用的持久所有者；`qualify.py` 是固定身份 worker、
独立 consumer 和实际质量证据的集成资格驱动；`word_patch.hepta` 与
`word_patch.py` 保留前一资格的原生程序及独立 Python 格式/参考实现。
`PROTOCOL.json` 在首次本轮 native 调用前冻结，`RESULT.json` 是最终成功运行结果。
私有证据包保留实际输入、完整请求/响应、ELF/构建记录、所有 SQLite 状态与故障
日志；公开源码目录不含原始私有参数。

需要 Linux x86-64、GNU ld、Python、jsonschema，以及上述固定 commit 的完整
Hepta 源码（包括其安装身份声明的 docs/examples/tools 资源）：

```sh
python qualify.py \
  --compiler /absolute/Hepta-at-329f2fa \
  --inputs /absolute/private-read49-inputs \
  --output /absolute/new-empty-output
```

输入目录须含 `parent.f64le`、`candidate.f64le`、`prior_protocol.json`、
`evaluation_protocol.json`、`evaluation_result.json`、`evaluation_aggregate.json`、
`evaluation_output_manifest.json`，全部按前次已冻结 `input_identity` 验证。
驱动创建新的 `decision.json`，因此输入目录也须为本次独有的新副本。
