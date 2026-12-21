# Pocket 输入链复核：0/24、旧报价与执行后端拒绝

本次只复核已保存的部署源与原回执，**没有新设备读取、报价请求、模型调用、token 解码、账户或 OMS 内容读取，也没有修改服务、配置或保护门**。恢复的原私包 47 个文件、1,352,804 字节全部逐 SHA256 核对通过。结论不是一次新的实时快照。

## 可以确定的阻塞

截至 2026-12-21 **05:30:57 America/New_York（10:30:57 UTC）** 的原控制面快照，源检查仍为 0/24 可用、24/24 `INPUT_UNAVAILABLE`。最新被源检查承认的报价时间是 **2026-11-03 23:59:12.990 America/New_York（11-04 04:59:12.990 UTC）**；在该次发布时已过去 47.23024567 天。这个时间指最后被承认的报价，不是最近一次进程启动或服务心跳。

已部署 `source_readiness.py` 的 24 个探针先寻找固定分钟内实际已知、可用的输入报价，再检查 300 秒终点和路径覆盖。没有可用输入时在模型调用之前返回 `INPUT_UNAVAILABLE`。本次保存的探针区间是纽约时间 04:59–05:22，全部 `input_failures={}`：这不能被解释成某个字段校验失败，更不能解释成网络预测错误。代码在没有候选锚点时本来就会返回空失败计数。

保存状态同时明确是 `STALE_HOLD_HEARTBEAT`、`source_revalidation_pending=true`。它保持原 HOLD；心跳时间不刷新报价时间、不延长 5 秒报价寿命，也不能授予 READY。源跨度、最新报价新鲜度、终点与路径覆盖三项均有原拒绝理由。

## 已绑定的输入路径与调用关系

私有 `SUMMARY.private.json` 保存完整部署路径。公共结论只列组件关系与源身份：

| 层次 | 已保存的实际行为 | 限定 |
|---|---|---|
| resident feed | 从配置的 `feed_directory` 建立新分段，启动原 `laya_cell.shadow_source --seconds 1800` | 服务运行只说明监督进程存在 |
| shadow collector | 仅调用原 CLI 的 `native … call market.get_quote instrument=EUR.USD` | 本复核未调用此接口 |
| quote acceptance | 要求 IB 权威、非 stale、正确品种、有效价格、原 5 秒时效及订阅语义 | 不制造时间戳、不插值、不复用失败为报价 |
| persisted source | 成功才写 `QUOTE`；异常写 `FAILURE`，保留诊断与原时间 | `FAILURE` 不是行情权限证据 |
| source readiness | 从固定配置源读取已验证前缀，检查 24 个时间窗口 | 这些窗口是重叠的运维覆盖检查，不能作独立模型样本 |
| trainer/evaluator | 等待新的成熟可用数据和原评估窗口 | 进程 active 与正在训练一个模型不同 |

原控制面把 `feed_directory` 指向同一 Laya resident reset 输入树；已保存源前缀包含该树下的归档页和 `segment-recovery-live/quotes.jsonl`。原 feed unit 与 health unit 的执行入口、工作目录及配置文件身份均留在旧私包中。这里没有把三份不同配置文件的名字相似当成它们全部字段一致的证明。

## 报价上游的具体失败证据

保存分段的前 16,384 字节包含 22 条完整记录：1 条 HEADER，21 条 `SOCKET_CONNECT_FAILED`，0 条 QUOTE；末尾 293 字节是不完整记录，未作解析。完整记录时间范围是纽约时间 **01:48:37.651–01:50:09.721（06:48–06:50 UTC）**。21 次都记录 CLI exit 4、stdout 空、`quote_timestamp_rewritten=false`，错误码来源为 stderr 诊断。这里只统计保存的前缀，不把它推广成整个分段或 47 天的失败次数。

另一组纽约时间 **02:35:57（07:35:57 UTC）** 的独立只读回执显示：feed 和 source-health 服务在运行，execution socket unit 在活动状态，而 execution service 处于 `activating/auto-restart`、`MainPID=0`、`ExecMainStatus=6`。保存的最后 24 行日志含三次同样的启动拒绝：

`IB_FX_CASH_RESTART_CATCHUP_EXECUTION_INVALID`

实际 payload manifest 指向 execution 源 commit `9682ccade08f936c1ffe48952e3036d06244a684`。原 composition 在启动基础阶段先做 journal 恢复和 catch-up；拒绝时关闭未消费的监听 FD 并返回失败，尚未进入发布 IPC ready 的后续阶段。**因此，在这些观测时点，“socket unit 活着”与“报价后端可用”并不等价。** 启动拒绝与采集连接失败构成了一个有源码支持的上游阻断链。

这仍不足以证明同一启动原因解释了整个 47 天空缺。最新报价时点、最近采集前缀、启动日志、控制面快照来自不同时间范围；不能拼成原子快照，不能据其推断未观察期间的全部行为。也没有把累计源校验 I/O 归因为 PSI 的原因。

## 通用错误码仍有六个候选站点

原 catch-up 源有五个站点返回相同错误码，外层整体校验还有一个。按原语义分别是：

| 站点 | 原拒绝条件 | 当前是否已确定命中 |
|---|---|---|
| B01 | 成交关联与提交命令不一致 | 未知 |
| B02 | 方向无效或与原提交不一致 | 未知 |
| B03 | 找不到所需品种基线 | 未知 |
| B04 | 派生增量/余额非有限或超过原最大敞口限制 | 未知 |
| B05 | 已接受命令缺少完整成交或严格证明的零成交取消 | 未知 |
| B06 | catch-up 后整体基线校验失败 | 未知 |

本次没有读取账户、余额、订单或 OMS 记录来区分这些分支；现存日志只给通用码。**不能据此宣布某条保护检查存在软件缺陷，也不能把拒绝改成通过。** 先前的隔离分支诊断仍只是准备接口；没有用该接口执行原账本。

## 与权重实验和资源门的关系

0/24 是输入源可用性事实，不是权重质量指标。旧 32/40/480 的离线结果仍绑定原 checkpoint；本复核不增加未来样本、不把旧样本重新称为 holdout。原训练队列在 05:30 快照里无 RUNNING/ADMITTED job，即使 resident trainer 的监督进程本身仍 active。

Pocket64 V2 后来的 **05:51:41 America/New_York（10:51:41 UTC）** 原事件另因 PSI full avg10=2.44、avg60=1.48 超出原 1.0/0.1 门被拒，0 worker、0 forward。那是独立的计算准入阻断；不能用 05:30 的低压力读数覆盖后来的实际拒绝。本复核没有再次启动该事件。

## 可复核性

`review_saved_evidence.py` 只做原文件哈希、JSON 读取、固定前缀计数和时区换算；没有框架导入、拟合、网络或进程控制。机器可读事实在 `PUBLIC_SUMMARY.json`，原路径及逐源身份在私有摘要和输入清单中。原 `SOURCE_DETAIL.original.json` 是一次失败留下的单换行，保留原字节；有效细节来自不同、已完成的 `SOURCE_DETAIL_R3.original.json`，并未把失败历史覆盖成成功。

本次更精确地把阻碍定位到**缺少可用新报价及后端启动拒绝**，尚不能定位到六个内部站点中的某一个。任何下一步都应保持原拒绝逻辑，避免把服务 liveness、重复训练或更多末层修改当成输入恢复。
