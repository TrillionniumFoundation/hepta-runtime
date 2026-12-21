# Pocket4 当前性与行情来源阻断：只读核验

## 结论与时点

2026-12-21 **02:31:42 America/New_York（07:31:42 UTC）**的非原子控制快照中，最新候选仍为 `8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a`。实际完整 9,988 字节 adapter 的 SHA256 仍是 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`，读取前后 stat 稳定。该候选的状态仍为 `REQUIRES_INDEPENDENT_FUTURE_EVALUATION`，不是已经通过未来窗口验收的新线上模型。

队列为 RUNNING 0、ADMITTED 0、COMPLETED 114、FAILED 2。trainer 与 evaluator 的服务进程活着，但这不等于存在正在优化的训练任务。本次原资源预检拒绝后，控制器没有刷新训练数据；因此此前观察到的成熟样本数量，不能写成本次重新核验的成熟样本数。

## 为什么没有重启 64-forward 实验

原 NOOP32 + 选项循环置序32 事件在 05:04:29 UTC 已明确 FAILED / worker 未派发 / forward 0。该历史不变。最新只读观察仍未满足同一原资源门，没有建立新的科学事件。

| 项目 | 本次 /proc 观察 | 原门 | 结果 |
|---|---:|---:|---|
| MemAvailable | 12,410,687,488 B | 至少 8,589,934,592 B | 满足 |
| full memory PSI avg10 | 1.04 | 不高于 1.0 | 不满足 |
| full memory PSI avg60 | 3.14 | 不高于 0.1 | 不满足 |

控制器稍早自身采样的 MemAvailable 为 12,346,105,856 B，PSI 为 3.90 / 3.93，也按 `HOST_FULL_MEMORY_PSI_PRESSURE` 拒绝。两次非原子观察不应混成一个同时发生的数值。swap 数量在原规则里只是诊断项，没有拿它代替 PSI。手工 hold 文件不存在，仍不构成准入。

## 新心跳没有带来新行情

来源状态为 `HOLD_NEW_FUSION_WINDOW`，24 个操作覆盖探针全部 `INPUT_UNAVAILABLE`，usable 0 / unusable 24。最新权威行情仍是 **2026-11-04 04:59:12.990 UTC**；相对于该次来源状态，年龄为 4,069,938,127 ms，约 **47.106 天**。状态的 `assessment_kind=STALE_HOLD_HEARTBEAT`，且 `source_revalidation_pending=true`。发布时钟、原始行情时间、最后完整来源核验时间分别保留。

最近一个已封闭片段的总长度为 268,977 B、SHA256 为 `ad554a189cb1b6a11e8794e765071bb29577d37c075211cfe5104dabc3ac0485`。本审计只读取其前 16 KiB：22 条完整记录包括 1 HEADER 和 21 条 `SOCKET_CONNECT_FAILED`，没有 QUOTE。这是有界片段样本，不是对全部行情档案的完整统计。失败记录明确 `diagnostic_only_not_quote_authority=true`、`quote_timestamp_rewritten=false`。

已读取实际部署的 `resident_feed.py` 与 `shadow_source.py`：resident feed 循环调用固定 1,800 秒只读 collector；collector 原合法调用是 `market.get_quote`。解析失败会追加 FAILURE，只有随后实际收到且通过原格式/时效校验的报价才追加 QUOTE。我们没有再次调用这个行情接口。实际 collector 源 SHA256 `d129a9520bbd9779e51d1174668e9dc949aa4ee4f48cd2e724c926596c3621c6` 与片段 HEADER 的 collector identity 完全一致。

实际部署 `source_readiness.py` 固定使用 24 个一分钟间隔探针、300 秒预测 horizon、5 秒 source TTL、5 秒 endpoint 容差、30 秒 path gap、至少 20 个 usable。其原代码明确将重叠操作覆盖与模型效果统计分开。没有生成行情、平移时间戳、放宽这些阈值或把失败片段补为标签。

## 连接失败上游：执行服务被历史追补门拒绝

02:35:57 New York / 07:35:57 UTC 的有限只读检查中，行情 feed 服务运行，execution socket 单元 active；执行服务本体却是 `activating/auto-restart`、MainPID 0、上次退出 6。有限的最后 24 行执行服务日志中，三次启动都报告：

`IB PAPER runtime startup rejected: IB_FX_CASH_RESTART_CATCHUP_EXECUTION_INVALID`

这说明“socket 单元活着”不足以证明其执行后端可处理行情请求。观察没有连接积压 socket、发 broker 请求、启动或停止任何服务。

实际部署 payload manifest 声明源 commit 为 `9682ccade08f936c1ffe48952e3036d06244a684`。5,832,328 B 的执行二进制实际 SHA256 `b18eb6e57e421803442927c0f81312d13bf5c13423f50dfd3b38c753e29b3370` 与 manifest 完全一致；这是部署 manifest 绑定，没有重新构建二进制。随后从该固定 commit 读取原错误码源码。

原 `ApplyIbPaperFxCashRestartCatchUp` 有五处使用同一错误码：成交关联身份不一致、成交方向不一致、找不到对应 cash baseline、累计暴露或余额数值不合法，以及已经接受的订单没有可接受的完整成交或严格零成交取消证据。runtime 在追补后再次校验 baseline 时还有第六处。原测试也分别保留错误关联及未闭合部分成交的拒绝。源码是保护性失败关闭，不能因行情受阻便跳过。

这次没有读取现金凭据或当前 OMS 订单账本，因此**还没有确定实际命中了哪一分支，也没有证明是软件缺陷**。要进一步区分合法历史不一致与实现缺陷，需要单独冻结、脱敏且仅输出分支/身份摘要的离线诊断，保留原拒绝结果；不能靠更改历史证据、删除账本或改启动配置恢复行情。

固定源码链接：

- [catch-up 原源码](https://github.com/TrillionniumFoundation/heptatrader/blob/9682ccade08f936c1ffe48952e3036d06244a684/HeptaTrade/execution/ib_paper_fx_cash_restart_catchup.cpp)
- [runtime 原源码](https://github.com/TrillionniumFoundation/heptatrader/blob/9682ccade08f936c1ffe48952e3036d06244a684/HeptaTrade/execution/ib_paper_execution_runtime_state.cpp)

## 证据边界与下一项研究

`NO_FORWARD_TRIAL / NO_CONTINUOUS_OPEN_WINDOW_FITS / future_observations=0` 仍是原候选的失败登记事实，不是新的效果评价。自动交易 false / orders 0 仅引用本次研究控制字段；本审计没有独立查 broker，也不把它扩大为整个系统的交易审计。

来源缓存公开了累计约 5.21 TB 的原件 SHA256 校验字节；这是累计计数。没有时间分解或干预对照，不能断言它造成当前 PSI。

一次元数据定位曾因配置单元是 symlink 而拒绝，随后独立修订只记录 symlink 目标、不读其正文；这次失败和后续成功都保留。所有新操作均为有界只读来源调查或本地证据打包：模型 forward 0、科学 owner 0、broker 请求 0、订单 0、服务/资源门/账本修改 0。

Pocket 仍阻断时，后续研究转到已曝光开发数据上的 aligned-teacher 全 128 格七组因子归因准备。它不需要伪造未来行情，也不能替代真实未来验证；完整名单、缓存复用与新增动力学调用数需先冻结，再由 root 独立审阅。
