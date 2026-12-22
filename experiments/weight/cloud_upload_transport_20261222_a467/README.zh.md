# 私有输入首块上传超时：有界分块候选与复现

本目录保留可复核的原故障定位、仅一行的数据面候选修改、全部成功与失败夹具。候选未安装到正式 release，未改原账户或原任务账本，未重新上传任何状态未知的归档。

## 原始事实

ROG 正式 job release 为 `private-upload-diagnostics-v1`。原 `hepta_colab.py` SHA-256 是 `ec12ada34cd268bc501ff94ebe28d8f49cc50bd624cdb7c723b14ce77447507d`，runner 是 `e4d0b7b95735c95ee621e5ff6f69918199dd24bb688cc7f939734fe5efb1d34f`。SUNFO 和 TOMAS 的原独立 `private-upload-error-v1` 文件都把失败绑定到首个 1,048,576 字节、marker 1 的 `archive_put`，异常链同为 `requests.ConnectionError → urllib3.ProtocolError → TimeoutError`。外层 `FileNotFoundError` 来自后续读取，因此不能用它替代上传根异常。

SUNFO 的完整原 phase 链共 32 行、44,594 字节，SHA-256 `7cb32247bd7a1e768919c7dcb45bcd47375951e4b211b636ef6e544069afbf45`。官方 `validate_failure` 和原 worker 结束检查都通过；固定源码证明本次原调用未进入科学 wrapper，未推断部分上传效果不存在。首 PUT 耗时 11.111713717 秒。TOMAS 同类错误文件 SHA-256 `638f006a0ae596df4b6edd9280bbf89708f9aa0b3075314f7160519a34567c65`，原 phase SHA-256 `c4b6606d85e5414495290b16671b17e77bf3979c02df5a69c864eccf0a614d93`。本项没有替 TOMAS 操作账本。

真实实现使用 `requests.request(..., timeout=(10,30), stream=True, allow_redirects=False)`。1 MiB 原数据的首请求 JSON 约 1.398 MiB。时序和异常形态支持发送阶段耗尽 socket 预算这一假设；仅凭这些记录不能排除远端代理或链路的其他原因，也不能断言原 PUT 没有远端局部效果。

## 候选变更

`hepta_colab_chunk256_candidate.py` 是上述原始源的精确副本，唯一变更为 `chunk_bytes = 1 << 20` 改成 `chunk_bytes = 1 << 18`。候选 SHA-256 是 `e96e43c69eb6c0f414a02f5e331b3d1699a1fa5f38cf7fda69c4ded377640dd2`。`qualify_transport.py` 对该一行差异作字节级断言。

保持原账户、profile、kernel/session、claim、整包 SHA、最终完整 readback、目标已存在拒绝、一次 PUT、失败不自动重放及 64 KiB 控制消息门。私有数据仍通过既有经过认证的 Contents 数据面接口，未改用代码消息携带输入。原网络超时也保持 10/30 秒。

256 KiB 的选择同时考虑原观测日志的 128 行 / 256 KiB 上限。64 KiB 分块会让最大归档的 PUT 事件超过原行数限额。9 MiB 传输 API 上限在 256 KiB 分块下需 36 次 PUT；合成完整事件预算实测为 99 行、132,216 字节，观测器未停采。这是常规 fixture 身份的预算资格，不是对所有允许的超长 identity、无限后续观察或真实科学 ZIP 内容的全称证明；正式新任务仍需验证其具体身份与完整 manifest。

## 实际验证

| 验证 | 结果 | 成本与限制 |
|---|---|---|
| 1 字节、256 KiB、256 KiB+1、1 MiB+32 KiB、9 MiB 传输边界 | 全部完整 readback；正确 `1,2,…,-1` 分块 | 合成归档字节，不宣称完整科学 ZIP 有效 |
| 第 1 / 第 2 PUT 注入未知异常 | 分别仅尝试 1 / 2 次，没有下一块或重试 | 原目标保留局部效果，不伪造成功 |
| claim 变化、源 hash 变化、目标存在、readback 损坏、越界、控制消息越界 | 全部拒绝 | 没有削弱原门 |
| 本地内存与阶段预算检查 | 通过 | 1.095526 秒 CPU、1.366675 秒 wall |
| HTTP fixture v1 | 未复现差异：原、新都完整成功 | 0.719878 秒 CPU、30.256083 秒 wall；错误地替换 class 默认 socket options，未确认实际 send buffer；完整负结果保留 |
| HTTP fixture v2 | 原首 PUT 超时，新 5 PUT 全部成功且整包逐字一致 | 0.664835 秒 CPU、25.508181 秒 wall；真实 SDK、requests 2.34.2、urllib3 2.8.0 |

v2 是独立 localhost 实验：接收端每 4 KiB 延迟 0.04 秒，并在每个实际连接上设置和读取 send buffer，确认 Linux 返回 32,768 字节。原首请求在 10.058593 秒返回与两个真实故障相同的异常链，服务端观察到 1,114,112 / 1,398,256 字节，未形成完整对象；候选在 14.765137 秒完成全部 5 个请求及完整 hash/readback。fixture 的 socket 约束只作用于专属测试进程，未修改正式传输实现。

这证明减少单次发送体积能在受限发送场景下避免该类失败；它没有证明真实 Colab 链路已修复。新旧两次 HTTP 试验均保留，不能以 v2 通过抹掉 v1 的未复现。两个更早的 driver 开发错误（`importlib` 局部绑定、relative journal 路径被原门拒绝）也保留在 `local-memory-v1`、`local-memory-v2`；它们没有触及外部账户或科学程序。

v2 主机 job 为 `1a29cae1f08-d253-8a8c`，退出 0 且终末发布确认；v1 为 `1a29ca8747d-d253-8a1d`，退出 1（资格条件未满足），同样终末确认。所有原生 source/receipt 及 source ZIP 在 ROG 的本任务目录中保留。

## 正式启用仍需的工作

候选必须形成新的、完整 hash 注册的 job release。原 release 和原 runner 身份须保留；dispatcher 对重复 runner hash 有拒绝约束，因此正式新版本需唯一、明确的新 runner 来源身份，并在 control 的 `SOURCE_ABIS` 中保留旧族、增加新族，不能把新源冒充旧 ABI。原 `validate_failure` 仅证明首 `archive_put` 失败路径，后续块失败需保持 unknown，不能借首块证明做退役。

启用前还需同合同的最小真实私有上传资格、完整 attestation、收集和回退审查。这里没有写 release map、没有宣布账户可用、没有对旧 UNKNOWN 任务追加传输。SUNFO 的控制面原身份收尾由原账本负责 agent 通过正式 `stage-retire-absent` 执行；该状态不制造科学成功或历史零成本。新的数据面修复资格必须使用独立的新请求和记录，不能重放旧请求。

## 文件与复现

`qualify_transport.py --original-root <固定原release源码> --candidate hepta_colab_chunk256_candidate.py --output <新的绝对目录>` 执行纯元数据/字节与合成事件测试；加 `--http` 在安装了对应 SDK 的隔离测试进程中执行 loopback 试验。它不构造真实账户 provider，不读取凭据或科学 job 账本。

`HTTP_FIXTURE_V1_RESULT.json`、`HTTP_FIXTURE_V2_RESULT.json` 和 `EVIDENCE.json` 保留结果、精确版本与主机终末身份。代码和报告按仓库交付；Library 先前已确认配额满，没有声称额外入库或删除现有文件腾空。
