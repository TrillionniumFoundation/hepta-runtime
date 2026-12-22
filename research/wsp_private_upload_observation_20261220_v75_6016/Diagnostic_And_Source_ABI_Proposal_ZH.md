# 私有输入上传的最小观测与精确源码 ABI 扩展

## 当前结论

这里是隔离源码候选和有限离线资格；没有安装、没有普通 plan、没有云上传、没有重放旧任务。候选为 18 个 job 模块和 23 个 control 模块。rank4 独立身份的科学源码、有限域方法、数据来源和计算预算另行冻结，本候选不执行它们。

首个 PUT 原失败只保留了 `requests.ConnectionError` 类型。该类型不能确定是 DNS、连接建立、对端复位、HTTP 拒绝或其它传输原因；旧 `ReadTimeout` 个案也已证明失败回执不能推出服务端没有收到完整内容。新源码保留白名单原因链，仍把错误时的远端效果记为 `unknown`。

| 对象 | SHA-256 |
| --- | --- |
| 新 adapter | `ec12ada34cd268bc501ff94ebe28d8f49cc50bd624cdb7c723b14ce77447507d` |
| 新 runner | `e4d0b7b95735c95ee621e5ff6f69918199dd24bb688cc7f939734fe5efb1d34f` |
| 新观察模块 | `16a44081f282c8ce38eb0a68d7c1c86cc850fea8aab1a668954b4eab5ac4edb5` |
| 不变的 private protocol | `c0b0e80b5441697b507425872ba8c7ca3fc1e0751b1f682f13ffc44458a38aae` |
| 不变的 phase-v1 sink | `0d7a935f3ff89a6fdf796e14d2b2225ccca4a421115f283daf455528ed9504c4` |

完整逐文件清单在 `SOURCE_CANDIDATE.json`；每个改动的完整文本差异在 `diffs/`。旧 11 个已注册 job descriptor 和已安装源码在本次操作中均未修改。后续正式版本发布还必须核对它们保持原值，并让 router 携带与 control 相同的新失败证明验证模块。

## 1. 首 PUT 的白名单观察

`stage_upload_diagnostics.py` 仅在原 PUT 抛出异常时被调用。adapter 仍只进行原来的单次请求；没有增加重试、没有改变每块 1 MiB、没有改变 connect/read 的 10/30 秒参数。观察调用受到第二层保护，随后使用 bare `raise` 抛出原异常。

独立诊断记录只保存异常类型的模块名/类名、32 位有符号 `errno`、adapter 从真实 `response.status_code` 注入的 100–599 整数状态，以及有限异常关系。关系来自 `__cause__`、`__context__`、实例字典中为异常对象的 `reason` 和最多 4 个异常类型参数。最多 8 个节点、24 条边、深度 4；环通过内部索引表示。

源码不读取异常 `str`、`repr`、traceback、认证 URL、请求/响应正文、headers、cookies 或普通参数文本。完整固定 journal binding 将原 job、payload、code、phase policy 和 private contract 绑定在一起。记录还包含该 PUT 的偏移、块长、chunk marker、完整 archive 身份、源码 SHA 和观测时间；它明确不授权 retry 或科学派发。

记录写到原自有私有 journal 目录下独立的 `<job_id>.private-upload-error-v1.json`，0600、create-only、fsync 后完整读回，最大 32 KiB。不会重写原 phase-v1 历史，也不会产生一个新的科学状态。

**适用边界：**这是固定 adapter 生成的 binding/payload、固定源码和自有 0700 journal 的观察器。模块本身没有对整个 binding 再做任意输入的完整键值白名单；32 KiB 检查发生在 canonical 编码之后。固定源码读取和 fsync 没有独立总 wall 上界，最终文件的 `O_NOFOLLOW` 也不能独立消除同 UID 对父目录的并发替换。不得把有限正常输入资格写成任意恶意对象处理器、同 UID 对抗保证或所有 I/O 的总 wall 保证。

## 2. 正式恢复的精确 ABI 选择

`stage_failure_evidence.py` 只新增三个已知完整源码族的选择：旧 private phase/chunks、当前 public-ML job 在 private profile 下的路径、本次带观察器的 job。选择同时要求 capture 中的 adapter/sink、原 runner、原 protocol 全部匹配同一组；不能拼接不同版本。新观察器的源码 SHA 也列入新族原文件读回。

`stage_continuation.py` 和 `stage_absence_control.py` 在已有原科学账本事务锁内读到原行后选择对应 pins，并逐件读取原 registered release 的完整源码。private profile 必须没有 public resource contract。原账号/请求/worker PID 和 start ticks、payload、kernel/session、immutable intent、独立 completion、完整历史和防重检查继续保留。

旧失败证明的返回结构不变。对两条保留原任务，候选验证结果与旧 verifier **逐值相等**，没有把历史 unknown 改成未执行或成功。

## 3. 有限离线资格的实际结果

冻结协议 `QUALIFICATION_PROTOCOL.json` 的 SHA 为 `000d6f7071966837278e58f1fd508eb0e8bd60f8131077e34a304ec8b9261655`。实际 `qualification_v1/RESULT.json` 为 7/7 通过、0 failure、0 error，CPU 0.810753572 秒、wall 1.812998723 秒；所有输入和候选源码前后不变。完整源码/输入清单文件（含末尾换行）的 SHA 为 `d85e137900e4f9c9db02e4abdf4a58e53863991b94a8d67f4841c02920038a87`。

七项分别覆盖白名单和秘密文本排除、关系图有限界和环、私有临时目录 create-only 记录、两份原失败证明不变、三组完整 ABI 选择、六个混合组合和错误 sink 拒绝、正常路径的字面 payload 与 continuation payload 逐字相等。异常对象只作为纯元数据输入，没有注入 provider，也没有进行真实网络、进程或故障/崩溃注入。

独立静审位于 `neuron_semantic_main_delta_v73/private_upload_observer_static_review_v75/STATIC_REVIEW_BINDING.json`，SHA `3306f983686836cc8adf9f32029a426217136bb878fabc82e8d191e53a91aebf`。结论是 `PASS_FOR_FIXED_PINNED_ADAPTER_INPUTS`，适用边界与上一节一致。静审没有执行测试、云请求或源码修改。

## 4. 仍须实际通过的正常输入资格

下一步只提案一次新的、非秘密的合成输入任务，走正常 private-input plan/execute/collect/release。其外层归档为 2,515,870 字节，与 rank4 独立身份归档的静态尺寸一致；正常 chunk 布局为 1,048,576、1,048,576、418,718 字节。原 60 秒 private child profile 不变，CPU soft/hard 45/46 秒、AS 1 GiB、FSIZE 4 MiB、单核、nice 至少 15；child 只验证官方输入/进程回执、源码和合成输入的完整字节身份并输出小型元数据结果，不运行矩阵、模型或训练。

成功门槛必须同时包含完整三块 PUT 回执、完整归档读回、真实新 ABI/source/payload 绑定、隔离子进程结果、两份最终官方 attestation、正常 collect 和 release confirmed。单独普通 plan、外层 controller exit 0 或元数据 child 的输出都不足以证明全链路成功。该正常成功资格也不能证明从未实际发生的错误分支恢复成功。

如果真实正常请求失败，只观察它的原身份与独立诊断，不重新 execute 或新 key 复制。原 archive 已完整且完整 pre-science 证据匹配时，才能由已审正常 complete-stage 接口决定是否续接；原 runtime 权威缺席时，才能由已审 absence 接口核销。

**尚未新增的分支：原 runtime 存活、archive 不完整。**现有两个接口不提供该状态的即时清理。不得删锁、强制改变 unknown、伪造 absence 或借新 key 越过预留。若该分支真实出现，需保留原状态，并另行实现和审阅 source-bound 的 pre-science abort/cleanup，或等待正常权威缺席证据。它是明确的恢复覆盖缺口，不能写成已闭合。

## 5. rank4 的执行门

新身份源码准备已经完成，但真实私有数据没有因本提案重新读取或重新上传。科学执行仍为 HOLD，直到正常发布的新 ABI、实际正常输入传输/收集/释放证据和后继计划冻结通过审阅。数学方法、prime 65521、原私有数据 SHA、逻辑操作预算和 60 秒资源 profile 都保持原冻结值；这份运行时工程提案不扩大或重算它们。
