# 原 native13 窗口的独立原始字节审计

## 结论

**PASS_INDEPENDENT_RESTORATION_AUDIT。** 原 H 作业 `mac/1a277c2bfc9-10ced-1c3cf` 的 journal 已恢复到独立私有目录。审计实际执行一次，仅使用 Python 标准库读取保留文件、解析已存控制包、核 SHA256 和逐字比较；675 项检查通过，审计用时 0.300679107 秒。新增 native、模型前向、solver、DP、训练、构建均为 0。

本报告关闭的是原窗口的调用与恢复证据缺口。它不把这次事务资格当成新的模型收益、泛化、全局 NDU 最优性、生产采用或正式 MCP 接线。

## 实际核对结果

| 项目 | 原始证据与独立核验 |
|---|---|
| 原始 ledger | 5,759 字节；26 行；13 对 before_native/native_returned |
| 调用计数 | 11 次 controller、2 次 patch；每一步累计上界与实际返回计数相同 |
| 转录 | 13 份实际转录 SHA 均等于 ledger 记录；所有只读输入包字节不变 |
| 控制状态 | 逐一重建 768 字节事件与 800 字节结果；序列 1–11 连续，17 个身份绑定一致 |
| 前向补丁 | 147 条固定 Q 词记录，恰为索引 0–146；49 个 Belief 词不变 |
| 逆向补丁 | 同一 147 条记录逐条交换 old/new；第二次输入恰为第一次输出 |
| 参数恢复 | 全部 196 个原始 binary64 词逐字恢复，不只验证修改支撑 |
| 完整 canonical | 原完整模型的 canonical SHA 与父本绑定一致；原生候选头重建后的完整 canonical 与既定候选绑定一致；逆向头恢复完整父 canonical |
| 完整容器 | 两份原始/返回 gzip 都已分页读回；全部 162,370 字节一致，没有重新压缩 |
| 故障 | 原固定 pre-COMPLETE 注入恰 1 次；最终 ROLLED_BACK / RESTORED_WITHOUT_COMPLETE |
| COMPLETE | 原资格和失败收据均记录 ABSENT；另一次精确路径只读查询明确返回 FileNotFoundError |
| 原 MANIFEST | 37 项身份全部核对：35 项完整原文、1 项原 ledger 的 20 行精确前缀、1 项候选 gzip 的全文件 SHA 元数据 |

全文件 SHA 服务为候选暂存 gzip 返回 162,369 字节与冻结 SHA `ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385`；本次没有下载该候选容器原文。父本和回滚容器则是完整原文比较。元数据读取不是一次跨文件原子快照，这一限制保留。

## 控制顺序及故障位置

1. INSPECT → INSPECTED。
2. PLAN → PLANNED。
3. BEGIN_EDIT → EDIT_PENDING。
4. 第一次原生 patch 执行；随后 EDIT_RESULT(PASS) → STAGED。
5. BEGIN_VERIFY → VERIFYING。
6. VERIFY_GATE(1, PASS)：制品读回。
7. VERIFY_GATE(2, PASS)：保留的完整前向证据。
8. VERIFY_GATE(4, PASS)：保留的冻结目标证据；passed mask 为 7。
9. ACCEPT_LOCAL(PASS) → ACCEPTED_LOCAL。
10. 主机在发布 COMPLETE 前注入固定 OSError。BEGIN_ROLLBACK → ROLLING_BACK。
11. 第二次原生 patch 执行精确逆向；ROLLBACK_RESULT(PASS) → ROLLED_BACK。

以上编号是 controller 次序；两次 patch 单独计数，总 native 调用为 13。旧 gate 2/4 的证据所有者依旧是已完成的 WSP32 当前数值 profile 验证。新窗口仅检查其绑定与事务执行，没有重新做 1,004 状态前向或逐态 DP。WSP26 的旧 H、WSP28 历史失败以及 WSP32 当前平台范围不因此改写。

## 为什么旧 MANIFEST 不能解释成最终成功

`journal/RESULTS.json` 和 `MANIFEST.json` 在故障注入前产生：当时是 ACCEPTED_LOCAL，计数 9 controller + 1 patch，ledger 为 20 行。之后故障处理追加 2 controller + 1 inverse patch，ledger 才成为 26 行。最终状态由 `FINALIZATION_FAILURE.json`、`FAILURE_CONTROL_HISTORY.json`、`FAILURE_FINAL_STATE.bin`、`FAILURE_STORE_HISTORY.json` 和 `FAILURE_RECEIPTS.json` 承接。

审计精确验证原 manifest 的 ledger SHA 等于当前 ledger 的原始 20 行前缀；没有把追加后的 SHA 差异误报成篡改，也没有把旧 ACCEPTED_LOCAL 文件当成成功发布。没有 COMPLETE，因此这里没有声称存在最终事务成功 manifest。

## 精确身份

| 对象 | SHA256 |
|---|---|
| 原请求，1,236 字节 | `c36ffdcd862a9329854223d79e4cbcae0a7a24a8570566e41a9a71a58ea57137` |
| 原 READY profile | `3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6` |
| 原 effect admission | `d345b93849f0f42b01c6f47f1a9a392e6fa3e5a3eb4a943dba036ce09bc3c1ab` |
| 原资格 RESULTS，1,633 字节 | `30a8c40c71f1622af243c11ea7e28ecf81460e18db9fec3a86e8fcebc79d26a1` |
| 最终原 ledger，5,759 字节 | `704ad65e9282bdc37ffac2c73ef00eca59b520ef70ea21667f29d4009d9c361c` |
| 原父本/完整返回 gzip，162,370 字节 | `f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd` |
| 原父完整 canonical | `a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2` |
| 原父 196 词 payload | `cd5aaef2fef36f1185d6f433c01c6fd538e49342d1311824aae24422948f9e44` |
| 正向补丁 | `a0737c340c54d7610606c09e922ecf554122a252982fd6b639084b8f64047f76` |
| 逆向补丁 | `4c0c1cad45cbc53f02aa2062678f34ca0f7b05cb4abcfdb638f09cac738bcd8e` |
| 本独立审计结果，44,776 字节 | `d8663e9095cc363b9eeb8d420a495b3c3068222f24f95a7cce0a0c0fec2c89ac` |

原执行 GO 提交为 `e4d9b0c9801bb6d1f52e3b689c99a7db7444e525`。原资格耗时 0.4110225470503792 秒；这是原作业记录，不是本次字节审计耗时。

## 恢复历史与证据边界

原未知只读请求 `wsp13-journal-exact-readonly-20261215-5177-v1` 未重放，其历史仍未解决。之后使用正常文件只读接口恢复确定路径。普通元数据读取发生过连接关闭，第一次本地落盘遇到 ENOSPC；这些失败保留。完成版本的 48 份原始文件已在 workspace、独立 /tmp 镜像和 functions store 三处核对原字节。较早的部分恢复目录不能当成完整副本。

公开包只包含审计源码、哈希、计数、范围解释和只读传输元数据。完整 196 私有词、参数补丁包、原始 private_native 转录及完整模型留在私有恢复目录，不进入本公开包。

这些转录是原执行记录，审计没有重新执行机器码来产生第二套结果。opaque digest 的一致不自行证明语义证据为真，也不证明所有进程静止。COMPLETE 缺失是有时间点的观察，不是未来永不出现的保证。全模型质量与端到端收益仍须由各自科学协议回答。
