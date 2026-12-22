# Pocket4 F32：实际 HIA 输出进入正式参数事务并完整恢复

## 已完成的工程增量

Stage B v3 的原H job `1a29ca00b3c-d253-8980` durable exit0。两次真实live-v8 HIA返回值是正式MCP正向和逆向replacement的唯一来源。13个工具调用全部成功；HIA逆补丁、官方restore、generation2文件均完整逐字等于原9988B事务父。隔离槽位实际经历0→1→拒绝→2。没有模型forward、Actor、DP、拟合或生产修改。

这只证明参数执行链功能。质量仍不合格、NDU未定价，保留 `MECHANISM_ONLY_NO_SCIENTIFIC_QUALIFICATION` 与 `NDU_PRICING_UNAVAILABLE`。文件快照、SHA、请求、CAS与质量判定仍由Rust Runtime和Python承担，不能称为全HIA或F64桥接成功。

## 实际身份与返回

事务父和最终恢复均9988B，SHA `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。lineage parent仅提供目标词，9572B/SHA `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73`。candidate9988B/SHA `2e8d86f031e08ac0f4a12e134e01d289565909834942ac0dfdef2f5206af6312`。

张量 `model.scorer.3.B` 是F32 `[1,1]`、index0。child偏移9984的原字`5107e93b`改为lineage偏移9568的`f75d813a`。只有4字节改变。回滚目标是9988B child。

| 方向 | 三个u32输入 | 实际u64返回 | 输出小端原字 |
|---|---|---:|---|
| forward | 1005127505,1005127505,981556727 | 981556727 | f75d813a |
| inverse | 981556727,981556727,1005127505 | 1005127505 | 5107e93b |

输入、返回寄存器和四字节序列化均已单独保存；两份MCP补丁的replacement已对原生输出逐字复核。两次原生调用发生在隔离generation0，之后才切候选代际。正式restore独立核完整父文件。

## Stage A 原资格复用

21-op、1-block、3×u32→u64的live-v8函数只做原字相等、F32有限性判断和返回，无浮点、buffer、乘法或移位。33个冻结用例含12有效/21拒绝，同义baseline/candidate共66native+66VM，四通道逐例一致。独立refinement的五项义务是一次非空域SAT和四次UNSAT。原native验证job `1a29c738a84-d253-8544`、evaluate job `1a29c7540cf-d253-8579`，十资格原件744944B已全字回收。B各版本没有重跑A。

ELF13728B SHA `ea104b743083b218b6fefb059095fbf9a1009673db117813e2a4ab63125e2221`；Core artifact SHA `31afe1d55126f2d73348332b9592449cc01e994e70e9b83ea413c0fe23ee9f9d`。执行授权来自明确审阅后的operator事件，不从证明收据推导。旧hia_read UNKNOWN保持原身份，独立运输没有替其改变终态。

## 正式工具与完整失败记录

实际调用数：inspect3、read3、session-open1、session-query1、session-read2、patch2、restore1。另有initialize/tools-list两请求和initialized通知。完整transcript已核15请求/响应ID及全部无错误响应。不可变session在修改前后仍返回同一9988B。Runtime正常exit0，没有强制关闭、未知回复或尾部半行。

实际Runtime63676760B、SHA `de1c731ef7999c0ea2e253f6f15318557fe3228cf0c0f84fe33eaa0d89128c92`，原配置和admitted root保持，weight_workers={}。source_commit_attested=false，参考源码不冒充二进制构建证明。服务不解释或强制研究质量schema，拒绝仍是客户端合同。

v1 job `1a29c86f468-d253-8720`因NOFILE128不足309而失败，0native/0tool；v2 `1a29c8d915f-d253-87db`因parser继承hard12CPU/2MiB不足其25CPU/64MiB要求失败，0native/1inspect/0patch。两失败完整保留。v3仅提高父/MCP继承hard，soft10CPU/2MiB、NOFILE512及其余预算不变，Runtime守卫不变。七工具子进程源级闭包详见 `SUBPROCESS_RESOURCE_CLOSURE_ZH.md`；预计10parser是静态计数，不冒充实际进程追踪。

## 成本和完整证据

v3 post-fsync终末：self CPU0.507723s，waited children0.386143s，合计0.893866s，wall1.954179414s；self峰值24984KiB、累计waited-child峰值51708KiB。Python输出880990B，确认Runtime工件/manifest32235B。completed/resource_pass均true，原H终态exit0，日志durable且完整。

24CPU是完成验收门，不是所有后代的硬聚合帽。H保持1CPU/1.5GiB/75s，加60s内部guard；Python写前4MiB、每文件2MiB及终末8MiB保持。共享snapshot/audit开销不在该输出合计。打包另计CPU0.104840s/wall0.457328s；Stage A、两失败、运输及外部服务成本不含在0.893866s，不能当作完整流水线成本。

完整本地原件位于 `/tmp/wsp0b80-pocket4-f32-hia-payload-preparation-v3/completed_v3/`：45成员920387B，包括37原输出、OUTPUT_MANIFEST、6正式Runtime文件、包索引。`stage_b_v3_exact_evidence.private.zip` 为247687B/SHA `b5868f766d250d185428230df929c1eec4fd8ba595cd425d17b9026971f1f90c`。所有成员长度/SHA及整个父文件等式已经独立复核。

原RESULT5030B/SHA `18dc50c0c6bfd2a021d9e11e15605674b4470afae4dd29b2129598dd587c16b6`；OUTPUT_MANIFEST4563B/SHA `a2baef0fb53c7ec9ad1c186e05033d982c57a9dadba090d9fb50da984040869f`。`SAVED_TRANSACTION_AUDIT.json`记录保存寄存器、13工具、快照、全字恢复和成本，0新执行。原H终态文件是 `STAGE_B_V3_FIRST_STATUS_RAW.json` 和 `STAGE_B_V3_FIRST_LOG_RAW.json`。

最终冻结协议17064B/SHA `d2fcaded403f6f17221b9bd969de66bd672afe721128abbafab9212d248e4c69`。源码及允许发布的证据追加至原Runtime研究目录；原准备提交145dc5b89ad35018f47c6c0c045d3888d6876192不被覆盖。Library已有配额拒绝，未成功上传的包不写成已归档；私有原件当前保存在本地和原Desktop隔离目录。

F64 payload桥接仍需独立可执行Runtime身份及受界事件。本次F32结论不替代原READ49/196 F64目标。ROG退役构建目录不重用，当前依据正式云合同和X230实际容量准备不同主机的有界构建路径。
