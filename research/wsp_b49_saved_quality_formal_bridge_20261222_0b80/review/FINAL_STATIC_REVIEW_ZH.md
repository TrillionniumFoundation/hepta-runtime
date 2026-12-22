# B49 保存质量绑定与正式事务：最终独立静审

## 结论

最终七份运行源、两个实际 case 封套与已完成的小故障资格接线，未发现新的执行前源码阻断。此前指出的 **HEAD 已 rename、内存 generation 尚未更新** 回滚窗口，已由磁盘 HEAD 驱动的恢复及终末核验收口。

已只读核实原小资格 H `1a29ee28b56-d253-beee` 的 durable exit 0、完整 400 B stdout/0 B stderr、冻结协议、RESULT 及五个微型工件。它注入一次 rename 后异常，在故意恢复旧内存 generation 0 后，仍从磁盘 generation 1 恢复完整父字节至 generation 2。两份实际协议新增的四份资格原件共 8,148 B，与此原事件完全相同；没有重跑资格。

**可交 ROOT 做最终实际 case 冻结。** 当前 `PROTOCOL_COMPLETE_DRAFT.json` 仍保留 `execution_authorized=false`、`native_load_authorized=false`。本 note 不替代 ROOT 的实际事务批准，也不声称两个真实候选已完成本次 native/MCP 事务。

本审阅没有导入目标模块，没有打开科学参数 body、Q、动作、SUPPORT_AXIS 或逐 state 数组，没有执行资格、模型、HIA、MCP、求解器、Actor、BFS、DP 或 PMF。

## 固定身份与元数据核对

最终 case 索引：5,483 B，SHA256 `7fe2da4585ecc34ec68e1be85538df10be6a3175309db8fdd89837f76001c93d`，全部 30 项逐字身份通过。此前源审索引为 `89ef9b2be5485e7291892aaffc1d05f5bb6b2f46e8a412d89ee94aecac602b3f`，25 项亦全核。

| case | 完整草案协议 SHA256 | 原科学事件 | 候选 body SHA256 |
|---|---|---|---|
| original_qp | `8bda4012ffc1723c0f2127bf019e83a65cca9ff881559396c45b5a6d76fbb5ab` | `1a29e8e91f9-d253-b7bd` | `7a4919bc25811c1a33f0a2ed8921c2c67c968a83177937a0ed5aba3cf8da8e82` |
| exact_repair | `d56c83f5421c46667dbda1776339b99974ce8754dc5fb6d308471941a6a8d11f` | `1a29ebdb782-d253-bbe7` | `471acc6fb29e3d36f0093cf8c4bdd5bb20f3a8ee271730df63918283448f9f33` |

两个 case 共用父 body：1,568 B，SHA256 `f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033`。196 个 F64 原字与加固定 header 后的 2,032 B safetensors view 分别有身份，未混用 SHA。

七份运行源共 60,702 B，保持前次审阅原字。分别核了两 case 各 14 个既有 metadata 角色，含重复来源共 28 次身份读取；没有读取被这些元数据引用的科学数组。完整输入清单各 34 文件、1,135,397 B 与 1,149,322 B，stage index 与协议逐项一致。相对原 30 文件草案，只修改 `inputs`、`slot_fault_qualification`、`pending_qualification_binding` 三个顶层字段；科学身份、源码、预算、工具调用数及权限均未变。

## 质量由保存证据派生

`saved_quality.bind_evidence` 串联原 H START/终态、冻结协议、顶层 RESULT、phase seal 与 phase RESULT。原 argv 必须含实际协议 SHA，key 一致，durable/complete/publication 为真，timeout/cancel 为假，stdout/stderr offset 0、EOF、seen/stored/同步/截断/错误字段相容。177 世界、1,236 支持状态和 `filtered_direct_belief49` 教师身份固定。

两 case 都从原 QP prepare phase 取相同父参数、教师支持轴和父 Q；候选分别来自原 solve 与新 repair。候选 Q、动作、逐行记录必须属于相应 actual seal。原 producer、body geometry、CachedProgram、joint deploy、numeric profile 源 SHA 固定。旧科学事件记录的数值环境属于保存证据的信任链；此事务不会再次运行 BLAS/sigmoid，不产生新的 producer 数值资格。

实际 MCP 候选完整读回之后，`assess_saved_outputs` 才作质量判定：逐行有限值、实际合法 mask 与严格 `>` 的 first-index 动作、教师动作、逐行身份、Q0..3 原字保护、196 字有限、147 字不变，以及保存 F64 字对应精确有理值的 49 字原半径。正负零仅在分数比较中等价，保护字段仍按原字比较。

原 summary 的 accepted、mismatch 数和 teacher-PMF 标记仅在派生结果之后作一致性检查，不是预先提供的准入布尔。本门检验固定教师实现与实际字几何，不重新验证全部 1,977 代理约束或重算 PMF。研究质量拒绝可以与事务机制通过同时成立，但必须保存原因并恢复完整父。研究接受也必须恢复。

## 原生输出、正式工件与完整回滚

每 case 使用已有准入根内的独立 slot 和 MCP session，不扩大 roots 或改生产配置。原生 stage 的实际输出是 48 个 W2 词及 1 个 b2 词正式补丁的唯一 replacement 来源。正式两补丁及完整读取必须得到已评价候选的完整 view；父 session 前后保持原 snapshot。

native inverse 在 generation 0 先运行，其输入为实际 MCP 候选 payload；完整逆 body 等于父后才激活 generation 1。这样不会把可能 native abort/trap 的逆调用留在候选激活之后。常规恢复依次逆 b2、逆 W2，要求正式恢复、native inverse 和完整父 view 三者相等，再进入 generation 2。

原窗口是 rename 成功后 fsync/readback 抛错，旧 memory head 仍可停在 0，finally 可能跳过恢复。最终 Slot 的收口如下：

- 写入前登记本 Slot 允许的完整 generation、artifact 和前驱身份；磁盘 HEAD 只能与已登记对象完全相同。
- rename 后立即更新 memory head，但 finally 仍重新读磁盘，覆盖紧邻赋值的异常窗口。
- 磁盘 generation 1 必须恢复全父；恢复对象只有与本 Slot 先前登记字节完全一致才可复用。未知或部分工件记 unresolved。
- 终末核对磁盘 HEAD 指定的实际工件，不改查旧内存指向的父文件。

单 fixture 使用同一 common/Slot 实现，固定 ASCII 父/候选。`require_slot_qualification` 在实际首次 native/MCP 前重核原协议、原 H 完整终态、RESULT、common/Slot 原字，以及一次注入、磁盘 1/旧内存 0/最终 2/全父恢复标记。四原件的实际和为 8,148 B，低于声明预留 64 KiB。

失败清理只处理已确认正式工件，逆序各最多一次，不重放 UNKNOWN。host emergency 恢复即使成功，机制仍标失败。server/native/descriptor close 或最终 HEAD 异常均否决成功。范围是单写者、可捕获异常，不扩大为 SIGKILL、断电、任意并发篡改或全部 OS 终止下的回滚保证。

## 资源及结论边界

成功路径每 case 为 2 次 native、14 次 MCP tools、16 次有响应 RPC 加 1 次初始化 notification；零新模型、encoder、Actor、LP、DP、PMF、HIA emit/verify。文档将二进制当前已有运行史与其原 build 记录中“当时零次运行”分开。

一核、H 75 秒/1.5 GiB；controller 与 Runtime 各自 AS 768 MiB、CPU soft/hard 10/25 秒；Python 60 秒 alarm、终末自身加已等待子进程 CPU ≤24 秒均保持。24 秒是聚合验收，不是共享 CPU 硬限。Python writer 4 MiB 写前总额/2 MiB 单件；8 MiB 是最终 Python 文件加确认 Runtime 工件的验收，不涵盖未枚举私有 snapshot/audit metadata，不称整棵 Runtime 的统一写前硬帽。

actual RESULT 的 passed 仍需与终末 completed/resource_pass、原 durable exit 0 和完整日志合用。质量语义由可信 host 协调，Runtime 服务与 HIA kernel 没有证明整套事务。始终保留 `production_NDU=false`、`eligible_for_adoption=false`、无生产采用、无 live v9 export。固定已曝光 177 own-law 教师实现不转成新世界、独立 law 或真实交易收益。

## 审阅留存

- `STATIC_INPUT_BYTE_CHECK.json`：15,169 B，`4a7cc3ce08f96187545cad791c8dcdd7f336c2615b2e55b4bdf047b717b54bda`。原 25 项索引及两 case 既有 metadata 角色链。
- `FINAL_CASE_BYTE_CHECK.json`：7,299 B，`9d7745ef1a1a5c14fc5029b272e19bdb1433e1d85cb517f26b1d24ec3bd44265`。最终 30 项索引、真实小资格、完整草案最小差分与四原件接线。

静态审阅完成；本 note 没有要求新增科学、扩大预算或可选测试。下一步是 ROOT 对这两份固定完整草案的实际执行审批。
