# 原生轨迹决策与持久 owner 接合资格

## 已有资格与增量

复用 code-v4 的已完成资格、保留 ELF 和正式代码槽。3773 个案例、396 节点/437 边、16 次 future lease 不重复。原 HIA、3×u64→u32 ABI、245 静态操作上界和 1,000,000 VM step cap 不变。历史 v1/v2/v3 拒绝及 v2 VM [0,512] 未知原样保留。

新增 `open_trajectory_owner`、`action`、`complete_action` 和只读 `transition_status`。完整 owner/bundle/implementation/generation/epoch/episode/request/策略/图身份由宿主验证，再从原图构造三个词。词自身不能证明图身份。HIA 实际决定拒绝码、下一节点、游标、终止及 ticket 状态；SQLite 单事务发布结果。

这是隔离 Linux 的已有 `HIAAgentService.acquire_slot/invoke_lease/release_slot` 嵌入式接口，不是已安装 MCP 新工具或完整 Rust Runtime 构建资格。现装 controller/catalog 与 compiler62649 有差别。哈希、物理锁、entropy custody、generation 持久化和 I/O 仍是宿主职责，不称整个 WSP 全原生。

## 固定真实域

预算锚 E6；事务父 support-safe k=0；learned law 为主 J 比较。独立 law 相对 support-safe 的 J 下降已知，不称两 law 均优于父。只用原第一开发世界、固定两完整策略和 k48=23357967425323，无新 Actor/DP/PMF/世界/梯度。

三个实际根 episode 各只取一次 6 字节 OS draw∈[0,2^48)，整数 draw<k 选择 global，否则 safe；全部396字节策略保持整条轨迹固定。后续用第一条合法边作控制 fixture，不抽环境观察或支付。

另有显式标注的测试 episode，用固定 global 策略 WAIT/READ/RESET 原节点覆盖故障。它们不调用 OS/selector，不保留伪造的原选择 receipt，不算随机 episode 或质量样本。

## 次数与故障

| 部分 | native 次数 |
| --- | ---: |
| safe 初始化、primary 与 k+1 patch/质量、三个 root selector、父恢复 | 13 |
| safe issue、错误 child、正确完成 | 3 |
| 实际 primary 整条控制轨迹 | 2L，L∈[1,7] |
| WAIT stale/坏边/正常，READ/RESET 正常 | 8 |
| native 返回丢回复、owner commit 丢回复、图替换后恢复 | 6 |
| 发布损坏前原 ticket | 1 |

成功合计31+2L∈[33,45]；新轨迹核18+2L∈[20,32]。先持久化区间；实际 INVOCATION/RELEASE/COMPLETION 决定计数。receipt_observations 包含新调用后的回执检查，不是额外 native。

owner pending/issuing 与 native INTENT/lease/dispatch 先于执行。原请求不完整只观察，不重发；scalar child termination 未确认不释放 lease。两次 dispatch 前故障即使测试已知零执行，运营状态仍保持 pending，不制造完成。新请求键不能绕过 outstanding ticket。

验证冷重放、键重绑定拒绝、独立连接实际 file-lock 排他、复制物理 DB 拒绝、一次消费，以及 native 后图被换则不提交。并发范围是同进程独立连接/文件描述符，不泛称分布式证明。

新隔离 owner 的已发布参数实际改坏为 k+1，保存 forensics；先 fence 坏 generation/旧 ticket，再两门重验完整 safe-k0 父，发布更大 generation/epoch。已提交丢回复只能读原完成记录。旧坏 generation 的完成/未完成 ticket 均不可交付；旧批准父回执仍可读。此域只覆盖内容损坏和直接 safe-k0 父，不涵盖科学退化/任意祖先，不是 E6 策略回滚。所有 ticket 均无 external_dispatch_authority。

## 限额与持久化

launcher CPU5/100、wall190；stage CPU90/100、wall180、单 affinity、2GiB AS、32MiB文件；已有 native child 默认10秒/512MiB，无新 emit/VM。最多45 native，3根draw，1建owner UUID。各进程CPU limit不是累计后代硬账本；self/children/launcher/wall分别记，纯native CPU为null。原代码60秒context上界不重跑，不提高任何VM或buffer限额。

源包和原INTENT须先Library留存，唯一create-only dispatch；父死亡约束和metadata reserve沿用。OWNER_SOURCE_FREEZE单独冻结本次adapter/stage/launcher/依赖和513compiler源，不改代码阶段冻结件。硬中断、结果写失败、缺终态保持失败或UNKNOWN。完整私有模型/策略/PMF/DB留Library；Git只源码、脱敏汇总和哈希。无生产/总体质量升级。
