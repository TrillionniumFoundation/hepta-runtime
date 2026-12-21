# 隔离 F64 owner：原生 patch/inverse、完整模型 lease 与进程恢复资格

## 结论

冻结的 28 个资格案例已经唯一执行完成，全部达到预定结果。47 个子进程中 34 个正常退出，13 个在预定位置被 SIGKILL。留下 28 份完成的 native 调用收据，并保留 3 份没有完成收据的原生调用意图。没有重跑资格，没有新增 Actor、DP、拟合或科学候选，也没有修改生产模型、生产路由或 MCP 注册。

新增能力是一个**可执行的本地 Python 研究 owner，调用不变的 F64 native ELF**：内部读取固定科学证据；以同一请求 journal 连接验证、完整模型版本、CAS、原 CommitPlan 和恢复；读者 lease 绑定完整 Actor 输入模型。它尚未注册为生产 HeptaRuntime owner，不能将本结果称为整个系统已经原生化。

真实四个拟合候选全部被拒绝；parent no-op 仅保留原件，不获得质量通过身份。事务成功路径使用单独的合成准入配置，以已存在 E6 为固定目标，只验证事务机制。**本次没有产生新的模型质量增益，也没有完成 NDU 定价。**

## 冻结和实际执行

源码在执行前已由 root 完整独立审阅，预提交为 `1e88f2a3c0b888ea199ca9498e46b4353be5fa45`。执行绑定以下原件；完整私有包保留原件字节、源、输入和日志。

| 原件 | SHA256 |
|---|---|
| `SOURCE_FROZEN.json` | `e18ca68fb8791f25e6f78bfe8848924cba4acbb76a55bcc5d6fa14b5c7cac9e9` |
| `PROTOCOL_FROZEN.json` | `32cbd13dc051d16a979a1cb387f2bc4debe15f49f74f30899f480f5afc5bf51a` |
| `ROOT_REVIEW.json` | `3da91386109ef250269f6a233a04610c0f0a009d7ff7859116fa86b1fe427411` |
| 原始 `run_v1/RESULT.json` | `c688f303e3d0e43c562302fd55a615fb32f5c3eb4de8698dbb0f27411a7c20c3` |
| 公开 `PUBLIC_RESULT.json` | `4c342e881a11a097908155f11455cf90e153d87b15f86f36cdd359a325c3fd93` |

外层记录覆盖解释器启动至退出及已等待的子进程：CPU **67.729807 秒**，wall **75.539337708 秒**，peak RSS **41,380 KiB**，退出码 **0**。外层计量进程自身另用 CPU 1.026020968 秒，两者合计 68.755827968 秒。原预算为 CPU 120 秒、wall 180 秒，没有触发预算终止。`whole_call_v1/WHOLE_CALL.json` 绑定整次 stdout/stderr；stderr 为零字节。

28 次完成 native 调用的已记录 wall 合计为 1,595,942 ns；其 CPU 采样合计显示 0 ns，不能理解为实际零成本。该短内核时间不包括固定输入验证、模型解压和身份检查、journal/fsync、故障进程、恢复和 lease 检查，也不是模型改进的收益指标。完整 owner 资格成本以上述整次计量为准。

## 科学准入没有被事务成功替代

真实 `trusted177` owner 从原冻结 `ORIGINAL_GUARDS_ALL_ARMS.json`、`DEVELOPMENT_CASE_SUMMARIES.json` 和选择文件重建结果，仅使用 validation16 和原 original49 保护域，不把 audit145 加入新选择。这里是读取既有结果，不是重新运行模型或 DP。历史 guard 与 audit145 内 17 个世界的交叉仍然存在；全部 177 世界都已经曝光。

| 冻结候选 | validation16 负值差状态数：independent / learned | 原 R4 | required-path failure 数 | 采用 |
|---|---:|---|---:|---|
| raw ridge | 541 / 533 | 通过 | 0 | 拒绝 |
| raw same-J Adam | 543 / 535 | 通过 | 0 | 拒绝 |
| aligned ridge | 864 / 854 | 通过 | 0 | 拒绝 |
| aligned same-J Adam | 832 / 822 | 通过 | 0 | 拒绝 |

四个候选的原选择拒绝均包含：原 46,686 条保护约束失败、Fraction 外盒失败、validation 双 law 任一状态价值回退、原结构或路径合并门失败。最后一项在这些实际候选中来自结构项；每个候选有 16 个结构失败世界，**路径子项实际失败数为 0**。owner 保留 R4 真通过和路径零失败，没有将所有子项硬编码为失败。NDU 仍为 `UNPRICED`，未将缺失价格当作零成本。

真实四个请求的最终状态均为 `REJECTED_UNCHANGED`，epoch 仍为 0，完整 parent 字节未变，没有调用 native。parent no-op 为 `RETAINED_NOOP`，同样不运行 native；其原科学 guard 失败没有被清零。请求不能携带 accepted、callback、证据路径、profile 或自选阈值，12 项请求/JSON 拒绝控制均达到预期。

## 事务和恢复的实际证据

| 能力 | 本次实际观察 |
|---|---|
| 请求身份 | 相同 request 与 payload 返回原完成结果，不重复 forward；同 request 不同 payload 被拒绝 |
| 并发 CAS | 两个独立进程从相同 epoch/version 提交，只有一个发布；另一个被判陈旧；只有一次 forward |
| ABA | 完整父模型恢复到原内容版本，但 epoch 变为 2；持有 epoch0 的请求仍被拒绝 |
| 完整 lease | 旧 lease 在 owner 0→1→2 时始终读取同一个完整 parent；不是只比较 Q147 子向量 |
| 已完成新版本 lease | epoch1 E6 的新 lease 与旧 parent lease 在另一进程重启后分别保持原完整模型身份 |
| 保存 PLAN 恢复 | inverse 已完成而未发布的案例，恢复前后 PLAN 数都为 2；重载原 PLAN，没有再运行 inverse 或 forward |
| 未知 inverse | 旧 PID/start_ticks 仍活着时返回 blocked；旧进程结束后才记录未知尝试并允许有界第二次 inverse |
| 错误模型与页 | 修改 owner 自有 E6 副本、修改已保存 native guard 页的两个反例均在发布前失败；原外部模型未变 |

最终 28 个隔离 owner 中，13 个保留 epoch0 parent，5 个以合成配置完成 epoch1 E6，10 个恢复为 epoch2 parent。这些数是测试场景结局，不是 28 个真实模型采用事件。

10 个恢复案例均回到**同一不可变 parent 版本**：完整 162,016 B gzip、全部 196 个 F64 head word、布局与固定 Belief49 一致；epoch 从 0 经 1 到 2。模型是 85→48 tanh→4，共 4,324 个学习参数，并绑定固定物理/decoder 工件、原 Actor 源和数值 profile。只读回该完整模型并不构成一次新的 Actor 前向。

13 个 SIGKILL 位置包括请求/决定日志、forward native 意图/完成/发布前/rename 后/fsync 后，以及 rollback 意图/native 意图/native 完成/发布前/rename 后/fsync 后。发布前遇到终止时保留未发布父件；发现 forward 已 rename 时核验原计划和完整模型后补目录 fsync 并完成同一请求；rollback 已 rename 时核验完整父件、补目录 fsync 再完成恢复。

原始 3 份未知 native 意图来自 `crash_02` forward、`crash_08` inverse 和 `inverse_process_alive` inverse。没有根据缺失收据猜测内核已经执行。所有未知意图、原 PID/start_ticks、进程日志、失败和恢复尝试均留在私有包，**不声称 native 调用恰好一次**。

## 保存文件回读与归档错误记录

不导入 owner 的单独保存文件脚本核对了 1,408 个运行索引成员，共 29,153,924 B；27 个原输入摘要不变。它比较 28 个 active 完整模型和 168 个存储模型副本，仅发现预定损坏控制中的 E6 副本与原件不同。10 个恢复模型、完整 head/布局/Belief49 和旧 lease 的三次观察均与原件一致。这是同一作者的事后文件回读；没有称为独立科学复跑。

该事后脚本首版在完成所有检查并写出公开投影后，因 `/tmp` 别名与磁盘绝对路径的 `relative_to` 不匹配，未能记录自身源摘要。原源码、部分投影及错误说明保存在 `postprocess_saved_v1_failed`。新报告脚本只增加路径 resolve，重新读取保存文件，CPU 0.500110428 秒、wall 0.500152772 秒；它没有运行 owner/native/Actor/DP/fit，也没有改变原资格源、协议或结果。原资格唯一运行本身正常完成。

## 与主线能力的关系及仍未接通的边界

主线 `7771c16975141de0769036582182255dce990163` 已有真实 Pocket4 9,988 B adapter 的 11 次正式 MCP 工具、F32 单 word patch/restore、完整 immutable snapshot 与客户端 CAS 0→1→2，也有 v8 整数准入两导出的 128 native/128 VM。那些实际实验未在这里重跑。

这里新增了此前缺少的**研究 owner 内部科学证据约束、完整模型 lease、同请求 durable journal、真实 CommitPlan/CAS 接线和进程恢复资格**。原 F64 core、ELF、profile 均未修改。本 owner 的证据是安装时固定的本地原件，属于受控进程/文件系统信任边界；它不是对恶意同 UID 修改的生产鉴权系统。

尚未接通：生产 worker 读取该 lease 的入口，正式 MCP/Runtime owner 路由，动态新候选的可信评估服务，带价格与摊销合同的 NDU 准入，训练/优化器状态迁移，以及 Agent 自主生成并选择有实际质量提升的权重方案。正向事务 fixture 不能替代这些工作。

本次故障资格限于**进程 SIGKILL**。逐级 mkdir/fsync 和恢复后目录 fsync 已实现并通过对应进程故障场景，但没有进行物理断电、设备缓存掉电或文件系统灾难恢复试验，不能外推为那些条件已获验证。
