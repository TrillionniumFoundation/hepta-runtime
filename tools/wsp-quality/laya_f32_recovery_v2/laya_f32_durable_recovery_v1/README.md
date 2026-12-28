# Laya F32 宿主持久事务：证据恢复批

本组件将配套 F32 HIA 内存核接入原样保留的 failure_recovery_v1 RecoveryStore，并在新的隔离目录完成 7 个固定生命周期场景、8 次实际参数原生调用。没有调用质量门，没有执行模型前向，也没有更新生产权重或服务。

## 遗失说明与新批次

旧本地 F32 持久事务资格曾完成并生成三组 journals，但原始记录和私包在临时执行器重置后丢失，且此前未上传至持久位置。这里保留 RECOVERY_LOSS.public.json，明确旧记录缺口、保留的历史摘要和新增恢复成本。当前文件来自一次新的冻结、执行和读回，不能用来冒充原 journals 或旧 archive SHA。

本批使用新 ELF e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c（17832 B），其 7379 次内存资格见配套组件。宿主 transaction_recovery.py 仍为 11443 B，SHA256 22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e。

## 精确工件角色

前像为真实当前六 tensor 适配器 9988 B / 94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0。诊断目标为 9988 B / 9df4e4f18d21c76fc0c661e20e7970733a41e1ee86be34ef83ec48882fbdb3e2：四个 scorer tensor 替为已观察的历史父值，当前两个 ACT tensor 完全保持。

历史父文件实际只有四个 scorer tensor，9572 B / 52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73。我们没有重建缺失 ACT，也不把混合诊断目标称为完整历史父策略。RecoveryStore 中的 parent 名称在此仅代表当前试验的原始前像。

## 实际七场景

| 场景 | 原生参数调用 | 实际结果 |
| --- | ---: | --- |
| 正常诊断撤销 | 2 | HIA 正写；宿主发布；记录预定工程撤销；HIA 逆写；宿主发布原生逆写结果；完整 9988 B 前像回读相等 |
| 发布后受控异常 | 1 | 已发布诊断目标；context finally 通过持久 snapshot 恢复前像 |
| 发布窗口 SIGKILL 后重启 | 1 | 自建进程正写后，active 已替换且 journal 仍 prepared；真实 -9 退出；只接收事务目录的新进程使用 snapshot/journal 恢复 |
| expected mismatch | 1 | 最后一个 F32 词不匹配，Core 状态 2；发布前拒绝 |
| replacement NaN | 1 | 最后一个 F32 词 NaN，Core 状态 3；发布前拒绝 |
| ACT 保护变更 | 1 | 第 65 个 ACT 词有限位变化，Core 状态 4；发布前拒绝 |
| 历史四 tensor 长度 | 1 | 实际 9572 B 历史父文件不符合六 tensor ABI，Core 状态 1；发布前拒绝 |

三个已发布场景均恢复完整原始当前候选。四个发布前拒绝场景的 active inode、mtime_ns、长度和内容均不变，没有创建 journal 或 snapshots。正常场景确实用 HIA 逆写产物；两个中断/异常场景使用宿主 snapshot 恢复。后者不应记作 HIA 参数逆写。

实际结果 SHA256 为 de2e5704ae98f4ff4c5b20890236b326a3a30468397f700d691894e08a0b6e9d。8 份原生调用收据记录实际六参数字、状态和输入/输出 SHA；三组 journals、0400 snapshots、归属 binding、events、SIGKILL 和新进程恢复记录均保存在本批私包中。

## 持久性责任与质量范围

HIA 只在受控内存副本中执行两遍检查和字节写入。宿主 RecoveryStore 负责 cooperative flock、0700 隔离目录、不可变父/候选快照、journal、fsync、atomic rename、归属检查、异常清理和重启恢复。编排层先完成 native 正写和完整 byte/hash 校验，才准备发布事务。此处没有声称纯 HIA 文件事务。

正常撤销由固定资格协议预定，记录为 rollback_required_by_qualification_protocol。没有统计输入，没有模型质量门，更没有模型提升或部署许可。这个工程闭环不能替代真实 Laya 质量评估。

范围仍受 Linux 文件系统、loader/hardware 和合作写者假设约束。7 个实际场景不覆盖任意掉电点、任意硬件故障、非合作写者或所有进程退出组合。未知 active hash 的冲突处理属于旧恢复层的已保留资格；本批没有重复整个旧 13 场景或把旧结果计入新增调用。

## 成本、复核与复现

本批完整资格子进程及等待的 crash/recovery workers CPU 为 0.130811 秒，wall 为 0.314639088 秒。原先丢失批次观察到的 CPU 0.394019 秒单独保留。内层函数/worker CPU 是完整进程成本子集，不重复求和；内存资格、编译和归档成本也分别列示。

review_cycle.py 只读取保存的证据，复核 8 份收据、3 组 journal/snapshot、源与输入 pins、真实 SIGKILL、新进程恢复、正常逆写以及最终原始字节。该次作者自审通过，CPU 0.001752477 秒；它明确标注 independent_reviewer=false，且不重新执行原生或故障注入。后续独立审查应单独标识。

复现时取得配套私有输入和本批合格 ELF，将四个固定输入放入 inputs，核对 FROZEN_DEPENDENCIES.json，使用 run_with_cost.py 指定 inputs、全新 out 与 receipt。随后用 review_cycle.py 读取新工件。例行恢复 worker 只接收 case 目录，不需要 candidate/ELF 路径。不要复用已执行的 out、伪造新的“旧”journal，或将这些隔离工程目录用于生产安装。

## 未计量成本

COST_COVERAGE.public.json 区分完整子进程成本与未计量项目。Agent 推理、MCP/provider 与网络、源生成/复制、Library 物化、归档读回和外层 wrapper 的 CPU/能耗没有完整计量，不能视为零。上述资格成本不是端到端总成本，也不构成全局 NDU 收益证明。本次文档和持久性索引更新没有新增原生、模型或世界调用。
