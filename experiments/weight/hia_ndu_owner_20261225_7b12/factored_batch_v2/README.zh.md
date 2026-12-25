# 完整有限时域 HIA 七步批处理：实际 12 输入资格

固定的 12 个原输入已经执行完成。HIA 在一次调用内部直接解码完整参数银行、选择节点与动作、执行未归一化 belief 的矩阵和观测传播、计入当前调用成本并回溯 max 值。宿主负责完整身份、持久 IO、外层批调用和独立验证。

实际结果为 **860 次正式 native 批调用、5960 个完整状态逐字一致、56 个根动作值全部包含保存的精确参考 Q48 区间**。1956 次叶端输入约束全部通过，2980 次 ENTER 都在既定控制图内。9 个根决策可认证；broken 根的另外 3 个固定 belief 在 WAIT/RESET 并列处返回 abstain。没有添加 epsilon，也没有从相同 hash 推断数值相等。

这里的 5960 是状态机迁移后完整状态的比较数，不是 5960 个世界、不同神经元或不同节点。输入仍只有原第一开发世界的 396 个 fee 增强节点、437 条边、15841 个 primitive 参数区间和三个原根；每根四个预先冻结的 belief。完整目标保持 tick6 终止。

## 内核与不变的资源限额

导出符号为 `hia_factored33_batch7_v2`。8 个外部范围依次为 plan、4 个有序参数块、输入状态、输出状态、输出轨迹。每个范围最多 65536 B；现有 VM 的 10000000 ticks、16 MiB heap 限额没有提高。完整银行先在 HIA 解码一次，之后最多七步的节点、动作、边、权重偏移和回栈控制都由 HIA 执行。

固定内部 owned heap 为 332544 B；保守结构 tick 界为 8457283，函数调用深度最多 5。数值树栈另有最多七帧的范围。`RESOURCE_BOUND.zh.md` 与 `LOOP_BOUNDS.json` 说明这些界如何由 guard、自然循环和调用图得到。它不是任意 HIA 的终止证明，也不是 CPU 性能测量。

原始 Q48 端点首先逐词验证为 `scaled/2^48` 的物理 binary64 值，绝非直接把 scaled 整数作为实系数。每一个 word 的 codec 往返和独立 Fraction 相等检查都执行了。完整 4 块、顺序、长度、来源、generation 与读取期间不变性属于 owner 的验证边界；kernel 检查 typed shape 和身份字，不自行计算 SHA。

终止向量包含当前 c；continuation 为 `−c sum(q)+sum_y max V_child(qT·emission)`，没有重复扣费或额外 rho/A 变换。child q 是未归一化区间，允许 `W_d<=33+2280d` 的宽度增长；未将旧两步 width-one ABI 偷换为完整时域接口。

## 实际资格与保留的失败

| 阶段 | 原生调用 | 结果 |
|---|---:|---|
| build0001 | 0 | 非法 effect 名 drop 被 Core 拒绝，原失败保留 |
| build0002 | 0 | 同一成功 Core/object/ELF，资源界通过 |
| 5 个构造数值问题与 16 个拒绝例 | 36 | 128 个完整状态相等；正常错误保持输出不变 |
| admission0001 | 0 | UTF8 artifact 字段超过现有限额，在 context 派发前拒绝 |
| admission0002 | 6 | 使用现有 path-artifact 接口，正式 Core/encoding/evaluation/lease 资格通过 |
| 新矩阵原 owner 段 | 442 | 完成的状态和完整回执保留；随后两个磁盘故障 |
| 独立 recovery admission | 6 | 同 ELF、新 workspace 存储和新 owner/slot；未克隆原 DB |
| recovery 矩阵接续 | 418 | 从已确认末状态继续；没有重复原 native 前缀 |

矩阵的 860 次 native 对应 862 次 owner invocation 尝试。两次失败发生在已 pin 的 `hia_agent_runner.py` 写临时 ELF 的位置，先于唯一 native 子进程 Popen；原 Python traceback 与最后 intent 一致。原两个残留 lease 已经通过原 owner `release_slot` 正式释放，并核对 DB active=0。未直接改 SQL、删除锁或把 missing 当成 absence。

两个故障还导致异常文件和 RESULT 落盘失败，原空文件保留。之后的独立修订把 state 与 TMPDIR 固定到本任务 workspace，加入 immutable 原子写入和只属于本任务的应急 metadata reserve。后者的五项故障资格包括：重复写拒绝、未发布 ENOSPC 的一次确定性重试、发布后失败不重试、路径范围限制。恢复前缀只检查完整保存的 native 状态链，不重新执行这些 native 调用。

故障前已额外计算但未执行 native 的 14 个参考迁移会在接续时重新计算。因此实际参考状态计算总计 5974，而完整 native 对比数仍为 5960。14 个 actual case 进程段合成原 12 个逻辑输入；两次恢复不是两个新世界。

## 成本可核验范围

保留的实际矩阵段自 CPU 合计为 **433.323048547 秒**，native child 全生命周期 CPU 合计为 **191.261078 秒**。这些是可核验的已保存部分；case03/04 原部分段的 CPU 和 wall 回执因 ENOSPC 丢失，完整实际成本不能补为零。正式 invoke API 没有暴露纯 kernel CPU，因此该字段为 null。self CPU 还包括独立 Fraction 区间参考、完整 hash/owner 和 IO；child CPU 含子进程初始化，不能当纯运算时间。

恢复 admission 额外消耗 self CPU 2.159573164 秒、child CPU 51.83028 秒、wall 54.976680856 秒。原 admission、构造资格和编译阶段的实际成本另有回执。并行 case 的 wall 之和不是整体 makespan。

这次只把 5960 个固定迁移收拢到 860 个有界正式调用。旧单步矩阵没有恢复终态，所以没有完整的逐次调用 wall 对照，不能宣称实测端到端加速倍数。

## 环境重建与证据持久化

更早的单步 v1 5960 计划及旧 batch-v1 admission 因 executor 重建丢失终态，仍为 **UNKNOWN_NO_REPLAY**。本包是预冻结、预持久化的新版本，不能替旧请求补写完成。新的源、编译依赖、阶段快照和最终完整私有状态分别保存在 Library；最终公开清单仅包含源码、hash、聚合和经过删减的失败回执。

当前有效聚合入口为兄弟目录 `factored_batch_recovery_v1/aggregate.py`，结果为 `AGGREGATE_PUBLIC.json`。本目录的原 `aggregate.py` 与 `actual.py` 保留其最初冻结版本；旧聚合并不处理后来出现的两个故障段，不应拿它重跑旧路径。恢复的 source freeze、精确前缀清单、原 owner release 与独立新 admission 回执在恢复目录及本目录 `evidence_public` 内。

编译器使用固定 `TrillionniumFoundation/Hepta@62649f3b05e84ef1309837de52958ca6df8fb923`，worker/catalog/backend 全部逐 SHA 绑定。生成 ELF SHA 为 `a24759f40299e3f5b27050d4d5ebe620a86e85badcd88756040e702b9744b1a9`。513 文件编译闭包单独保存，未作为实验源码重复发布。

## 仍然明确的系统边界

本包没有新 E6 Actor forward、原 Bayes DP、训练梯度、新世界或模型参数提交。它证明固定完整有限时域程序的数值与控制执行接到了真实 HIA；没有证明模型质量提升，也没有生产采用。

目前 IO/持久 generation/外层调度仍由 Python 和 SQLite 执行，不能称完整 WSP 已全部 HIA 原生。资格使用隔离 e2f7a 编译/worker profile；线上 live 61325 profile 的外部 ABI 仍只有整数/布尔 scalar，这次结果不是线上 foreign-buffer profile 升级。

正常错误保持两份外部输出不变。两次输出复制之间的 trap、硬崩溃或丢回复仍是 UNKNOWN，不是硬件事务。完整风险门、真实质量证据、根彩票的单次随机选择和发布后回滚属于各自独立 owner 合同。
