# HIA WSP owner 完整身份与决定重放修订 v2

本目录修复独立审查在 `a9e2e73e9f62448eba2c7d000c42d11d5e6be436` 中发现的两个宿主控制器缺陷。原目录、原提交及先前的真实原生结果保持不变。本版没有新增模型训练，也没有把控制器宣称为 HIA 自举。

## 修复内容与边界

1. `_begin` 和 `_finish` 原来使用 Python 字典相等。Python 允许 `False == 0 == 0.0`，因此某些 wire 身份不同的完整 head 会被接受。现在比较 `wire(head)` 的规范 JSON 字节，保留 bool、int、float 的区别，并包含完整 artifact、generation、epoch、state 和 reservation。
2. `decide` 原来先读取质量证据、运行外部回调，再查询已完成操作。现在在外部工作前检查请求身份：相同请求已完成则返回持久结果，不同字节返回 `E_WSP_REQUEST_CONFLICT`，未完成原请求返回 `E_WSP_UNKNOWN`。随后 `_begin` 仍在 `BEGIN IMMEDIATE` 内重复检查，以处理回调期间另一连接完成、冲突或留下 intent 的竞态。

这不承诺新请求的质量回调全局 exactly-once。两个尚未获准的新请求可以分别运行只读质量验证，最终写入仍由事务中的原请求身份与完整 head 控制。质量回调须为受信、可重复、无发布副作用的验证器。已完成重放返回历史决定，不代表重新认证模型，也不执行生产应用。

## 实测结果

`metadata_regressions.py` 从固定原始源码和修订源码加载同一 owner 类，使用独立 SQLite namespace。它不导入模型、不调用原生 backend。

| 检查 | 固定旧版 | 修订版 |
|---|---:|---:|
| `_begin`：bool generation、float generation、bool epoch | 0/3 | 3/3 |
| `_finish`：bool/float generation 类型变化 | 0/2 | 2/2 |
| 完成请求在读取失败/回调失败之前重放 | 0/2 | 2/2 |
| 冲突、intent、unknown、非法 key 在外部工作前拒绝 | 0/4 | 4/4 |
| 新决定及第二连接在回调期间完成/冲突/intent | 4/4 | 4/4 |
| 合计 | 4/15 | 15/15 |

定向比较消耗 0.05460 秒 CPU、0.05469 秒 wall；原始源码 SHA-256 为 `ba0f71be5295bb5027aa0ec4f56f875159cc089c6707c514fac81cddba3d0b4e`。`original_owner_pinned.py` 保留该精确字节，避免用修订版伪造旧版失败。

真实原生重验在 ROG 的专属目录完成，H process `1a29c9296a6-d253-8854`，退出 0，终末发布确认，耗时 14.711912572 秒。编译器固定为 `329f2fa161091262ae6f24bff91256a66047e4f5`，未修改部署的 PATH、release map 或默认 backend。

| 真实接入指标 | 结果 |
|---|---|
| 固定 worker / 冷启动 consumer | 20 / 27 个进程 |
| 原生 workload | 正向、逆向、尾部非有限、未编辑坐标 stale，共 4 案 |
| 真实模型 head | 196 个 F64，修改 49 个，保留 147 个 |
| 并发发布 | 2 个进程竞争，1 个获准；败者原生调用 0 |
| bool / float generation | 均 `E_WSP_STALE`，artifact 读取与原生调用均 0 |
| 已完成决定重放时证据服务不可用 | 返回原持久结果；读取、质量回调、原生调用均 0 |
| 质量拒绝后回滚 | 同一对象全部 196 个 word 逐字恢复，参数 generation 0→1→2 |
| 代码 slot 回滚 | 后续 acquire 取 generation 0；原已保留 generation 1 lease 完成参数逆向 |
| 其他负例 | 冲突 key、错误 artifact、stale parent、released lease 均拒绝 |
| 未知执行 | durable intent 后故障退出 73；原 reservation 保留，原请求与新 key 均不能重放 |
| 新模型 forward / 反向传播 | 0 / 0 |
| 生产模型采用 | 否 |

质量回调再次使用先前完整 305-world 证据，不是新的模型消融或独立保留集。原候选的 learned utility、生产 NDU、状态价值/CVaR 门仍不合格，故实际行为保持拒绝并回滚。接入验证成功不能替代模型质量改善。

## 原生与宿主职责

| 职责 | 本版实现与实际验证 | 当前边界 |
|---|---|---|
| 完整 word 快照比较、有限值约束、直接写入及逆向写入 | `word_patch.hepta`，HIA v9 原生 buffer 导出；本次真实执行 | kernel 字节未修改 |
| 一次调用的 readbuf / mutbuf 分配、lease 绑定、保留输入输出 artifact | 现有 HIA service / native runner | 缓冲区为一次调用持有，不是长期模型 raw pointer |
| 参数所有权、版本、请求日志、CAS、未知保留 | Python `SnapshotOwner` + SQLite WAL/FULL | 尚非 HIA 自举控制器 |
| 权重修改规划、质量证据解释、NDU 采用决定 | Python 宿主、既有冻结证据 | Agent 不能自行提供布尔通过值替代验证 |
| READ49、policy-step、recursive value、CVaR 数值核 | 前序独立实验已有原生验证 | 本次修订没有重新执行这些独立核 |
| 生产模型 loader 绑定、默认服务启用 | 未部署 | 默认现场 backend 仍为先前 Core v1–v8 scalar 身份，不能承接本 v9 buffer 核 |

## 复现与证据

元数据回归命令：`python metadata_regressions.py`。结果文件采用 create-only 写入；重跑应使用新的输出目录或在独立副本中执行，以保留原证据。

原生命令范式：`python -B -E -s qualify.py --compiler <固定源码目录> --inputs <七个冻结输入文件目录> --output <新的空目录>`。`inputs/decision.json` 也为 create-only；每次运行使用新的输入副本。不能把已有结果目录当成可重放的工作目录。

- `PROTOCOL.json`：执行前冻结的 workload、来源身份和计划检查。
- `RESULT.json`：本次真实原生结果。
- `METADATA_REGRESSIONS.json`：固定旧版失败与修订版通过的完整明细。
- `EVIDENCE.json`：主机原身份、终末状态、完整证据归档及来源 hash。

完整私有证据归档 `Hepta_HIA_WSP_Owner_Integrity_v2_20261222_a467.private.zip` 为 613,577 字节，SHA-256 `76fe76f33e8dee32945b27b8002ab6580d0e0d6cef26e8567fba5f592e68de55`，含 283 个逐项 hash 验证的文件。归档包含真实输入、编译/执行回执、原生 artifact、冷启动进程日志和 SQLite 状态，保留在本任务 workspace 与 ROG 专属目录。Library 仍存在已确认的容量阻塞，未声称保存到 Library，也未删除其他文件腾空配额。
