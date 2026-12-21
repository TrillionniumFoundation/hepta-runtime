# F64 Q147：隔离 owner、可信证据、完整模型 lease 与恢复

状态：七个模块已经实现并冻结，28 个资格案例的驱动源码已完成。当前只完成 AST 语法和既有输入身份检查；**尚未创建测试 owner，尚未执行 native 或故障注入资格**。`run_v1` 尚不存在。正式执行由 root 审阅本版本后单独授权，不能把本文件当作资格通过报告。

## 增量与已有能力

本实现复用现有 F64 transaction core 的 `prepare_edit / accept_native_result / apply_owner_commit_plan`、原 `GuardedFour / run_patch` 和原 42,664 B patch ELF。原源、ELF、profile 均由 `PROFILE_FROZEN.json` 绑定，未修改。运行时只使用现有 parent/E6 及四个冻结拟合模型原件，没有生成新的科学候选。

主线 commit `7771c16975141de0769036582182255dce990163` 已有两项相关成果，本工作不重复执行它们：

| 已有成果 | 已保存实际范围 | 本增量仍需负责的部分 |
|---|---|---|
| [真实 Pocket4 adapter 往返](https://github.com/TrillionniumFoundation/hepta-runtime/tree/7771c16975141de0769036582182255dce990163/experiments/weight/pocket4_real_adapter_roundtrip_20261221_0b80) | 11 次正式模型 MCP 调用；9,988 B child 的 snapshot、单 F32 word patch、完整 native restore；客户端隔离 CAS 0→1→2；拒绝机制-only/未定价采用 | 该事件未安装服务器科学质量门；此处增加独立 F64 整模型 owner 内部验证、journal 与 lease |
| [正式 v8 整数准入](https://github.com/TrillionniumFoundation/hepta-runtime/tree/7771c16975141de0769036582182255dce990163/experiments/weight/hia_live_admission_gate_20261221_0b80) | identity/quality 两导出合计 128 native、128 VM；真实 A 拒绝；原 epoch 边界错误与补充实验均保留 | 有界整数判断不认证原证据来源，也没有自动连接模型 CAS/生产采用；此处 owner 从预装固定证据读取并绑定完整模型 |

这些事实来自已保存 README/结果，而非本次重新执行。Pocket4 的实际恢复目标是原 9,988 B child，不能说恢复了 9,572 B 谱系 parent。本 owner 针对 85→48→4 的 joint-policy 完整模型，不是 Laya adapter 的新生产入口。

## 代码职责

| 模块 | 已写接口 |
|---|---|
| `installed_profile.py` | 固定配置、源/ELF/Actor 身份校验、有限 JSON、不可变文件发布、fsync 与锁 |
| `model_store.py` | 原 gzip、全部模型字面值、w1/b1/w2/b2 布局、完整 196-word head 与独立模型版本 |
| `trusted_verifier.py` | owner 自行读取原 guard/validation16，逐项重建拒绝；独立的合成事务准入 |
| `native_adapter.py` | 调用原 native kernel、保留完整页、原 CommitPlan、保存 PLAN 重载与身份回查 |
| `durable_owner.py` | `submit / inspect_request / reconcile`、同请求 journal、CAS、单调 epoch 与自动 inverse 恢复 |
| `lease_reader.py` | 绑定整个模型的持久 lease、读取/释放、跨版本与进程重启的完整输入身份 |
| `qualify_owner.py` | 仅准备、经 root 审阅后的唯一资格运行、每个故障子进程日志/退出码/CPU/wall/RSS |

请求字段固定为 `schema, request_id, owner_id, expected_epoch, expected_model_version, registered_candidate_id`。请求不能提供 callback、accepted、证据路径、profile 或质量阈值。发布方法和验证器由 owner 安装。原型只声明本地受控研究进程/目录边界，不声明生产鉴权或对恶意同 UID 进程的隔离。

`epoch` 是发布序号，模型版本是不可变内容身份；恢复后模型版本回到父件而 epoch 增加至 2。原 F64 core 的 generation 显式承载 epoch。完整 Actor 身份包括所有网络参数、固定解析工件、decoder 字段、原 Actor 源和期望数值 profile。lease 读取不是一次新的 Actor 前向。

## 准入与恢复边界

真实 `trusted177` owner 从原保存结果重建四个拟合臂的拒绝，保留原 46,686、Fraction 外盒、validation16 双 law 全状态和结构/路径各自口径。R4 真通过、required-path failures 为零的事实单列；没有硬编码所有子项失败。audit145 不用于新准入排名；原历史 guard 与其中 17 世界的交叉不被隐藏。无价格和摊销合同意味着 UNPRICED，不当作零成本。parent no-op 只保留字节，不洗掉原失败。

独立 `fixture_transaction` owner 以固定既有 E6 字节的合成距离目标让事务成功路径发生。其 ACCEPTED 只表示事务资格：不属于真实任务质量/NDU 接受，不能借用到真实 owner。

资格覆盖同 request 不同 payload、陈旧 epoch/ABA、两个进程 CAS、完整旧 lease 跨 owner 0→1→2、不明结果下暂停新 lease，以及 13 个 SIGKILL 持久化边界。已保存 PLAN 必须重载而非重跑 forward。inverse 意图存在但输出丢失时，原 PID/start_ticks 仍活着即 blocked；确认旧进程结束、无发布且仍为精确目标后，最多继续第二次纯 inverse 调用。所有未知尝试、真实退出码和成本均保留，不宣称 native 调用恰好一次。

旧 lease 的 0→1→2 检查在资格钩子持有 owner 锁时读取整件原模型；它不向外部签发未完成候选的新 lease。独立案例另外核对已完成 epoch1 的新 lease 与跨进程读取。故障期间不能确认恢复时输出 blocked，不伪写恢复成功。

## 执行前独立审阅修正

root 审阅发现两个目录持久性窗口，已在任何 owner/native/故障资格执行前修正。新增 `durable_mkdir` 逐级创建目录并 fsync 目录及父链接，供不可变版本、请求 journal 和资格运行目录使用。恢复若看到 forward 或 rollback 的 state 已 rename，先核验完整模型/transition，再 fsync owner 根目录并读回同一 state，最后才保存完成结果。分别保留 `RECOVERY_FORWARD_DURABILITY.json` 与 `RESTORE_DURABILITY.json`。

原 source freeze `d845de490c876f55f34dfaacda9e6e1565b4c188bdbfb7f4dbcd7d216525740a` 的全部成员保留在 `superseded_before_execution_v1`。完整差异为 `DURABILITY_AMENDMENT.diff`，机器记录为 `DURABILITY_AMENDMENT.json`。协议、原输入、原 core/ELF/profile 均未改变；仅重新执行准备阶段的语法和身份检查。

**后续 28 案例的实际故障范围仍为进程 SIGKILL。** 目录 fsync 的实现不能代替物理断电、存储设备缓存或文件系统掉电恢复试验。此研究依赖当前本地文件系统对 rename/fsync 的约定，尚不宣称经过物理断电验证。

## 冻结身份与下一次执行

| 文件 | SHA256 |
|---|---|
| SOURCE_FROZEN.json | `e18ca68fb8791f25e6f78bfe8848924cba4acbb76a55bcc5d6fa14b5c7cac9e9` |
| PROTOCOL_FROZEN.json | `32cbd13dc051d16a979a1cb387f2bc4debe15f49f74f30899f480f5afc5bf51a` |
| PROFILE_FROZEN.json | `cbacdfe6ccd7772b32079e935fd703c869868d237924ec93269ddae427726618` |
| PREPARATION_CHECKS.json | `1c77d460fb22d632811c4b045cdc0365279d8e7bd2daf184c16e02591982c90e` |

SOURCE_FROZEN 绑定 7 件源码及 3 件协议/配置/准备检查。拟定唯一资格预算为 CPU 120 秒、wall 180 秒。root review 必须绑定上述 source/protocol、明确 native/fault 执行授权及一次执行限制，程序才允许：

```bash
python3 -B source/qualify_owner.py --run --review ROOT_REVIEW.json
```

该命令尚未执行。后续完整调用还须外层记录 CPU/wall/peakRSS、stdout/stderr 和退出码，以覆盖解释器启动及最终退出；脚本自己的最终汇总明确标注截至报告前的成本。出现错误保留原 `FAILED.json`、部分 owner、原故障和所有子进程，不修改源后冒充同一冻结运行。
