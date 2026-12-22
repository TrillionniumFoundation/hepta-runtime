# V73 原私有 staging 任务缺失运行时核销：版本化发布审阅

## 本次发布范围

V72 的公共 ML 工作文件契约已通过正式 stage 和 activate。两个历史私有任务的科学 ledger 仍为 unknown；它们的原运行时已不在当前观测中。新的接口为来源绑定的本地控制核销提供正规路径，保留原科学 ledger、原失败日志及原请求身份。核销不会生成科学成功、终止或模型收益回执，也不替新任务授予分配权限。

V73 已经完成正常隔离源码传输、inspect、stage 和 activate，四步权威状态全部为 succeeded/exit 0；完整输出已保留。58 个隔离文件和 45 个新发布文件完成读回，176 个旧文件保持原哈希。发布本身没有执行原任务核销或新科学任务，实际核销结果由其独立原回执记录。

## 正常接口

普通 `hepta-compute retire-private-stage-absent --request-id <原 request-id>` 经固定 v16 bootstrap 调用原 Router 实例上的新方法。该方法仅委托 `stage_absence_router.retire(self, request_id)`。base 和 adoption 两个 CLI 都有明确分支，不会进入原 collect fallback。

router 在原 request/account 锁内核对原 allocation、bind、submit/run 状态、私有合同和原 observation，调用正常 manager 的 `stage-retire-absent --key <原 provision key> --job-id <原 job-id>`。新 control closure 解析原已注册旧代码的身份，对原来源绑定的 staging 失败、原 worker 已退出、没有独立 continuation intent、同一原 endpoint 的两次当前缺失观测进行验证。

成功核销保存完整原 manager/router 快照及来源证据，将 manager 控制阶段改为 `pre_science_runtime_absent`，将 router 预留改为 `RETIRED_REMOTE_ABSENT`。原科学 job 行保持 unknown；历史 upload 可能存在的部分副作用仍明确为 unknown。两个 provider 观测不是原子快照，也不证明未来或全部历史时段没有运行时。新分配仍必须通过独立的新鲜普通资源评估。

## 固定目标映射

| 角色 | 新目录（相对 operator home） | 文件数 | 与 V72 的关系 |
| --- | --- | ---: | --- |
| control | `.hepta-colab-releases/public-ml-stage-absence-control-v1` | 22 | V72 的 19 源中只更新 manager；新增 backend、contract、control 三源 |
| router | `.hepta-kaggle-adoption-releases/v16-private-stage-absence-v1` | 23 | V72 的 19 件中更新 base/adoption/固定 bootstrap/runtime manifest；加入四个明确依赖 |
| 科学 job | 保留 `.hepta-colab-releases/public-ml-workfiles-v1` 及全部原版本 | 不新增 | 11 个 job descriptor、current、runner/adapter 与科学 payload 全值保留 |

新 router 的四个附加依赖为 `stage_absence_router.py`、`stage_absence_contract.py`、V72 原字的 `stage_failure_evidence.py` 和 `stage_phase_receipts.py`。新增 router 依赖不包含 `stage_absence_backend.py`、`stage_absence_control.py` 或 `stage_continuation.py`；provider 当前观测由 manager 控制路径执行。bootstrap 的 required 集合和 runtime-files 必须精确相等，且共享合同/证据源与 control closure 同 hash。

普通 CLI 只将 v15 固定 bootstrap 路径改为 v16，原 `diagnose-inputs` 专用分支保持原字。已安装的 `hepta-colab-account`、dispatcher、解释器和旧 release 目录保持。

## 资格与兼容证据

隔离 base/adoption 入口的 7 项有限接口检查已实际通过，结果位于 `qualification/cli/RESULT.json`。测试仅覆盖两 parser、缺少 request-id 的输入拒绝、两 main 的精确分派和原 self/request-id 委托；实际 Store、实际核销、provider、科学调用和已安装写入均为零。结果不是实际云端核销。

源差异审阅证明 base 全部原 Router 方法 AST 不变，adoption 整个 Router AST 不变，其余非 parser/main 声明保留。原公共 ML 契约、旧任务 intent、效应处理和收集路径没有更改。不重复运行已通过的 V72 20 项资源资格或 16 项 continuation 资格。H 的 absence 来源、合同与接口资格已实际 20/20 通过，连同 7 项 CLI 资格统一冻结，共 27 项有限用例。所有原结果和测试源码完整保留。

## 正常发布步骤与失败边界

publisher 固定预期 V72 map 为 `b645a8ae36fd5349c44b6a5e8d890436077849b0b55a5e5d4b928b52c7fe98dd`，普通 CLI 为 `e3c3ceb43a2f290f4056911120b6e2ace0356c7eac3aea4580d512269fd4c9fd`。只读 inspect 检查全部新源、11 个旧科学 release 的 138 文件、V72 control 的 19 文件、V72 router 的 19 文件，共 176 个旧文件。

stage 在两个新目录逐个创建 45 件文件，完成全部读回并写入 durable 完成记录。activate 在正常 operator release-map 锁内先检查旧 map/CLI 精确身份、staged 全源和相同 manifest，再创建两个临时入口文件，按 map、普通 CLI 的顺序分别原子替换并读回。

两个入口合起来不是原子事务。若部分写入或输出确认失败，保留实际 claim、事件日志和当前两个指针，不自动重复同次操作，不把部分状态写成成功。发布器不改凭据、科学 job ledger、旧代码或原科学回执。

V72 map 的整个 `job_registry` 和非 control 顶层值必须精确相等；新 control 的 base_job_release、runner、解释器和六个绑定模块必须继续与原 current job descriptor 相等。这样的检查使后续旧私有任务仍由其原已注册 adapter/runner 身份解析；新 control 只承担已审阅的控制接口。

实际核销由 H 唯一操作；核销成功并保存原结果之后，ICL V2 才进行正常 plan、真实 intent/profile 验证和 execute。本文不声称这些尚未发生的结果。

## 公开原件与范围

冻结 manifest SHA256：`70fbbd0af96d484542f978f082f28806b13a883809cc9f77947a6239f96f409c`；实际 publisher SHA256：`646e4d780c5df41f89375ffde5d4188dbf561a2894002e8423e674a4ae767ecf`。最终 map SHA256：`95df5ffd8659ebdf84213f96ef0436b3d472650b9fc2356db4eedeb4af34921f`；普通 CLI SHA256：`65b336215ba3c0a6745e6a961912ebd2538a7c867a70c55a6443b35a0993bbb8`。

此包保留 40 件精确部署源码、普通 CLI、全部增量差异、有限资格与真实安装证据。5 件旧固定账户/target 绑定文件只保留 hash。完整账户对象、凭据、原 SQLite、原 manager/job/router/phase 业务元数据及 operator release map 不在公开包。资格结果/协议中实际账户或 job 标识字段有明确标注的公开投影，原 SHA 和完整私有原件保留；运行源码与测试源码没有清洗替换。

这个公开审计选择不是独立安装闭包。完整安装需要 45 件源码及已授权的原私有基线；重放实际来源资格需要原私有 metadata。离线 fixture provider 读取不是实时云观测。源码阶段的审阅状态文件作为历史记录保留，当前实际安装状态以 `deployment/ACTUAL_DEPLOYMENT_SUMMARY_PUBLIC.json` 和原 stdout/status 为准。
