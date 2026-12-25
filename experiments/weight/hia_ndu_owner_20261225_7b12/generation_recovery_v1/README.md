# 已发布完整 generation 的持久恢复资格

本包补齐上一版本尚未实现的状态转换：一个非零参数编辑已经通过隔离质量门并发布，随后确认回归，再将完整的已验证祖先参数发布为一个**新的 generation**。这与拒绝尚未发布的候选不同。实现仍为宿主 Python / SQLite 控制面；本包没有新增 HIA 调用，也不声称整个 WSP 已经原生化。

## 本轮实际结果

冻结合同下，54 项主矩阵与 3 项验证后替换反例全部通过，合计 27 个隔离 fixture、57 项检查。主路径确实先发布 generation 1，随后恢复为 generation 2；再次发布同一固定合成坏参数并恢复时，得到 generation 3、4，epoch 依次为 0、3、6、9、12。共有 4 次已发布版本恢复提交，均使用真实 SQLite 事务。

恢复时两个完整张量的参数字节逐字回到已批准源，完整 manifest 的所有分片引用也回到该源。恢复 manifest 保留从失败版本而来的新父关系和逆编辑计划，因此不复用旧 generation 或旧 manifest 身份。旧 reader 继续观察自己的完整旧版本，新的 reader 观察完整新版本，没有跨版本拼装。

执行相关检查使用隔离控制 ticket，没有调用模型。失败版本的 reader 仍可用于审计；它不能取得新的执行许可。故障前取得的未决执行 ticket 在失败后提交结果时会被隔离。对同一 ticket 的重放不会再次授予派发许可。代码无法收回已经返回给调用者的原始字节，也不声称已中断一个在外部运行的内核。

| 项目 | 实际结果与范围 |
| --- | --- |
| 主资格 | 24 fixture / 54 项，完成 |
| 验证后替换 | 3 fixture / 3 项，目标参数、目标批准、当前批准被替换均保留失败 fence |
| 冷进程回执重放 | 读取真实 SQLite 日志并校验；0 次新 gate、0 次参数 artifact 读取、0 次新 generation |
| 并发恢复 | 两个独立连接，1 次失败 gate，1 次恢复提交 |
| 合格运行调用量 | 26 次合成发布 gate，23 次合成失败 gate，482 次参数 artifact 读取 |
| 合格运行成本 | 主进程 CPU 0.399385889 秒；冷重放子进程 CPU 0.133861 秒 |
| 科学与生产预算 | HIA、原模型、teacher DP、新世界、梯度及生产应用全部为 0 |

本轮的合成失败谓词只识别预先冻结的完整参数内容和完整证据身份，不估计真实模型收益。实际 alpha 参数的上一轮探针仍因缺少端到端质量证据而拒绝。本包不赋予它接受或生产晋升权限。

## 原子边界与来源链

`RecoveryOwner` 复用已发表的 `GenerationOwner`、完整布局检查和端点逆编辑关系。新增恢复 profile 仅允许 `isolated-synthetic-recovery`，基础合同必须是 `isolated-synthetic-qualification`。

初始 generation 0 的完整张量证书必须在创建 owner 时冻结。初始化用同一 SQLite 事务记录完整 manifest、来源批准和 head。实现拒绝给已经初始化的旧 owner 事后添加这种来源权限。普通后继版本的批准来自原质量事务内的已接受完成记录；恢复版本的批准与恢复发布同事务写入，并绑定祖先批准身份。

恢复请求绑定物理 owner、完整基础合同、恢复 profile、完整 expected-current、明确祖先身份和触发证据。执行顺序为：

1. 验证当前完整参数和既有发布批准；持久化恢复 reservation。
2. 在调用可信失败谓词之前持久化派发范围 `[0,1]`。
3. 如果谓词没有确认失败，记录拒绝并保留当前版本。若已经存在失败 fence，不会把它清除。
4. 确认失败时，先将失败 fence 与绑定的谓词回执持久化。随后才验证恢复目标的祖先关系、完整来源、质量批准和全部参数。
5. 构造逐端点逆编辑，重新读取完整目标，并在提交事务内再次检查当前与目标批准。将新的 generation、来源批准、完整 head 和终态回执一次提交。

最大历史 generation 数为 128；完整恢复仍受原 512 个端点对、1024 个实际词的编辑上界约束。没有扩大已有 native buffer 或 VM 步数限制。

| 持久结果 | 是否发布恢复版本 | 失败版本的执行状态 |
| --- | --- | --- |
| `failure-not-confirmed` | 否 | 新证据不会制造 fence；原有 fence 保留 |
| `restored` | 是，新的单调 generation | 旧失败 generation 的 fence 永久保留 |
| `fenced-no-restore` | 否 | 当前版本继续被 fence 隔离 |
| 未完成 intent / `unknown` | 不推断完成 | reservation 保留；禁止自动重调 gate 或继续派发 |

回复丢失后，通过原请求的精确 wire 重放读取已提交终态。重放不是重新验证模型，也不是重新调用 native；它仍真实读取并检查持久日志、来源链和 manifest 身份。不同 wire 不能借用同一请求 key。

## 故障矩阵

资格覆盖初始化事务中断、reservation 后中断、失败谓词前后中断、已确认 fence 后中断、恢复提交前回滚和提交后丢回复。未决状态保留实际可知的 `[0,0]`、`[0,1]` 或 `[1,1]` 派发范围。没有用未知状态冒充零派发或完成。

身份反例包括 bool 冒充 generation、不同物理 owner、错误 expected-current、错误 owner / manifest / control / quality / evaluator / dataset 触发身份、错误祖先批准、被删除来源批准、重排分片、失败版本作为目标、无祖先的 baseline，以及损坏的完成回执。验证后替换的三个附加反例分别在已读取目标之后改动目标参数、目标来源批准和当前来源批准，均没有产生恢复 generation。

## 首轮失败记录保留

第一轮在 53 项已完成之后，最后一个旧 owner 检查因测试脚本漏导入 `GenerationOwner` 而发生 `NameError`。核心 owner、恢复公式与 gate 源均未改变。`history_v1/` 保存原测试源码、原 intent、失败结果和调用量核对。补齐测试导入并完善失败时成本计数后，重新冻结为 `SOURCE_FREEZE_V2.json`，主矩阵完整通过。

原失败轮消耗了 23 次合成发布 gate、20 次失败 gate，主进程 CPU 0.407703651 秒；其冷进程 CPU 未单独采样，保留为未知而不报零。包括该失败轮，本包总计 49 次合成发布 gate、43 次合成失败 gate。没有原模型或 native 执行。

## 复现与可信边界

按同一仓库目录布局保留上一包及其依赖，然后执行：

```bash
python -B qualify_recovery.py --freeze SOURCE_FREEZE_V2.json --output /tmp/a-new-recovery-qualification
python -B qualify_recovery_timing.py --freeze SOURCE_FREEZE_TIMING.json --output /tmp/a-new-recovery-timing-qualification
```

输出目录必须不存在。冻结清单逐文件验证本包与复用实现的内容。`SOURCE_FREEZE_V1.json` 是保留的首轮历史记录，不能用当前测试脚本假称它已通过。

参数 backend 必须提供不可变 artifact；每次完整读取均重新校验内容。可信 Python 进程、SQLite 所有权及文件权限仍属于基础假设。哈希字段不等于能抵抗任意有权重写整份数据库和验证器的进程。事务的原子性只覆盖该 owner 的单 SQLite 发布指针和日志，不是多个外部 artifact 服务上的分布式原子提交。

`authorize_execution` / `finish_execution` 当前只完成隔离控制资格。正式 Runtime 执行适配器仍需将一次派发、结果交付和这些 ticket / fence 绑定；本包不通过宿主循环包装而宣称 HIA 调度已经实现。原始代码、契约、资格结果和聚合可以发表；本地数据库、物理路径输入和私有回放工件不在发布 allowlist 中。
