# Colab 独立 work-file budget：实际发布路径与资格

## 当前结论

候选包已经准备并完成差异资格，尚未安装、切换 active 配置或分派新的云任务。此处的 `d5be552929fbb9ddda63ab69c304a4c6596992f8` 是已发布的资源合同源码基线；实际安装候选还包括针对当前部署 control/router 的最小移植。完整候选身份由 44 文件 manifest、冻结压缩包、installer 源码及后续发布这个包的 Git commit 共同界定，不能把整个包说成原 d5 commit 的原样 checkout。

完整候选有 20 个 Colab 文件、7 个 control 文件、17 个 router 文件，共 773,548 字节。`bundle_manifest.json` 固定每个文件的字节数与 SHA256；`installer/INSTALL_MANIFEST.json` 固定压缩包、stager、三个 registry 提案与入口文本。所有版本目录为新增私有目录，现有版本源码不覆盖。

资源合同只新增固定白名单 profile `research-3600s-128m-artifact-256m-work-v2`：work file 上限 256 MiB、可回收 artifact 上限仍为 128 MiB、wall budget 上限 3,600 秒。旧 profile 不增加字段，默认序列化、fingerprint 与旧资源上限不变。它使 166,029,852 字节的固定公共模型工作文件成为合法资源需求，同时仍拒绝超过 artifact 上限的回收文件。代码不修改运行中任务、旧请求身份、组织额度或任意资源 policy。

## 现有部署与最小移植

实际 stable dispatcher 是 schema2 版本，SHA256 为 `6c94197c4da9211201fbbac3a748804eb37619f7ddf24c475230bc1d95cc4800`。它把 scientific job registry 与 manage-only control closure 分开，现有 current job release 为 `research-30ec7cd-20261130`。实际 control 包含较新的 live-capacity/current-absence 逻辑，实际 compute 入口也包含 private-inputs、exact-mount-layout 与 adoption 功能。因此不能用旧 0.1.2 router 或旧仓库 manager 整体覆盖部署。

候选只改变以下实际生产函数范围；完整差异在 `live-forward-port.patch`，函数 AST 对比在 `forward_port_preparation.json`。

| 文件 | 实际变化 | 保留边界 |
| --- | --- | --- |
| `hepta_compute_base.py` | 固定 profile 合同、readiness 广告、plan 参数、allocate/bind 前后合同验证、receipt 字段与 CLI | 其他函数 AST 相同；默认请求意图字节保持 |
| `hepta_compute_adoption.py` | 实际入口自身的 plan/parser/main 传递同一可选 profile | adoption 签名、输入、来源及身份逻辑保持 |
| `manage_colab.py` | `Manager.bind` 使用 profile 自身的 `to_dict()`，省略默认 `None` 字段 | readiness、create、reconcile、absence retirement 等函数 AST 相同 |

新 router bootstrap 只把固定自有 release 路径指向 v13，继续使用原 SDK venv。稳定 `hepta-compute` wrapper 也只切换这一固定路径；特殊 `diagnose-inputs` 的既有 v10 路径保持。Colab stable wrapper、dispatcher、SDK、旧 release-map 条目及所有 ledger 不修改。

## 资格结果：保留失败，不宣称全绿

已发布 d5 commit 的 GitHub Cloud Compute Offline Tests run `49332412233` 成功；它验证的是仓库版本。此前固定 30ec 原始源码与 d5 候选的 283 项比较全部通过，相关记录位于原工作预算源码提交。

实际部署 closure 的额外验证必须单独报告：

| 原生组 | 结果 | 含义 |
| --- | --- | --- |
| 当前 control + 旧仓库 fixture | 76/79，通过 76、失败 3 | 明确的既有 readiness 期望差异 |
| 候选 control + 新 fixture | 91/94，通过 91、失败 3 | 同名同根因 3 个失败；新增 15 项均通过 |
| 实际 router 合同 | 11/11 | 固定 profile、限制、兼容与错误合同拒绝 |
| 实际 adoption 入口及 schema2 dispatcher | 23/23 | 默认字节、入口参数、原 job 路由、未知旧身份及条件回滚 |

前两组的三项失败是 `test_explicit_refusal_is_terminal_but_transport_uncertainty_is_not`、`test_readiness_rejects_foreign_history`、`test_readiness_reports_unknown_without_rewriting_or_cloud_mutation`。旧 fixture 把其他历史请求的不确定状态当作全局 readiness 阻塞；已部署 `Manager.readiness` 描述当前已认证 adapter，返回 `can_create=True`，请求级身份与不确定 effect 约束仍在原 create/reconcile 逻辑内。本候选没有改这段函数，未为获得通过而删除或放宽测试。

第一次实际 closure 原生作业 `1a2756a7e46-10ced-1a1c2` 终态为 failed/exit 1，原始报告完整保留。该次另有两个 harness 导入错误：按模块名运行 unittest 时未把受控 cwd 加入 `sys.path`。修正仅涉及 harness 与移除环境中的 `PYTHONPATH`，没有改生产字节；第二次作业 `1a275705cb5-10ced-1a240` 的 11+23 项通过，终态 succeeded/exit 0。`QUALIFICATION_SUMMARY.json` 保存逐项差异，不把两次终态合并成全绿。

installer 另有 8 项实际本地文件操作/拒绝测试，以及 8 项运行同一 JS orchestrator 的合成工具合同测试。它们检查不可覆盖、路径/字节拒绝、旧映射保留、CAS 顺序、局部失败停止及禁止自动回滚；这不等于已经完成实际安装。完整结果见 `installer/INSTALLER_QUALIFICATION.json`。

## 必须满足的实际 dispatcher gate

1. **schema2 身份与绑定。** `_routing_map` 要求新 control 的 `base_job_release` 是 current，base digest 正确，interpreter/runner 与 current 相同，绑定模块 SHA 与 current 完全一致，control 自身域分隔摘要正确，control 目录与 scientific release 不重叠。
2. **完整源码与路径。** `_verify_release` 检查私有、安全、不含 symlink 的目录链，全部 Python 源码恰好被 manifest 覆盖，拒绝未列出的源码/扩展/无源码 bytecode，验证每个文件和真实解释器 SHA，执行时保留原 venv 路径。
3. **当前实际入口。** 新固定 bootstrap 在原 SDK 的 `-I -B` 环境中验证完整 15 文件运行闭包；`plan --help` 必须显示 profile 参数。切换后再通过 stable wrapper 做同一只读检查。
4. **原请求身份。** `make_plan` 对新 key 要求已有有效 ledger 确认 key 不存在；已知旧 job 按原 runner 选择保留 release。若被请求的旧 job runner 不在 registry，则该次请求以 `DISPATCH_RUNNER_UNKNOWN` 拒绝。

最后一项不是“全历史必须零未知才能执行任何新 job”的全局 gate。既有 tomas ledger 中一个 `aea91eb...` runner 仍未定位到可信保留源码；原样记录为独立欠账，没有伪造路径、改 job 绑定或删除历史。实际 schema2 原生测试证明，无关未知旧 runner 不阻止另一新 key；对未知原 job 的操作仍拒绝。

## 已准备的可执行安装顺序

运行入口为 `installer/install_release.js` 中 `installRelease(tools, emit, keep)`。它只使用已提供的 HeptaRuntime 工具；没有 provider dispatch。执行前先把完整包及这份记录推到独立 Git 发布路径，绑定 reviewed commit。根代理按已获用户授权执行一次，过程无需人为新增“再授权”门槛。

1. 从本地冻结输入加载器验证 package、stager、proposal 与 manifest SHA，拒绝存在的同 operation receipt 目录，防止未知结果被全流程重放。读取 live registry、compute wrapper、Colab wrapper 与 dispatcher 的 SHA 和版本，与原观察逐一比较。
2. 在 ROG 启动一个固定幂等 key 的原生 stager。它只在三个目标目录均不存在时创建，所有文件 O_EXCL、0600，目录 0700，文件和目录 fsync。它验证 44 文件、真实 `_verify_release`、孤立 bootstrap，并再次确认 live baseline 未改变。部分失败保留私有文件和原 job，不能覆盖或盲重启。
3. 使用 `h_binary_write` 的 `expected_version` 原子更新 registry 到 **stage**。保留原 current/control 与全部旧条目，仅加入新 runner mapping。
4. 使用同一原子 CAS 工具切换 compute wrapper 到兼容的新 router。此时旧 control 尚未广告 v2，显式 v2 仍会在规划合同处拒绝；默认旧请求继续兼容。
5. CAS 更新 registry 到 **activate**，同时切换 current 和其严格匹配的新 control closure。
6. 用第二个固定原生 key 只读验证 active 44 文件、实际 schema2 manage dispatch plan 与 stable compute 入口。它只建立 plan，不执行 manage/provider 操作。

每一步保存原始工具回执、预期旧版本、新 SHA、原生身份及终态。Active 写入使用现有 `h_binary_write`，保持支持的 ownership/mode/xattrs/ACL 并在写后再核对；不会自行用未验证的写文件捷径替代工具合同。任何报错、unknown 或不完整回执都会停止后续阶段，不自动重试 CAS，不自动回滚。原 native identity 和已完成步骤用于后续精确核对。

## 条件回滚

`release-map-observed.json` 和 `live_sources/hepta-compute.entrypoint` 是切换前的完整原字节；其 SHA 与模式/owner/version 在 `baseline_file_metadata.json`，并列入 Git publication manifest。`rollback-registry.json` 等于 stage registry，保留新 runner mapping；不会删除已经使用新 runner 的旧 profile job 所需映射。

**只有确认尚无 v2 provisioning/effect 时**，才可先停止新 v2 规划/恢复旧 compute 入口，再把 current/control 恢复到原版本，仍保留新 job mapping。原生测试证明旧 resource decoder 不能解析 v2 记录。

一旦存在或不能排除 v2 effect，必须保留能读 v2 的 control/router，停止新 v2 规划，并按原身份 reconcile/collect/release；不能恢复旧 decoder。需要另一回滚版本时，它也必须保留 v2 解码能力并单独核验。installer 没有自动回滚路径，避免把短暂验证故障扩大成已有记录不可管理。

## 与研究作业的关系

此发布包没有触碰原 Kaggle 请求 `pft-r7-5031ed1f537dd99d8d4ec0fd-kaggle-t4`。第 16 次观察的 provider 状态仍为 QUEUED，顶层 router RUNNING 只代表已提交的活跃请求，不能推断模型已经运行。其源码仍是最初 FP32 版本 `5031ed1f...`；以后回收结果必须按该版本归属，不能称作 FP64 V3。

新 profile 实际安装与新 Colab GPU 实验是不同阶段。本安装器不改既有资源 policy，不分片绕旧文件限制，不重新提交未知 job，也不宣称 GPU 已运行或科学收益已证实。
