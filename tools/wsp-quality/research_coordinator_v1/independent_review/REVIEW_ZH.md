# Stored-patch 协调器：独立只读审查

## 结果与一个需要补齐的边界

已逐项核对这次保存的 11 个 CLI 调用、两个真实原生参数收据、两份完整 snapshot、六条事件、计划和代次绑定。实际工程目标只有一个 scorer F32 词的最低 fraction bit 变化；原生正写得到该目标，原生逆写及 host 发布恢复完整 9,988 字节。当前保存的证据链一致，没有新调用 HIA、模型、生成器或故障注入。

发现一个具体的核验缺口：`coordinator.py` 的 `inspect_trial()` / `native_receipts()` 没有读取和核对 `COORDINATOR_BINDING.private.json`、`HIA_BINDING.private.json`，也不检查原生收据的 transaction / invocation ID，未核对 `CLI_RESULT` 中记录的 journal 和 native receipt 哈希引用。它验证了实际模型对、计划代次、操作顺序与结果字节，却没有把整条历史调用归属关系串起来。

因此，同一固定参数对在不同 trial 中使用相同的输入、输出哈希时，当前 `verify` 不能独立排除误混入另一 trial 的收据。这是已存证据的归属核验范围缺口，不表示这次真实执行混用了收据，也没有发现可把未证明质量的候选接受或安装的路径。此次独立脚本额外检查了全部上述关联，实际保存的记录通过。

建议窄修 `verify`：逐字段绑定 coordinator workspace、generation、plan 原字节；把 HIA binding 的 forward receipt SHA、adapter invocation ID、journal transaction ID、两份 snapshot 连接到同一 trial；再核对 inverse receipt、quality decision、CLI_RESULT 的 receipt 引用与最终 journal SHA。只读旧证据即可检查接线，无需新增原生、模型或几十项故障复测。原有执行记录和源冻结保持原样。

## 质量证据不会因外部声明而通过

`quality_status()` 只把外部 JSON 分类为未证明的 negative 或 assertion；返回的 `quality_proved` 总是代码中固定的 `False`。它没有把用户 JSON 对象直接合并到决策对象里。缺失、negative 和自报 positive 都不会选择接受分支；`command_apply()` 无条件写入 rollback-required 决策，执行 inverse，并要求 parent 全字节恢复。所有 CLI 响应也固定 `quality_proved=False`，没有 commit、adopt、生产安装或注册操作。

这次实际执行覆盖的是缺失质量证据。negative 与自报 positive 的行为是源码审查结论，没有冒称它们已经各自运行过完整原生事务。JSON 格式错误或证据文件读取失败会在代次 reservation 前退出；有效但不合格的声明仍可进入这个刻意隔离的工程 trial，随后回滚。后者不是质量通过，更不是自动部署。

## 模型、计划和代次的执行前绑定

`locked_workspace()` 先检查研究标记、源依赖、固定 native ELF 身份、当前完整文件和绑定输入对。计划必须属于该 workspace，并与当前 canonical u64 字符串代次一致；固定布局、保护区、变化词、前像和目标都重新构造核对后才预留下一代次。实际 stale-generation 和 wrong-model 两个负例都在 reservation / native 前拒绝，保存的返回为 0 native calls，state 与研究输入保持原样。

当前检查支持的只是一对预先绑定的小文件。planner 是现存字节差分与名称/布局角色表，不是自主理解内部电路、求语义最优参数或评估模型能力。历史父或历史 diagnostic 缺失字节没有被推断；这次新目标的工程身份与原件区分明确。

依赖和哈希用于绑定受信研究文件。源码导入、整个 coordinator 的替换、owner 恶意修改以及不遵守锁的外部写者不在防护合同内，不能把这些身份检查称为恶意宿主安全边界。

## 自动恢复与 fsync 范围

有效 apply 先在外层研究锁下持久写入 pending generation，再创建并 fsync trial 目录的父目录。每个 trial 的 RecoveryStore 先持久化 parent/candidate snapshot 和 prepared journal，再发布 ACTIVE；原生只修改受控内存，文件发布、flock、fsync 与读回属于 host 层。

本次正常路径的第一次 `parent_restored` 事件为 `provided_exact_parent` 且 `active_changed=true`，证明 host 发布的是原生 inverse 返回的精确父字节。context 清理随后再次确认已经是 parent，因此最终 journal 的 `last_recovery_backend=already_parent`。不能只看最后这个字段而抹掉前一次实际逆写与发布，也不能反过来把 host 文件操作称成纯 HIA 持久事务。

异常发生在临时 native 内存或收据阶段时，可能留下已预留而未完成的 generation；有持久 journal 的路径可由 host snapshot 恢复，没有 journal 且 ACTIVE 仍为 parent 的路径只能按未发布关闭。未知 ACTIVE 字节或错误 snapshot 会拒绝覆盖。native 调用可能完成而尚未来得及写收据，恢复不会补造那次调用记录，因此中断 trial 的已存计数只是下界。

这次新 coordinator 没有重新做中断窗口故障注入，`recover` 实际覆盖的是完成后的 no-op；之前 host 层的故障测试不能自动扩展为新协调层全部 crash 窗口实测。初次 workspace 创建也没有单独 fsync workspace 的外层父目录，不能据此承诺任意断电后新 workspace 名称仍存在。源码明确拒绝任意硬件断电一致性，保留该范围即可。

## 已保存证据与计数

独立审查核对了 source freeze 中 10 个源/协议成员、三个真实工程输入、完整 dependency manifest，以及全部 CLI stdout/stderr/响应和两份实际 native 收据。真实文件中，valid workspace 的 CURRENT、trial ACTIVE 和 parent snapshot 完整等于原 current；candidate snapshot 完整等于新单词工程目标。错误模型 workspace 仍保留测试时提供的错误文件，没有被拒绝路径覆盖。

审查进一步核对了同一 workspace / generation / plan ID、相同 adapter invocation、journal transaction、forward receipt 哈希、inverse receipt transaction、quality decision 与六条事件。原始资格报告的 inode/mtime 不变结论来自当时执行的断言；没有单独保留全部前后 stat 原始对，本审查没有把当前一次 stat 冒称为独立重建的历史前后比较。

原工程资格完整 CPU 为 1.639101 秒，含 qualifier 与等待的 CLI 子进程；与本次只读审查的内部 CPU 0.013082518 秒是不同工作，不能相除宣称加速。本次审查没有重测原成本。审查脚本第一版发生局部变量遮蔽，在写结果时失败；该版本和错误说明完整保留在 `failed_preview/`。修正后只有本只读审查重新执行，没有重跑原工程资格或模型。

最终源身份、已读文件哈希清单及全部计数在 `REVIEW.public.json`；其中 `status=saved_evidence_consistent` 只表示这些既有证据一致，不表示模型质量通过。当前仍缺真实 Laya 独立质量证明、自动语义编辑器和正式 HeptaRuntime 注册工具。
