# Actual frozen risk159 ray owner v2

独立的有限开发集 file-CAS owner 合同。复用冻结 revision2 `SnapshotOwner`、原 HIA word patch、原 `risk53_exact_action` 精确比较内核及原官方 Worker/lease adapter。旧 `risk159_owner_v1` 的候选 allowlist 和源码不变；本版本不继承或改写该 allowlist。

**最终结果：completed=true，exit 0，CPU 10.091630 秒，wall 20.296863 秒。** 指定 full-support `teacher_support_direct__both_budgets` 接纳；原 `teacher_support_direct` hinge 端点与 `teacher_support_adam` parent-mean 失败端点均拒绝并完整 inverse rollback。三个事务各改变 159 words、各执行两条 law × 两个基线的真实质量比较。37 次正式 service lease invocation 包括 32 次 exact comparison 与 5 次 word patch；另有 9 项边界拒绝、4 组数值边界和 3 次无后端冷重放。此结果来自已经结束的运行，不包含 pending run。

最终轮复用先前真实编译、正式 Worker admission/adoption 成功的两个原 HIA artifact，核对原结果 SHA、源码和 image 身份，经官方 `HIAAgentService.acquire_slot` 取得两个 generation 1 的 fresh lease，调用原 `invoke_lease`，最后成功释放这两个 lease。没有当前轮重新编译或 Worker admission 调用；输入 CAS 使用官方 store API，SQLite 为新的私有 owner。三个 Python 源文件共 499 行，实际受测 SHA 随摘要提供。

失败历史没有改写：首次运行 CPU 17.592565 秒、exit 1，在 reference 子进程 faulted 后结束，owner/native invocation 均为零。原 stderr 只有 hash；冻结 runner 源码及独立的小型 limit 机制复现支持“600 秒默认 context 对应的 child CPU hard limit 超过外层 50 秒 hard limit”的根因判断，不声称恢复了原异常文本。第二轮改用显式 40 秒 context，完成真实编译、6 次 admission native calls、45 次 Worker 调用和全 12 标签功能检查，但 CPU 93.280051 秒超过 60 秒门，仍是 exit 1。其 8 个标签接纳、4 个标签精确回滚只记录为该失败轮的功能观察。最终轮把事务计划收紧为三个必要案例，保留全部 12 标签的冻结输入核验，不重复编译或别名事务；CPU 10.091630 秒、exit 0。三次实际159主资格命令累计 CPU **120.964246 秒**，不声称开发全程累计低于 60 秒。独立 recovery 资格验证仍为先前三轮累计 6.477133 CPU 秒。

## 输入和身份

`evidence.py` 固定独立 `RAY_AGGREGATE.public.json` SHA `b2eb06f7d1da82289733632850fd6cbcf381c2afc1d93a23c6f6b6325d8ddb8c` 和原负结果 review SHA `035855e6d99cc7c533c06e4e07b0f5cf342e37047c2b46a6e601743ac6b1861e`，检查完成状态、标量身份、177 worlds / 80425 states、reviewer 源码、evaluation/parameter/action freezes 及 search manifest。拒绝未冻结候选和改变后的证据。

直接从 manifest 接受全部 10 个已冻结 direct-ray 标签，保留别名；另显式纳入原 `teacher_support_direct` hinge 端点与 `teacher_support_adam` 端点作为真实负控制。所有参数必须为有限的 159-word F64LE、匹配完整 SHA、满足原联合半径。新 Adam-ray 实验、fresh512 及任何未来结果均未自动进入此合同。

后续fresh512已经完成：上述开发集接纳的full-support direct ray在pooled512相对zero159的CVaR回归，OOD256没有编辑标签同时满足全部条件。这些结果不会改写本次历史开发集事务，但明确阻止把它的quality accepted解释为新分布或生产批准。独立确认报告位于研究仓库的 `research/wsp_action_programming_20261225_e16e/action_independent_review/fresh512_report.public.md`。

控制 profile SHA 保持 `fc02d068aa046214a84e618a3d8d6687f940493ea321ac1d6b63acdfbed89e6d`。初始 parent 是 159 个 positive-zero words，对应 `zero159` / 原 `analytic_terminal_only`，不是 E6。新 namespace 绑定完整证据 digest；每个数据库另有不可替换的原生 owner identity。完整 159-word 编辑域逐 index 校验；实际改变的 words 数另行报告。

## 接纳计算

对 learned、independent 两条 law，各与 E6、zero159 比较。由已独立验证的 outward binary64 区间计算精确有理数：`mean_floor = candidate.lower - baseline.upper`，`risk_ceiling` 与 `calls_ceiling` 为 `candidate.upper - baseline.lower`。要求 mean 不减、风险和 calls 不增，且 `mean_floor - risk_ceiling/4 - calls_ceiling/100 > 0`。

Python 只负责验证、区间端点的精确有理数运算、序列化及事务编排。每组实际调用两次既有 HIA 精确内核，分别判断三项不劣化预算和严格正的未计编辑成本分数；最终数值比较来自 native 返回的 first-index 选择。全部合法 mask、输入/输出 buffers、code lease 和参数身份均绑定；零分 tie 不满足严格正分数。测试中的 Python reference 仅作差分校验，不能替代 native 回执。本版本没有新增 HIA 语言或宣称全 HIA 统计计算。

`actual_edit_cost` 与扣除真实编辑成本后的分数均为 null。接纳仅表示此已暴露有限开发集上的 file-CAS 工程门通过；`production_adoption=false`，没有在运行中的模型上应用参数。原 direct hinge 与 Adam 的拒绝必须来自各自真实、已审核的质量区间；拒绝后由原 HIA inverse word patch 恢复完整 parent。

## 可移植命令

从本目录执行。变量分别指向冻结 runtime、新 ray freeze、新 evaluation、原端点 evaluation、独立 review 目录和原 `ACTION_FIT.zip`。`PRIVATE_OUTPUT` 必须为新的私有临时目录。下面对应最终实际运行方式：复用先前功能完成但资源门失败轮的私有输出及其结果 SHA，只通过官方 API 使用已有 admission。使用单 CPU，不复制整仓、不重新训练或计算 PMF。

```bash
python -B qualify.py \
  --runtime "${FROZEN_RUNTIME:?set frozen runtime}" \
  --rays "${FROZEN_RAYS:?set frozen ray directory}" \
  --evaluation "${RAY_EVALUATION:?set completed ray evaluation}" \
  --original-evaluation "${ORIGINAL_EVALUATION:?set completed endpoint evaluation}" \
  --review "${INDEPENDENT_REVIEW:?set pinned independent reviews}" \
  --fit-archive "${FROZEN_ACTION_FIT:?set frozen ACTION_FIT.zip}" \
  --output "${PRIVATE_OUTPUT:?set a new private output directory}" \
  --reuse-admission "${PRIOR_PRIVATE_OUTPUT:?set the retained isolated admission directory}" \
  --reuse-result-sha "${PRIOR_RESULT_SHA256:?set the verified retained result SHA}"
```

没有 retained admission 的独立复现可以省略最后两个选项，显式执行原官方 `Session.freeze` 的 40 秒 context / 5 秒 native 上限和真实编译/adoption；本轮成功结果不宣称已再次执行该路径。默认只运行三个必要事务；`--all-labels` 是历史全标签计划，在本机已经观察到超过 60 CPU 秒，不属于最终完成的有界计划。旧 adapter 和编译器均未修改。

公开 `QUALIFICATION_SUMMARY.json` 对应最终已完成的 exit 0 运行，并列出历史失败的 exit/CPU；它不含 argv、设备路径、临时目录或私有 CAS refs。完整命令、阶段/quality 回执、CAS、SQLite、Worker 请求/响应及失败详情仅在私有输出。`private_evidence/ATTEMPTS.private.jsonl` 保留每次执行的 exit、源码 pins、失败及位置；前一轮实际受测 runner 源码和失败摘要也保留在私有证据中。公开清单仅为本 README、三个 Python 源文件和最终公开摘要。

## 限制和集成

证据只有 review-time PMF digest，没有原始 prefreeze PMF pins。calls 来自已保存期望值的精确汇总，不是本轮独立 rollout；本轮不新增 forward、fit、PMF 或世界，也不证明总体泛化或 159 维全局最优。

这是新的 owner 版本资格验证，不替代 `recovery_v1` 的 crash/reopen 证明。base owner 的 completed decision 可冷重放；生产消费前仍须使用有当前进程 fresh admission 的 recovery wrapper。未声称已完成两套 addon 在生产 owner 上的联合验证。

建议放入既有 `experiments/weight/hia_ndu_owner_20261225_7b12/exact_actions_e16e_v1/risk159_rays_v2/`，邻接 `recovery_v1`，依赖冻结 revision2 owner。没有 Git、Library、发布、部署、云端任务或现有 owner 修改。
