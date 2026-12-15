## v4 当前状态

本目录是 future-only 的序列化修复。root 已执行 v3 的唯一次 paired run：LP 数值调用返回 status 0 并落 RAW_DELTA/MARGINALS，随后 np.bool_ 导致 RESULT JSON 序列化失败；原 worker 仍为失败，不能因数值返回而改成功。PG 的原执行与候选保留，不重跑。v4 把实际 valid_lp_vector 返回值封成内建 bool，新增 5 项真实 NumPy 类型/JSON 边界回归计划，0 solver、0 模型、0 原始数组。本目录不自动恢复旧 LP；恢复必须绑定原 v3 不可变来源并单独封存 endpoint continuation。

以下保留 v3 设计说明；其中 v3 准备状态是历史描述，实际执行历史以上段和原独立收据为准。

# 公平 Q-margin 对照：独立 source_v1 harness

## 当前状态

v3 源码已准备；root 已实际执行 v2 的 17 项纯资格并通过。本次 v3 不重跑这些检查，未执行输入准备、优化器、真实参数编辑、模型前向、DP、native 或 provider 任务。这不是部署好的 WSP MCP 接口。

本目录实现已审数学提案中的输入绑定、两个隔离顺序优化器、唯一离线候选和独立精确证书。完整 NumpyPolicy / H audit / NDU 尚未接入。无论 affine margin 多好，source_v1 都只返回 OPTIMIZER_OBSERVATIONS_ONLY，model_quality_acceptance 与 production_adoption 固定为 false。

原 WSP30 ZIP 已由根代理恢复；本次编写未读取或解码它。原 Q26、WSP32、旧四臂及新32-world协议/结果均未改动。旧 Q26 解/对偶、GD20000 系数不得进入优化器。

## 文件职责

| 文件 | 职责 |
|---|---|
| SOURCE_PROTOCOL.json | 父本/快照/A/b/目标/盒、原公开数组元数据与预算 |
| common.py | 有界IO、create-only/fsync、CPU/内存/时间门、ledger |
| input_snapshot.py | 原ZIP19成员链；20保留数组；current H；1500+1284比较；0模型/DP |
| packet.py | 严格6成员common packet，拒绝额外解/对偶/评价数据 |
| prepare_inputs.py | 输出私有packet/parent carrier、绑定和完成链 |
| environment.py | 实际解释器/NumPy core/SciPy metadata绑定；显式已登记依赖路径 |
| worker.py | 唯一LP或16384上限的投影超梯度 |
| supervise.py | 两个顺序fresh进程，限时kill/reap及opaque seal；无新运输框架 |
| outputs.py | 两worker终态后才解释结果，核完整及时输出 |
| exact.py | stdlib Fraction、dyadic均值、独立primal/dual、条件误差界 |
| candidate.py | 一次公共projection和候选gzip；147支持/196词/canonical往返 |
| run_pair.py | 两阶段身份、固定顺序、证书与明确未验证的质量门 |
| qualify_pure.py | 17 个 pure-stdlib 非 Hepta 小案例；v2 实际 PASS，v3 限定复用同字节函数覆盖 |

## 同一问题及隔离边界

共同目标：

f(delta)=min(1,min_i(b_i-a_i dot delta)), delta in [-Rwork,Rwork]^147。

Rwork=134217727/2147483648，R0=268435455/4294967296，要求2^-16。LP t仅上界1，是已明确的signed扩展；负值不能算原非负t可行primal。梯度从零增量开始，固定eta=Rwork/128、最多16384完整步、优化FP64 GEMV、first-row tie、逐步clip；输出完成K步输入迭代delta_0..delta_(K-1)的精确dyadic均值转F64。不在平均/最好/末迭代中看验证成绩选取。

两个worker使用同一sealed包的逐字副本、不同cwd/输出目录、新进程；父控制器等双方终态及opaque seal后才解码参数与指标。这是已审代码的进程/IO隔离，**不是抵抗恶意同UID程序的操作系统sandbox**。

每个算法只给一个推荐。LP最多一次调用，无外部warm start、重试、尺度搜索、候选混合或第二目标。旧解/旧对偶没有输入字段。A/exact RHS/row元数据必须等于current快照已公布身份，不能替换成原Q26另一份H。数值b64双方相同，精确证明仍用原Fraction RHS。

## 环境：不能假设裸 Python 自带依赖

ENVIRONMENT_BINDING_TEMPLATE 的 exe/core/SciPy metadata 三个 SHA 必须用实际已审核身份填充。runtime_identity 必须显式提供 kind 和 SHA：heptacompute_image 表示外部登记的映像，root_observed_runtime_manifest 表示 root 对实际本地环境观测清单的摘要。后者不证明 OCI image、完整文件系统或完整 runtime。python_dependency_root 可指定已登记绝对目录；null 仅表示该实际解释器的正常安装路径。

没有扫描找环境、pip、安装或备用解释器。Python须3.12，NumPy2.3.5，SciPy1.17.0；实际exe/core/metadata SHA须匹配。tagged runtime identity 是 root 审核的外部绑定，capture 原样报告 kind/SHA 与限定 scope；本 harness 独立核验的仍仅是 exe/core/SciPy metadata、CPU 和线程配置，不冒充 image/完整 runtime attestation 或 GEMV 运算结构证明。

准备与pair可在不同已登记环境，但packet必须相同；pair内parent/两worker的fingerprint相同。本地已安装库可以在根核验后填写；原WSP30版本相同不等于完整数值profile相同。WSP32完整前向profile门在本目录仍未执行。

## HeptaCompute入口

使用现有HeptaCompute执行普通Python CLI，不新增SSH/H operator、账户、provider适配或运输重试层。以下仅是接口，不是GO：

prepare_inputs.py 参数：
- --snapshot 原WSP30 ZIP绝对路径
- --parent 原A gzip绝对路径
- --out 新独占目录，位于源码之外
- --source-seal-sha256 本目录SOURCE_SEAL完整SHA
- --environment-binding 已封存环境JSON绝对路径
- --environment-binding-sha256 该JSON完整SHA

成功状态只是INPUTS_BOUND_OPTIMIZERS_NOT_RUN。COMMON_PACKET.zip和PARENT_CANONICAL.json为私有。后续须绑定INPUT_BINDING、PREPARATION_RECEIPT、MANIFEST、COMPLETE的完整摘要。

run_pair.py 参数：
- --prepared-dir 原准备目录
- --run-binding 后续根审核的实际RUN_BINDING JSON
- --run-binding-sha256 其完整SHA
- --out 新独占目录
- --source-seal-sha256 同一seal SHA

模板有null，缺摘要拒绝；不可直接派发。root先审源码/资格，再分别审批输入准备和确切paired请求。参数不能覆盖目标、盒、步数或添加warm start。

## 精确证书和候选

LP simplex由本次marginal取负、截非负并精确归一构造；缺失/无效/全零仅U=1。投影simplex为本次active-row整数次数/K，含cap。上界保留R*||A^T p||1。自己的上界先单列；双输出封存后可取共同最小上界作共享参考，不反馈，不称双方独立产生。

共同最终projection记录原始违反量和变化词。每臂只写一次候选gzip、重读canonical与196个头词，actual delta是F(new)-F(old)。R0、Frobenius、非Q内容与Belief独立检查。原gzip未被改写；不能将重编码称作原文件恢复。

负signed保持原值；越盒无primal下界；原非负t gap仅L>=0时给出；只有严格U<m才排除要求，U=m不排除。投影误差界的机器算术前提始终标为NOT_CERTIFIED_BY_THIS_HARNESS。最终exact endpoint证书不依赖机器迭代定理已证。

## 资源和计数细化

- 准备：1CPU/1GiB/CPU60秒/wall90秒，0模型/LP/DP；原ZIP和父本各读一次，原NPZ20数组。
- pair父进程：1CPU/1GiB/CPU420秒/wall810秒。
- 每个顺序worker：1CPU/1GiB/CPU60秒；优化soft wall50秒。结果接受85秒，最多5秒kill/reap，外层90秒。超CPU或不及时返回不采纳；未reap就停止整对，不再启动下一个。
- 两阶段CPU上限60+420+2*60=600；科学wall预算90+810=900。审核/排队/传输等待另列，不能隐藏或称端到端零等待。
- HeptaCompute须提供2GiB聚合内存门；父和单个worker各1GiB。新artifact合计64MiB。
- 小资格是独立的事前10CPU秒/30wall秒任务，不能算成真实优化或模型结果。

分阶段冻结需要额外解码一次prepared canonical parent：准备时原父本JSON一次；pair时carrier一次；每候选JSON往返一次（最多两次）。不能写“全程只解码一次父本”。packet由两个worker各加载一次、parent证书器一次，共3次；不是原NPZ重新解码3次。

worker记录LP始发/返回、projected run/step、GEMV始发/完成。parent-only计数与worker计数分开。缺返回、UNKNOWN和硬截止不是零调用；保守可能上界仍1LP/16384步。supervisor的RUSAGE_CHILDREN差额包含启动/收尾；worker内部优化时间不能代表端到端。公共结果引用原prepare收据、child CPU与parent CPU，历史表示/oldguard标签生成成本仍未重测，不能填零。

## 持久化与失败边界

创建式输出、文件和父目录fsync、intent/完成ledger；不删claim、不换key重投、不采纳迟到结果。磁盘拒写、进程未返回等可能使FAILURE/COMPLETE未写完；仅保留已存在证据并标未决，不声称无条件持久化或回滚。

private/内包含完整worker结果、active counts、浮点向量、候选、精确witness；public/仅哈希/标量界/计数/成本。不得默认公开private目录。未完成的完整forward/H/NDU门始终不能PASS，生产采用为false。

## 小资格和缺口

QUALIFICATION_PLAN有16个固定pure-stdlib案例；QUALIFICATION_REQUEST_TEMPLATE只接现有HeptaCompute资源接口。**尚未运行，没有16/16结果**。

案例涉及残差对偶、负signed、U=m、越盒、无效simplex、cap计数、dyadic消去/次正规数、拒绝不改变累加器、真实加法舍入、公共projection、两种tie、未reap禁止后续worker及缺完整证据不接纳。0 NumPy/SciPy导入、0 Popen、0真实数据/模型/DP/native/solver。

这些资格不验证真实NPZ loader、GEMV、HiGHS、OS超时/reap或完整模型/NDU。v2 的 17 个案例已由 root 实际运行；v3 中 common/exact/worker/supervise/qualify_pure 五模块逐字不变，限定复用其函数覆盖。v3 当前 source seal、environment 的新 tag 分支和 run_pair 的新输出限定未被该旧执行检查，须保持这一边界。不得将pure PASS扩大为端到端科学成功。

## source_v2 的观察截止修正

source_v1 完整保留且未执行资格或科学任务。v2 仅修复 supervisor 的接受时刻：wait 成功返回后立即读取 monotonic，实际观察时刻必须不晚于起始时刻 +85 秒；85 秒之后到 90 秒之间只允许收集或 reap，不能接受为及时优化器返回。新增第 17 个纯控制检查验证截止前、恰等于截止、截止后一 ULP、90 秒与缺失时刻，不启动进程，也不等待 85 秒。数值算法、1 次 LP、16,384 步上界、一候选每臂和所有资源上限不变；v2 封存后由 root 唯一执行 17 项资格并全部通过；v3 的限定复用见 QUALIFICATION_REUSE_V2.json。

## source_v3 的身份对象和条件界限定

runtime_identity 的 kind 防止把本地观测清单冒充整个 image；清单 SHA 必须由 root 的真实字节证据提供，不能猜填。数值算法与两臂预算未改。conditional_final_bound 现在显式标 reference_optimum=work_box：它比较 F*_work 与最终存储差的目标值，不能读成 R0 大盒最优值的误差界。若要另对 R0 报条件界，需加 98(R0−Rwork)；本实现未另报该推广。独立 Fraction actual_certificate 始终在 R0 域重新验证，其 exact primal/dual 结论不受这个标签修正影响。

### 资格复用的进一步限定

v4 的 common/exact/supervise/qualify_pure 四模块仍与 v2 的 17 项资格逐字一致。worker.py 整文件已变，不能沿用整模块不变说法；只有 cap_wins 的确切函数体不变。新的 valid_lp_vector 需由单独的真实 NumPy 回归验证，其执行收据另存，不把模拟数组叫真实 LP 重放。
