# 从离线 HIA WSP 研究核到 HeptaRuntime 的具体接线审计

## 结论与本轮边界

当前成果可以准确称为：**Python 主机证据所有者编排、独立 HIA 内核执行的离线 WSP 研究系统**。真实检查点已走通 HIA 状态转移、精确参数词修改、拒绝候选后的原始 gzip 恢复；分支 DAG 的 HIA Q32 值计算也已实际完成。下一步的主要工程缺口是类型、请求、证据域与生命周期的接线，尚不能把这些 examples 目录中的成功提升为 17 个 Rust 工具已经调用相同 HIA 核的证明。

本审计固定 e4d9b0c9801bb6d1f52e3b689c99a7db7444e525，仅读取 Git 源码、契约和已发布的小型实际回执；不探主机、不调用 h.host_list、不读取私有参数或特征数组、不运行编译、测试、HIA、模型、求解器或 DP。所有新增文件均在独立提案目录，原冻结已执行源和所有 Git ref 均未修改。SOURCE_AUDIT.json 给出逐文件 Git blob、字节数与 SHA256；ROUTES_AND_GAPS.json 给出完整 17 项字段映射。这里的“已执行”只指引用的历史实际回执，不指本次重做。

**优先关闭的三个具体问题：**

1. 当前 weight_call 的内部 wire 与本地 adapter 不相容：它改 request_id 为 id，并注入 params.timeout_ms；本地 adapter 的严格字段集合拒绝这两处变化。
2. fit53 的 F64 gzip/JSON、196 词头部、原执行数值 profile，不能进入现有 F32/F16/BF16 safetensors 编辑或 F32 单层前向后继续使用旧证据身份。
3. Rust 接 HIA borrowed-buffer 时必须使用完整 u64 返回值；实际 ABI alias 拒绝码是 4×2^32，不能按源层 u32 返回描述截断。

这些是静态可定位的接线问题。现有旧接口拒绝不支持的 dtype/provider 是正确行为，本报告没有把拒绝包装成已被利用的缺陷。新增 typed_binding.rs 提供一个尚未编译的有限类型边界，14 个纯测试函数也未执行。

## 1. 已经实证到哪一层

| 组件 | 固定实际证据 | 能说明什么 | 未覆盖什么 |
|---|---|---|---|
| HIA transaction + binary64 word patch | 三条真实检查点路径；43 controller + 5 patch = 48 次返回，14 个原生拒绝包含在 43 内 | Q26 三门通过后 ACCEPTED_LOCAL；B35 objective FAIL 和缺 objective 的 Q26 ERROR 都执行逆补丁并恢复原 gzip；extent/alias/sequence/gate 等拒绝保持输出不变 | 没有新模型/DP/solver，没有重新证明 retained 科学结果，没有生产指针 |
| local adapter v1 | 28 个 host 合成边界检查，native=0 | 严格请求、来源绑定、claim、重复/query 的只读路径和不确定态拒绝 | 不能作为本地命令真正调用 HIA 的结果 |
| local adapter v2 | 8 个 host 合成 finalization 窗口，native=0 | pre-COMPLETE cleanup 调度、未知返回禁止 inverse、可见 COMPLETE 的 effect fence | actual_native_cleanup_window_proved=false；不能把 synthetic 11/2 计作真实调用 |
| operator profile | READY 8922 B，SHA 3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6；27 个来源角色 | 已审核的元数据准备完成 | 记录仍明确 effect_admission_still_required=true，native/model/solver/DP/build=0 |
| local 13-call finalization 路径 | 固定快照有 actual_binding、请求及 ROOT_GO | 具备具体单次执行方案 | 本快照没有该路径的实际 COMPLETE/RESULT；不能用 GO 或 prepared 字段推导已执行。若根后续已派发，只协调原 job，审计不发替代请求 |
| HIA Q32 branch DAG | image 318e4f1e…19b30d5；78 native、66 reference、10 host refusal 的原资格 | 1024-state 有限整数 DAG ABI、拒绝和算术界的固定合成矩阵实际通过 | 不证明所有真实环境、完整神经前向或共同神经权重可实现最优策略 |
| retained 20-call graph adapter | 20/20 native；10040 值；8032 原缓存比较均在 95/2^32 区间 | 4 个固定 world/law × 5 模式的实际 HIA 整数 DP，以及量化桥接 | 本次没有新 Python/Fraction/F64 reference DP；RELAXED_MAX 是逐 law 上界，B35/QB 的负收益仍保留 |

实际依据：[48-call RESULTS](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/real_checkpoint_qualification_v2/evidence/native_v1/run/RESULTS.json)、[28 host checks](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v1/evidence/host_qualification_v1/host_control/RESULTS.json)、[8 finalization checks](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/evidence/host_finalization_v2/attempt_v2/host_control/RESULTS.json)、[READY root readback](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/metadata_activation_v1/evidence/actual_ready/ROOT_READBACK.json)、[13-call binding README](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/precomplete_real_execution_v1/actual_binding_v1/README.zh-CN.md)、[Q32 qualification COMPLETE](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_ndu_q32_branch_dag/evidence/native_qualification_v1/COMPLETE.json)、[20-call actual](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_ndu_q32_branch_dag/fit53_adapter_v1/evidence/actual_retained_graphs_v1/ACTUAL_RESULT.md)。

部分早期 README、MATH_AND_ABI 和 COMPONENT_INVENTORY 在最初准备时写“尚未 built/qualified”，这是旧时间点的正确记录。当前状态应由上述后来实际回执补充，不能改写历史源，也不能把后来的成功倒填成最初准备已经通过。

## 2. 17 个 Rust 入口的实际类型边界

这 17 个入口在 [server.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/server.rs) 中确有注册调用链。下面是源级确认；未探测部署二进制或连接器。配置、编译代码与当前会话是否暴露某工具是三层不同事实。

| 入口 | 具体实现与输入 | 对本研究的接线结论 |
|---|---|---|
| weight_artifact_patch | weight_tensor::PatchTensorParams；单 tensor，1..1024 expected/replacement LE 词 | F32/F16/BF16；F64 gzip 必须新 artifact kind |
| weight_artifact_restore | weight_artifact::RestoreParams.artifact_id | 恢复新 immutable artifact；不可冒充 fit53 原 artifact/canonical/payload 三重身份 |
| weight_cohort_patch | identity 五摘要、members、joint L2、training | 多 tensor 联合提交机制可复用；底层仍是 F32/F16/BF16 |
| weight_cohort_restore | request_id + cohort artifact_id | 可复用原请求认领和完整逆恢复纪律 |
| weight_linear_forward | inputs/bias 为 f32，source 是 F32 rank-two safetensors | 仅顺序 F32 单层；不等于 mass/bank/encoder/fullpredict |
| weight_linear_ridge_plan | F64 features/targets/weights/lambda；输出 F64 解与 F32 lowering | 是有监督拟合；0 gradient 不等于无训练数据。F32 edits 不等于未变的 Q26/B35 |
| weight_bellman_plan | 6 固定动作槽；terminal value 或 p/child/reward/fee 分支 | raw ordered F64；child 在 parent 之前；不归一化、不出实数区间 |
| weight_continuation_certificate | 49×F64 hidden LE hex、6 分数、乘子、147 coefficient center | 精确整数证书已有，但只限固定 continuation 子问题与声明球 |
| weight_semantic_replay | checkpoint/public/trace 原文及 source/contract SHA | Rust 端点语义重建已有；F64 和归约路径有自己的 profile |
| weight_semantic_certificate | replay 后直接接 exact continuation checker | 不接受外来 H/标签；仍是单 schedule、选定比较、无外部来源认证 |
| weight_guarded_linear_patch | F32 fixed rows，negative MSE 或 supplied ActionValue，constraints | 回滚有实现；不是整个轨迹的 NDU 评估 |
| weight_profiles | WeightWorkerProfile | native_client 指 Rust socket client，不指 HIA 数值核 |
| weight_open | profile/key/params，启动 Python --serve | 当前 provider 清单没有本地 fit53 HIA adapter |
| weight_call | session/request/op/params → worker id/op/session/params | 严格 local envelope 不能直接转发 |
| weight_status | 原 host/job，最多 30 秒观察 | 可复用，不据进程成功判 objective PASS |
| weight_read | 原 stdout/stderr 独立 cursor | 可复用，不因此重做模型或 native |
| weight_close | 关新调用并请求取消原 resident job | 取消不证明已终止，也不等于已有权重/副作用已回滚 |

本轮对 20 个读取到的非测试 weight 源/契约做名称匹配，未出现 transaction.so、word_patch.so、wsptxv1_f4、wspndu_q32dag 或本地 HIA adapter 的加载引用；限定为列出的源，不是全仓库或部署证明。完整范围在 ROUTES_AND_GAPS.json.reference_scan。

Rust 旧 worker/transport 自有历史资格，[QUALIFICATION.md](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/docs/weight-runtime/QUALIFICATION.md)明确提醒 transport 改版不能借用旧执行结果。本审计不否定这些既有测试，也不把其历史环境或合成模型结果当成本次 F64 HIA 接线的资格。

## 3. 确定会失败的 wire 接线

[weight.rs::call / worker_start](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/weight.rs) 的公开参数是 session_id/request_id/op/params；实际送到 socket 的 JSON 使用 id 取代 request_id，并在 params 内注入 timeout_ms。[request_contract.py::envelope](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/request_contract.py)要求顶层恰好 session_id/request_id/op/params，patch 参数键也固定且不含 timeout_ms。直接将 worker wire 交给 local adapter 会在任何 native 前拒绝。另一个问题是 [providers.py::load_provider](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/workers/weight/weight_runtime/providers.py)只注册 torch_sequential/torch_fixture、laya、current100k_value、mit_qwen_reference；local adapter 没有 --serve/open/provider 协议。

最小接线是一个显式 owner 分支，而不是仅添加一个 provider 字符串：

- 新增独立、默认空的 weight_hia_profiles 配置映射，保持现有 WeightWorkerProfile 和旧序列化/profile digest 不变。新 profile 固定 entry/package/native image、原证据 registry、输入根、private journal、目标 scope 和资源上限，调用者不能给 executable/path/owner/verdict。
- 新的 session intent 使用带版本的 engine 标记区分 resident_python 与 local_hia_retained。沿用 runtime::jobs 和原 JobBinding，不新增 process supervisor、定时器任务或二次作业注册表。
- Rust 公共输入的 typed canonical digest 与送给 frozen local adapter 的原始 UTF-8 digest 分开记录；后者保持严格四字段和原 params。timeout 放到 owner/job 限制，不注入 local params。id/request_id 的转换在这一处完成并保全两份原文。
- patch 固定运行整个 inspect→plan→edit→verify→accept_local/rollback；query 只读原 COMPLETE。不能把 generic worker 的 artifact query 与本地事务 query 混用。对已知完整结果复用原记录，对缺失/未知结果只观察原请求。
- new effect 使用当前已准入 profile；历史 status/read/query 保留原 profile/job 绑定。配置漂移不得阻止历史证据读取，也不得允许新 effect 沿用旧授权。

这里需要一个小的 Rust owner 模块，而不需要新的远端运输框架。当前源码位置是 [adapter.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/adapter.py)、[registry.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/registry.py)、[journal.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/journal.py)、[finalization.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/finalization.py)。新设计不改变这些冻结文件。

## 4. F64 不是把 unhex 上限改为 16 就能接上

[weight_tensor.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/weight_tensor.rs) 的 unhex 最多四字节，width 只认 F32/F16/BF16。[fit53_adapter.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/fit53_adapter.py)读取 gzip/JSON，将 w2 每行 48 个数后紧接该行 b2，形成 4×49×8=1568 字节 LE payload。Q 支持是索引 0..146，Belief 是 147..195。原 JSON 的 w2 与 b2 分开保存；这个物理 view 也不同于一个只存 w2 的 safetensors tensor。

必须同时保留三层身份：完整原 gzip 字节、完整 canonical JSON、196 词 payload。原生 inverse 只直接恢复 payload；rebuild 证明其重建完整 canonical 模型；原 container 另从 retained 原文逐字恢复。重新 gzip 压缩即使数值相同，也不等于原 artifact。Rust 直接换用 serde_json 排版也不能假定得到与 Python json.dumps 相同的 canonical 字节，指数拼写、整数/浮点表示和 signed zero 都要单独规定或另起 generation。

现有 norm 也不能随 hex 宽度直接复用。[weight_norm.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/weight_norm.rs)证明的是有限 F32 在 2^-149 单位下、最多 1024 词的 576-bit 整数预算；F16/BF16 可精确嵌入 F32。binary64 的最小单位为 2^-1074，范围和多精度界不同。F64 半径参数不会把 F32 差分自动变成 F64 差分证明。

[weight_ridge.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/weight_ridge.rs)虽然内部计算 F64，公开 edit 仍从 as f32 后的 bits 产生；带 L2 的 anchor 要求本身可精确表示为 F32。其 F64 求解使用自己的 mul_add/QR 路径，也不是原 NumPy fullpredict 的 profile。[weight_forward.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/weight_forward.rs)的 bias 是独立提供的 F32 输入；[weight_guard.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/weight_guard.rs)的参数 L2 不覆盖这个外部 bias 或跨补丁累计漂移。fit53 的 147 个 Q 词包含三个 bias，所以不能忽略这一点。

应保留旧接口的精确拒绝，新建 fit53_gzip_json → verified head_f64_le_4x49 的显式提取/重建适配器。若另做 F32 实验，必须是新候选、新模型/feature generation、新 profile、新验证预算；不得继续称为原 Q26 的零改动接线。

## 5. F64 profile、Q32 与 objective 是三个不同合同

### 原执行 profile 与当前运行 host

[backend.py::run_registered](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/backend.py)明确将 numeric.retained_runtime_sha256 绑定原 retained authority 的 RUNTIME_BEFORE.json；执行当前 adapter 的 Linux/x86_64/little-endian/单核/RLIMIT 检查是另一层。当前 adapter 没有计算模型，所以不要求它当前 NumPy 与原模型 evaluator 一致；也不能拿当前 host 元数据替换旧 fullforward 的 profile。

[pipeline.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/local_adapter_v2/pipeline.py)已经绑定全父模型、encoder、preprocessor、projection、typed-NA tokenizer、49 维 binary64 H、world/law/state、原 numeric profile 和 generation，并明确 authority_granted=false。这个设计应保留。移植后要同时记录 evaluator_profile 与 ffi_host_profile，不能合并成一个“运行环境 hash”。任何实际新 forward 则需自己的 profile 和真实值/动作一致性证明。

### 数学值域

| 对象 | 源定义 | 可继承的结论 |
|---|---|---|
| 旧 Rust Bellman | 顺序 F64：total += p*((Vchild+reward)-fee)；sum(p)≈1 在 1e-12 内；不 normalize | 数值 consistency/tie 诊断；不是 outward interval |
| Rust endpoint semantic core | rounded binary64、规定 probability reduction、tanh/exp 与 separate matrix products | 固定 endpoint profile 的源码/执行结果；source hash 不等于 binary/profile 资格 |
| 研究 finite graph | 每个存储 binary64 当精确有理数，显式 normalize；固定 law 的全状态策略值 | 指定存储图上的 exact value 与 occupancy/PDI |
| HIA branch DAG | signed Q32 r、非负 Q32 权重和≤2^32；max 或固定 mask；child index 更大 | 同一存储 Q32 图的误差界；不是原始 CTMC/实盘收益 |
| retained adapter bridge | reward 固定缩放 1/4；largest remainder 保持每行整数概率质量；nearest-even；全状态保留 | 此 fit53 桥接的原单位区间半径 95/2^32 |

旧 Rust Bellman 的 child<parent 与 HIA 的 child>parent 需显式反向索引双射，动作列表不能随意重排；first legal strict maximum 和合法 mask 必须保持。归一化、重复 child 聚合、fee 折叠可以在理想有理数递推中证明等价，但不保证各自 rounded F64/Q32 中间运算逐字相等。zero 概率边、原 branch ordinal 和 tied rounding 必须保留约定。

现有桥接 [encode.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_ndu_q32_branch_dag/fit53_adapter_v1/encode.py)未用预测 Q 作 reward；它从原 reward−Σp·fee 构造立即奖励，保留全部原 state/action 行，只用固定策略 mask 选行。不能用 candidate occupancy 删除 source protected states。四个 law 分别 relaxed max 的根值可作为共享策略目标上界，不能当一套 law-blind 权重可达到的值。新的 Rust owner 应消费原数学-domain tag、缩放/量化 witness、native image/ABI、覆盖清单及结构相等证明，不能只消费一个 PASS。

[target_contract.json](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/src/mcp/weight_semantic/target_contract.json)明确 event=X_deadline6>0、early submit 同一 deadline、current-at-due observation、REPAIR 只修 sensor，first_passage_or_latent_reset_implemented=false。weight_guard::Complement 也明确只表示两个穷尽类别概率，不是金融 put-call parity 或含 survival mass 的 first-exit。把这个合同改名为通用 First-Passage/Reset/NDU 会造成真实语义错误，不能用权重编辑修饰掩盖。

## 6. ABI 的可复用内容与高位状态码

[transaction api.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/api.py)和 [patch_backend.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_native_candidate_transaction/patch_backend.py)都设置三对 pointer/u64 length，restype=c_uint64。controller 的 state/event/output 是 800/768/800 字节；patch 的 head 是 1568 字节，记录为三个 LE u64 的 (index,old,new)。[Q32 api.py](https://github.com/TrillionniumFoundation/hepta-runtime/blob/e4d9b0c9801bb6d1f52e3b689c99a7db7444e525/examples/wsp_ndu_q32_branch_dag/api.py)是两对 pointer/u64 length，返回仍为 u64。

因此 Rust 边界应为：
- 三缓冲：unsafe extern "C" fn(*const u8,u64,*const u8,u64,*mut u8,u64)->u64；
- 两缓冲：unsafe extern "C" fn(*const u8,u64,*mut u8,u64)->u64。

源码 scalar u32 的术语不能替代 foreign wrapper 的实际 ABI。实际 qualification 的 alias 返回 17179869184=4×2^32；截成 u32 会丢失信息。成功只能是预先计算的完整 output extent，不能依据“返回零”“低 32 位为零”或符号 errno 判断。

host 仍必须拥有有效、初始化、不重叠、存活到调用结束的缓冲区；预验全部元数据后才 dispatch；拒绝输出 sentinel 不变，输入逐字不变。镜像摘要、compiler/support/source/build/qualification 身份与架构全部绑定。HIA 比较 256-bit 摘要字，不计算文件 SHA 或认证科学事实；Rust/host 仍负责真实 I/O、来源和 durable 单写入者约束。

## 7. 最小模块迁移顺序与关闭条件

| 顺序 | 具体新增模块/改动位置（尚未实施） | 最小工作 | 必须满足的验收 |
|---|---|---|---|
| P0 | 本包 typed_binding.rs + schema | 存储/算术/证据角色分型；F64 LE 字、支持边界、u64 ABI 状态 | 14 个纯测试实际通过；拒绝跨域；匹配仍不授予 PASS/执行 |
| P1 | src/mcp/weight_hia_config.rs、weight_hia_owner.rs；server/weight 仅增加显式 engine 路由 | 复用 runtime::jobs，保留 strict local 原文、双请求摘要、预算与原 job | 独立 host control fixtures；重复/UNKNOWN 不重执行；旧 profile 序列化逐字不变；status/query 不 load native |
| P2 | src/mcp/weight_fit53_artifact.rs + weight_hia_journal.rs | 将 gzip/JSON/196-word mapping、完整原 artifact 留存、manifest 和 COMPLETE 从 Python 移至 Rust | signed zero/subnormal/int-vs-float/重复 JSON key/外部词改动/拒写窗口有界资格；三层 identity 与原 frozen adapter一致；失败完整恢复 |
| P3 | src/mcp/weight_hia_ffi.rs + weight_retained_owner.rs | 调用现有 qualified transaction/word_patch；按原 owner 核三门；完整上界计数和 return transcript | 一个新 reviewed integration path 真正通过；历史 48 次资格不重做；新 native call 单独记账；source/image漂移零 effect |
| P4 | src/mcp/weight_ndu_q32.rs + retained_graph_bridge.rs | 移植现有 packet/量化/95/S witness 检查，接已资格 branch DAG；保留 raw/normalized 分域 | 固定保留 graph identity、全部源态覆盖、exact scaling/mass/tie/fee；Q32输出区间与旧缓存的一次新接口资格，不能重算来替代来源失败 |
| P5 | 显式 evaluator profile v2（可复用 Rust semantic core 的源） | 新完整 causal encoder+fullforward 与原实际 profile 的关系证明 | 同绑定输入/整模型实际字节/真实中间 H 或诚实独立 H审计；动作 margin 证书；不能仅看 H×newQ；未证即拒绝或新 generation |
| P6 | 独立 planner/目标 profile/production owner | 让 Agent 在已认证域内提出新候选，绑定候选前目标与预算；First-Passage/Reset另定义状态/算子域 | 共同可观测策略和实际可编码权重、完整目标门、独立新集合验证；production generation CAS/租约/回滚另资格 |

P0–P3 能形成可调用的离线 HIA retained-candidate 工具。并不需要先把 Python 的所有 OS/I/O 写成 HIA；正确的分工是 Rust owner 管生命周期、身份、文件和权限，HIA 管已证明的纯状态机与数值核。当前编译器 4eb5d124… 的 HIA 图核已冻结，迁移接口不应顺便更换 compiler、重新优化 image 或扩大调用矩阵。

P4 的 exact ratio 检查可基于仓库现有 num-bigint 编写有界有理数辅助，不能用 f64 cast 替代 Fraction。Cargo.toml 已有 num-bigint，是否需要额外依赖应在正式实现审读时决定；本包无依赖变更。P5 的完整 F64 profile 是科学资格工作，不能由这次类型测试替代。P6 的目标也不应被“有 17 个接口”或“能自动 inverse”提前判完成。

## 8. 本包实际新增了什么

typed_binding.rs 是标准库源提案，不含文件 I/O、模型、浮点运算、loader 或 FFI 调用。它提供：
- 8 个明确 capability 与存储/评估域组合；保留 F32/F16/BF16、F64 gzip、提取的 F64 head、原 F64 DAG、F64 exact witness 与 Q32 packet 的区别；
- EvidenceBinding 的 parent/candidate 三身份、source/tensor/pipeline/evaluator/target/world-law-state/coverage/goal/verifier/scope/generation 完整角色匹配；
- retained original 与 new evaluation、fullforward 与 objective、opaque patch 与 Q32 interval 的分类；
- FiniteF64Word 的精确 16 hex 小端构造，不经 JSON u64 数字或浮点 cast；保留 signed zero；
- 147 Q /49 B/196 joint 的有序 support 检查；
- full-u64 ABI 类型和保守返回分类。

它**没有**实现来源认证、可信 owner、文件 hash 计算、JSON decoder、真实 expected-old 读回、目标数学验证、native loader、MCP 注册或执行授权。schema 只管 JSON 形状，跨字段语义由源函数负责；caller 自己给两份相同 metadata 不会获得 PASS。完整 wrapper 在 P1–P3 再实现，不能把这个模块称为已完成 Runtime 集成。

typed_binding_tests.rs 有 14 个未编译、未执行函数。QUALIFICATION_PLAN.json 给出一次预装 rustc 编译及一次串行纯测试的建议预算：1 CPU、512 MiB 地址空间、30 CPU 秒/45 秒外层、0 HIA FFI/模型/私有 checkpoint/solver/DP。不提供 host 请求或自动执行；根独审后另行 GO。旧 28/8/48/78/20 的历史资格与科学不重跑。

## 9. 当前 blocker 的准确归属

| blocker | 当前证据状态 | 能真正关闭它的下一产物 |
|---|---|---|
| HIA 修改/逆恢复是否真实存在 | 已有 48-call 真实检查点资格 | 保留结果，不重造同一实验 |
| branch DP 是否能覆盖现有 545-state OOD | 1024 合同、78-call资格、20-call真实图已完成 | Rust wrapper 的新接口资格；不再研究“是否能放下” |
| local adapter 是否可接 WeightCallParams 外壳 | 外壳相似、wire/worker协议实际不同 | P1 显式 route、双请求绑定、原作业状态机 |
| F64 是否可接现有 exact artifact/forward | 旧路径明确拒绝，格式/布局/数值域不同 | P0+P2+P3，不是改两处宽度常量 |
| retained 科学证据是否就是新验证 | 原 owner 明确 trust_original_executor=true | 新 candidate 需要新 registered owner，不可借两固定 recipe |
| original fullforward profile 是否可由 Rust replay替换 | 没有这样的资格证据 | P5 新profile、实际完整输入/输出/动作审计 |
| 全状态 NDU/多law目标是否已最优 | fixed graph lower/relaxed upper 有界；B35/QB负结果；共同实现与未知 law仍受限 | 共享可观测策略+实际编码候选+完整保护门，不接受每law独立最优充数 |
| First-Passage/latent Reset是否被修复 | 当前 endpoint target明确未实现 | 新目标/状态/算子合同和独立验证，不能只改名称 |
| 自动接纳是否已生产可用 | 本地 immutable artifacts，production_adoption=false | 独立生产 generation/租约/完整回滚资格；本包不启动 |
| 13-call pre-COMPLETE实际接线 | 仅固定来源/GO可见，无该路径 actual completion | 由根核原 job 的真实状态；未知保持，不新建替代 |

主机不可达是当前运输事实；它不改变已经发布的数学与历史结果，也不允许用另一个 dtype、候选或 profile 规避来源。这里的最小后续不是长时间占算力，而是先把 P0 的类型合同和 P1 的 owner routing 封版，再为新增边界单独安排一次窄资格。
