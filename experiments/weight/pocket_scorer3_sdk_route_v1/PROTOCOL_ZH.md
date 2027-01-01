# Pocket scorer3 768 词：隔离 HIA SDK 实际接线合同 v1

## 目的与当前状态

本组件把两份已经选定并保存的真实 Pocket 候选接入原 HeptaRuntime 参数页、SQL/CAS 事务与逆操作。仅修改 model.scorer.3.A 的 1×768 个 F32 字；B 和其余五个因子保持原字。两个起点都使用相同 child，预算始终对原 parent 的三个完整有效 F32 矩阵计算。

当前是源码交付。原子目录源码尚未被本协议导入、编译或执行；本协议的新代码资格原生调用为 0，事务原生调用为 0。完成过的是源和实际输入的只读恢复/封存。是否允许执行由每个阶段的独立源码审查、实际环境回执和 root 新 admission 共同约束。源不存在隐式重试入口。

## 已真实成立的输入与源码身份

- 原 owner v2 的 SOURCE_FREEZE.json：8913 B，SHA256 55f6db06db81f8d6fecdae30ab538367c62e1a95023680d0475736a94deb7373。25 个原始绑定源保持不变；本组件只新增接线文件。
- 原 owner 独审：10822 B，SHA256 4495f8581d321d262b06e9aa4c800eb705faa3213e572fde4409f2454dcb01bb。
- 实际输入与环境封存：404726 B，SHA256 b5c47132632d6005628d2ee559e8cad89ab9c016ba6f0556405cac2954e8cc0a。ROG 原任务 1a2d02d5e6d-17916-a6b 确认 exit 0。758 个清单成员加清单自身为 759；另两候选和 r5 freeze 全字节核对。恢复了真实 child、11 个原快照 part、两候选与 92 个运行时关键文件。没有读取新标签或调用模型。
- child adapter：9988 B，94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0。
- DIRECT_RIDGE：9988 B，02c7c02a25a8326ebc491ac0e3d96f202359c561bee89feec25ad152e4132d86。
- BP_FIXED_BRIER：9988 B，9b2b4be00825c0767f614de6eb310839bd8605f10d63eeb6309b119152f40ceb。
- 原 parent adapter：52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73。
- 原 base：9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204。
- 九个完整矩阵/偏置的分片清单：5628 B，1616fd793dd7328364d0c854152231712320af3f6299ee05389c7f5a0913d8ac。
- 实际解释器 /home/qian-qi/.local/share/ndu-natural-residual-env-recovery-ca8ebade3ce1-v3/venv/bin/python，Python 3.12.3，Linux x86_64 little-endian。原绑定运行时为 Torch 2.9.1+cpu、NumPy 2.3.5。源阶段只验证其字节和 dist metadata，事务阶段才真正导入 Torch 并再次核版本。

新研究编译器固定为 TrillionniumFoundation/Hepta 的 329f2fa161091262ae6f24bff91256a66047e4f5。它是原 page 源资格所用的源码时代，不冒称当前 installed 或 main。实际路径：

/home/qian-qi/HeptaRuntimeTasks/wsp-pocket768-isolated-sdk-bd719729-v3/compiler_329f

实际 COMPILER_SOURCE_FREEZE.json：382780 B，SHA256 f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee。492 文件、30163227 B 均逐 Git blob 身份、完整 SHA256 和磁盘读回一致。唯一 finalizer 1a2d04b9cba-17916-c20 实际 exit 0，含 fsync 0.779620141 s。该任务不 parse/import/build/emit HIA、不创建服务、不获取 lease。

先前源码运输失败原样保留：1a2d03e6464-17916-b57 在完整 tar 下载期间超过其原 90 s；1a2d04497de-17916-b9d 因 TLS BAD_SIGNATURE 失败，日志证明 419 个完整 fsync 文件，其余 73 个通过固定 Git connector blob 原字回收。未关闭 TLS 检验，未重放旧身份。新 finalizer 只合并和核字节；未把 failed 记录改为成功。

## 执行权限与普通后端

这里新建 task-private HIAAgentService 与原 AgentStore，不改安装服务、全局 profile、现有 slot 或服务配置。root 对这个隔离研究实例单独提供执行授权。正常构造使用原 329f 的默认 direct 路线，所有以下选择器必须实测为 None：

selected_compiler_producer、selected_scalar_call_execution、selected_hosted_scalar_producer、selected_typed_workspace_producer、selected_complete_pipeline_producer、selected_candidate_budget、selected_slot_ledger、selected_slot_result。

所有非空 HEPTA_HIA_*_MANIFEST 也拒绝。程序只观察并拒绝，绝不清空环境或切换 scope 来制造可用性。native helper identity 必须为空；不允许 object-only、Linux-owned、hosted、typed 或 selfhost 入口混入普通 SDK。

installed x230 的 selfhost_execution=false、旧 v9 job UNKNOWN 是另一份状态；它们不会被改写。本实例的普通 direct profile 不靠把该开关置为 true 获得权限。实际源 metadata 先创建自己的空服务、读取实际 catalog/backend/worker identity 与 profile 原字、记录既有 ld 的完整路径/字节；原 _compile 仍负责 GNU ld 资格。没有安装或替换 linker。

service.call 自带原 catalog 输入输出校验和持久 request journal；新 StrictRecordedClient 不替代该校验，不使用 optional jsonschema=false 作为绕过。普通 SDK 的真实 acquire_slot 写入原 leases 表；invoke_lease 读取并检验同一 active SQL 行、generation、artifact；release_slot 只更新实际原行。

不同 fresh store 签发的 artifact refs 可不同。报告分别保留 issued refs；跨阶段只比较实际 profile 原字 SHA/body、稳定 profile selectors、implementation、linker 与输入/编译器身份。不能将 UUID 不同伪装修成同一 issued ref。事务复用代码资格的真实私有 store，但重新 acquire，绝不使用其已 released 的旧 lease。

## 三个唯一阶段与实际预算

|阶段|成功墙钟|固定清理截止|外部 H timeout|worker CPU soft/hard|目标调用|
|---|---:|---:|---:|---:|---|
|metadata|30 s|34 s|35 s|20/21 s|0 HIA 编译，0 native，0 lease|
|qualification|60 s|64 s|65 s|45/61 s|2 emit +2 encoding 重编译；4 VM reference；4 native|
|transactions|40 s|44 s|45 s|30/31 s|4 page +6 transition=10 native；2 原 norm|

成功预算从外层 Python 首条 monotonic 记录起，覆盖配置读取、SHA 核对、worker 启动、正文、复核和末次 fsync。外部 H timeout 还覆盖外层 Python 启动，并对整个原任务施加界限。表中 CPU 是各 worker 进程的限制，不冒称全部子进程 CPU 总和；外层 soft CPU 10 s，完整 job CPUQuota=100%。成功与失败报告保留真实进程/时长和原 SDK 子进程回执。

各阶段使用 task cgroup MemoryMax=1 GiB；worker 的虚拟地址空间上限另为 4 GiB，以允许原 Torch 的共享库映射。这不是 4 GiB 的物理资源承诺。原 native/reference 子进程维持自己的 256 MiB 地址空间；原 context native wall cap 为 1000 ms。qualification 的 CPU hard=61 仅使原 reference 子进程能够安装其最多 60 s 的剩余墙钟对应 CPU 上限；worker soft45 和整个 60/65 s 界限不变。

目标 native 计数不包含 libc prctl 等进程所有权调用，也不把 PyTorch 内部算子算作 HIA 程序入口。原 SDK 元数据 UUID/临时文件名熵照实保留；无模型初始化 RNG、无训练或参数搜索。

原 ≤8 词 C1 域和 96 词字段域不会被静默扩展。本组件复用已经存在的单页 1024 词 v9 kernel；实际 A 为 768 词。最大编辑 wire 为 64+8×768+16×768=18496 B，输出3072 B。原 foreign-buffer 资格上限24640 B保持。没有768次 scalar fallback。

## 阶段一：实际服务 metadata

仅实例化新的 metadata_service，检查所有选择器、原 profile、既有 linker 字节、492 源、原 owner/source review、实际输入和92运行时文件。禁止 subprocess/fork，因此不 emit、encoding、VM reference、target load 或 native call。记录原 SQL leases 行数必须为0。关闭真实服务，再核源与输入，写 completed_source_environment_metadata。这个结果不授予模型质量或代码执行资格。

## 阶段二：最小新代码资格

从固定 child 的 A 原始字节创建一个 768 词 empty-edit page 案例。期望是返回0、完整3072字节原样复制；不调用 Python page.reference。transition 唯一案例为 (0,1,0,0,1,1)→1。没有新随机输入、权重候选或旧 page fixture suite 重跑。

每个 subject 使用原 Session/服务 API：context→import→core_admission→一次 emit→一次 encoding_check→evaluate→adopt→acquire→release。evaluate 的 baseline 和 candidate 是同一实际编译 artifact，两角色各一次原 VM reference 和一次实际 native，warmup0/repetitions1。artifact_bytes 应报告 unchanged，不能将延迟噪声或代码身份本身称为模型收益。encoding_check 会重编译和链接，已计为另外两次编译；成功合计4次原 _compile 入口。

adopt 只把代码装入新研究 slot，不是采用模型候选。每个 subject 的真实 acquired lease 随即原 SDK release；报告保存它的 issued identity、实际 SQL 生命周期、编译/编码/evaluation receipts。生成的 subject qualification receipt 来自真实结果，不预先编造。两个 qualifier slot 保留实际代际和 artifact，两个旧 lease 均 inactive。代码阶段实际终态和独立产物审通过后，才可能签下一阶段 admission。

## 阶段三：两份真实保存候选事务

通过固定 SHA 读取代码资格 RESULT、外层真实 exit0/期限/reaped receipt、独立 actual review，重新打开同一个原私有 service/store。检查旧资格 lease 真实 inactive，然后对同一 qualified artifact 新 acquire 两个 lease；新的 id 必须不同。

候选顺序固定为 DIRECT_RIDGE、BP_FIXED_BRIER。每份独立 owner 都从同一 child A 开始。原 safetensors parser 解析并验证全部容器；只允许真实 A 区间 [6912,9984) 变化，B、其他五因子和其余容器字节全等。真实变化字数和排序 edits 由原字比较生成，不用“形状768”冒充实际变动768。

每候选执行原生 page stage、原生 stage transition、原 unchanged norm、固定 negative decision 的原生 inverse page 与 transition、原生 terminal transition。合计2 page+3 transition；两份共10。实例没有 native acceptance capability，政策固定 ALWAYS_RESTORE。这里的 negative decision 是工程事务政策，不是观察到了新的质量下降。

原预算接收器仅构造私有 CPU tensor，从九个原完整矩阵/偏置与实际六因子字节绑定原方法。它没有 Linear/LoRA 或完整模型构造，调用的是原 TradingDecisionCell.norm_report、RowLoRALinear.full_effective_weight、MaskedActionLinear.full_effective_weight。先原 F32 有效矩阵，再转 double 求原 norm；层顺序仍 scorer.1/scorer.3/act_head.2，逐层≤0.005、全局≤0.0025。不以 A 因子范数、理想合并 F64、重基线 child 或自写 sum 替代。

每份都保存实际 native 产物完整 adapter 与完整 inverse 产物；完整9988字节恢复必须等于原 child。私有 Torch receiver 的A指针、A全字、固定五因子、base、bias、原parent矩阵也全部恢复。成功后新的两 lease 原SDK release。没有生产 tensor 指针写入、broker访问、live推理消费者或风险策略变更。原 native page 的成功证明是独立暂存 buffer/retained artifact 的读写，不冒称直接写生产模型内存。

## 外层、失败与原始证据

sdk_supervisor 只有一个 Popen。先 fsync intent，再在原绝对截止内启动。waitid(WNOWAIT) 保留 worker PID 身份，唯一 killpg 清理后再 reap；终态前再次检查两个日志≤64 KiB。每一层都使用同一 hard_deadline，不能串联重新发四秒清理宽限。成功的末次 terminal fsync 也必须在成功截止内；即便文件暂写 completed，真实进程非零或外部终态失败仍使组合门失败。

worker 受父死亡 SIGKILL 保护。原 SDK 的 native/reference 子进程使用自己的 process group 和原 PDEATHSIG，不与 worker 假称同一PGID；外部 H 的原 task/cgroup 是最终资源边界。成功门要求每个原 SDK invocation 已确认 termination。失败时不会根据worker被reap就声称所有不同PGID子进程都已独立核终态，必须看原 SDK/host 记录。

任何 qualification/transactions 异常都要求复核原 request journal、SQL 和 leases；本地 unknown marker 的 False 不能证明无未知调用。已确认返回计数与尝试/部分计数分别保存。没有收到终态的调用不填成0；未知阶段不自动 acquire 替代、release未知 lease、重放请求或创建新服务以掩盖失败。原 owner 的 reservation/CAS/epoch 恢复规则不变。

原输入和源码每次读前/后有字节及稳定文件身份检查，执行后再次核SHA。任务根只允许绑定文件或本次输出/store；禁止输入写入和网络连接。不存在的 .pyc 探测允许OS返回FileNotFoundError并单列次数，存在的未绑定文件仍拒绝；不能把Python open hook称为OS全调用沙箱。

所有 RESULT、SQL、SDK journal、issued lease/artifact refs 先保持0600私有原件。公开时另做显式投影并标明原SHA，不能把 nonce、能力值或未筛查的工具回执直接推到实际公开仓库，也不能把投影叫原字。

## 实际接线和审查文件

- sdk_route_common.py：完整只读闭包、原字读取、普通后端选择器、issued refs与稳定profile身份分列、真实服务与 lease API。
- phase_metadata.py：0编译/0native的新服务资格。
- phase_qualification.py：原程序固定最小案例，真实4 reference/4 native及新代码store生命周期。
- phase_transactions.py：真实候选、原父预算、原10调用、原字恢复、重新获取有效lease。
- phase_worker.py：阶段入口、实际计数和源/环境后检。
- sdk_supervisor.py：绝对期限、single Popen、WNOWAIT/PGID/reap与外层组合终态。
- NUMERIC_CONTRACT.json：不改变原 parent 数值预算的精确合同。
- CONFIG_TEMPLATES.json：阶段绑定结构；未来 actual descriptor 留空表示尚未执行，不填假hash。
- SOURCE_FREEZE.json：冻结前述可执行源与合同，不含自身，也不将未签发admission当作实际事实。

源码review schema为 hepta.pocket768.sdk-route-source-review.v1，至少 review_pass=true 和 exact source_freeze_sha256。root 的每阶段独立 admission schema 为 hepta.pocket768.sdk-root-phase-admission.v1，绑定 run_config_sha256、phase、source_freeze_sha256；metadata_execution_admitted=true，scientific_execution_admitted 仅在对应科学阶段才为true，maximum_target_native_calls分别0/4/10，production_adoption_admitted=false。

事务另需两份原 owner 数值 admission，schema hepta.pocket.scorer3.native-binding-admission.v1，分别绑定固定候选、child和同一 NUMERIC_CONTRACT SHA。旧 source-only review不被冒充科学准入。代码实际独审另用 hepta.pocket768.sdk-code-qualification-review.v1，绑定真实 qualification_result_sha256；不存在该原始结果与实际external exit就拒绝运行。

各阶段 root 唯一派发。不存在自动串行触发下阶段、没有未来定时任务或“每小时续研”。本组件不读取 heldout/WATCH、新价格或1536面板，不重算 Brier 或 ACT，不产生checkpoint收益、NDU、Continuation Q、Call/Put、Belief质量改善结论。
