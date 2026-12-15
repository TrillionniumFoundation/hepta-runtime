# HIA WSP domain gate v1：源码提案，尚未执行

本包新增一个真正由 Hepta HIA authoring→direct machine-code 构建的域状态门。拟输出 `owner_gate.so`，入口 `wspdomv1_f9`。它不复用 Python 条件分支来决定 native 结果；Python 只编译、构造公开固定测试字节、传递 ABI、保存原始结果。当前构建、FFI、模型、DP、solver 与注册执行次数全部为 0。

现成 controller（800B 状态）、word patch、Q32 DAG 三个已资格镜像不重编、不重跑旧资格。本包复用 controller 的字节合同与完整状态结构验证，而不调用旧镜像。新 gate 只有一次 build、52 个新 gate 合成调用的资格提案。它不携带真实 checkpoint、旧图数组或任何新收益实验。

## 已查明的接线断口

只读基线 main=f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9，research=99f842a8c8c1985e5a3ac5b4cca14af4f9fd1eef。实际主线 `src/mcp/hia_tool_catalog.json` blob3a3d4f3100a3a4d1091f7af806da1049e5ccb18a 仍有11个 HIA 工具，导入格式为 HIA/Core/native-program；verify 的 claims 是 core_admission、behavior_equivalence、lowering_refinement、encoding_check。它没有 WSP 风险证书或模型参数域。HIA adopt/rollback 的 code-slot 不能被改称模型 writer fence。

17个 weight 工具属于 Rust/worker 能力。其中 F32/F16/BF16 safetensors patch/restore、F32 顺序 linear forward，与 fit53 JSON.gz/F64 physical-head、NumPy 4×48 BLAS、完整85输入 Actor 的合同不同。Rust Bellman 的原概率/动作布局也不能替代本研究 Q32 normalized fixed-law 192 调用证明。这里没有调用这些工具。

本包可关闭的源级缺口：把“现成 controller 的身份/阶段证据”与“固定多风险数值界”在一个可编译 HIA 程序中共同判定，生成含 generation、epoch、revocation 的1024B状态。仍缺的生产闭环：受信证据解析器、模型写入者的统一持久锁、原 job 的恢复、正式注册与 routing、Rust crate 在规定 dev 环境编译/测试、真实端到端 owner 资格。不要把源码或未来52例通过写成这些缺口已闭合。

## 协议的真实边界

状态1024B，事件2048B，输出1024B；入口为原 foreign-buffer ABI的三个(pointer,u64 length)，完整返回值 u64。wrapper alias错误4<<32必须完整保留。

24个32B身份同时绑定 transaction/protocol/goal/data/model schema/support、父/候选 artifact/canonical/physical payload、plan/forward/inverse、完整verifier与owner、feature pipeline、数值profile、固定law与实际动作、NDU目标schema、当前候选native192证书及权威完成链、资格镜像束。pipeline须包含weights/tokenizer或明确numeric-NA/preprocessor/projection/width，不能把文本tokenizer默认为NA。

这些是 opaque digest equality。HIA门不计算SHA，不证明作者输出真实，不读取模型文件。Rust/host在准备事件前必须从权威原 job 与不可变全原件验证哈希、完整ledger、实际Actor/风险、NDU界的向外舍入，不能由传入的passed或summary metric生成 VerifiedEvidence。

固定scope=2仅为 fit53 有限研究模型命名空间。数据、4个组（IID/OOD×两固定law）、每组16世界、实际policy及primary64/LPM64/ES064在候选结果前冻结。新证书必须属于本候选；不能借用B4的证书给AXIS1。


## INSPECT 不等于自主规划

本域的 INSPECT 是候选、plan、目标与证据身份全部冻结后的事务打开；这解释了初始事件24个digest均非零。它不探索模型电路、不生成候选或最优修改，也没有把外部规划改称原生自主规划。未来真正的native planner需要另一个明确输入/输出与预算合同。

## 状态与失败

INSPECTED→PLANNED→EDITED→VERIFIED→ACCEPTED 是有证据的成功路径。VERIFY 的原controller objective失败或严格负界转 ROLLBACK_REQUIRED；区间未判定亦转该状态，verdict保留UNRESOLVED，不叫FAIL数学证书。只有 strict primary aggregate gain、4组primary非降、4组lower-CVaR非降、4组ES0非增全部获证才允许ACCEPT。

PLAN保留候选generation=high_water+1，尚不切换active。ACCEPT切换到候选并增epoch。REVOKE增epoch/revocation并拒绝后续accept。已发生的编辑可在撤销后清理；从未保留候选的状态不得inverse。经完整inverse/whole-artifact验证的ROLLBACK给父内容分配fresh high_water+1 generation，同时增epoch/revocation，因此旧父/候选句柄均过期。计数耗尽时拒绝元数据发布；物理清理仍由owner保留原件完成，之后只能隔离，不能计数回绕。

**pending不是失败重试许可。** 当前AXIS1事务正常链能恢复；ACCEPT_LOCAL后保存host状态异常可能发生在inverse之前，本包不把它抹掉。必须先持久写原effect intent；任何pending/UNKNOWN只观察原job/原request，不能再次patch或新建owner。只有原返回及全部字节可认证后才能继续已预定的inverse。无法证明时保持写入隔离与revocation fence，不发新handle。native状态门自身不实现掉电恢复，也不能单凭新句柄证明全部旧服务/缓存已撤销。

whole JSON.gz回滚还须host恢复原压缩字节与SHA。196词相等或canonical相等单独均不够。

## 一次资格的固定范围

新矩阵52调用：17个成功返回（含风险FAIL/UNRESOLVED的合法状态转移）、35个拒绝；其中2个真实ABI alias错误检查高32位。覆盖generation/epoch/revocation/sequence旧句柄，24身份中的候选、pipeline、NDU目标替换，controller门序/缺收据/原目标失败，区间反向/幅度/风险组，accept前置与撤销，溢出，以及输入不变与拒绝时输出全字节不变。

测试全部是已写死的公开合成包；不是新模型证据，也没有科学数组。构建绑定由原权威H终态和原BUILD_BINDING SHA确认后才能填唯一qualification请求占位。UNKNOWN或失败保留目录与原key，只观察原尝试；不换key、不修后再重跑同一次资格。

编译：1CPU、AS1GiB、CPU120s、child150s、H180s，1次shared build。资格：1CPU、AS512MiB、CPU20s、child30s、H60s，52次新gate；旧核/模型/DP/solver=0。限额按进程/正式H配置披露；收尾fsync在child接受截止之外，不冒称全后代退出。父owner确切wait/reap原子进程。

## 来源

- 原controller `examples/wsp_native_candidate_transaction/transaction.pseudo` blob b119be17aef072b539cd546b259ee85749251928。新 `validate_controller_state` 是其函数的地址偏移/C_常量映射，另行源级核对。
- 固定compiler Hepta@4eb5d1242f49745f5bceb2134e2db5f189952478。支持authoring SHA2587e4a9…、finite_binary64 SHA9c79fd92…与provenance SHA9afb5738…逐字核验。
- 已保留依赖stage原件：runtime blob3e60d513d90d49e5ebdb08b286c90e5e2f19fbfd；compiler路径是该原件实际记录，不作主机可达/当前存在性新断言。
- 注册/存储另见配套Rust片段与接线说明。Rust为宿主适配，HIA为本程序整数/状态判定，二者均不能替代完整模型质量和生产采用授权。

## 已知恢复覆盖与encoder限制

本桥ROLLBACK只接受旧controller完整恢复seq10/11，覆盖本次预绑定的后期目标拒绝/接受后恢复合同。旧artifact/forward门较早失败的合法恢复可能为seq8/9；当前桥会安全拒绝并保持隔离，未实现其完整可用性。不得说已经覆盖旧controller所有早期异常自动恢复。

wire.event仅用于公开合成fixture，Python整数的&MAX_U64是字节打包，不是实际风险区间认证。未来真实encoder必须先核有符号界、exact rational floor/ceil与原证据，再写u64；不得直接把这个fixture helper当成真实证据decoder。
