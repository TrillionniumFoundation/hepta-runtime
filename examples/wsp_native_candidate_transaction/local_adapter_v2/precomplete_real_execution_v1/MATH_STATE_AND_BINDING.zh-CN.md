# 一次真实 pre-COMPLETE 窗口：11 个控制器调用 + 2 个参数调用

## 交付范围与实际前置状态

这是**一个**固定工程故障窗口、共 13 次原生调用的源码和请求模板，不是 13 类故障注入。本包没有 native GO，没有执行、构建、模型、solver、DP、训练、AST 资格或旧资格重跑。原 local_adapter_v2 的全部 14 个源与 protocol 保持逐字不变；入口仍为 qualify_precomplete_real.py（ba2059de…）。

remote_native.py 只执行前置身份/资源/独占检查，再同 PID exec 原入口；mac_native.py 只运输一次；materialize_native_request.py 只装配 root 已批准的实际字节，不能激活或自行授予 effect。源码准备后的新 metadata 已被 root 唯一执行；本 agent 只读收齐原任务 8 个 metadata 文件，结果确为 NOT_READY。其完整原文、27/22 口径说明和独立审阅分别在 metadata actual parts 0da5a05c…、a7ee617d…。

实际 PROFILE_NOT_READY=96b51510058891bced01a3aaa0fbacb5d9f834dad037ff49084341294305b225，FEATURE_PIPELINE=c95b12d673ab9ed0ab7b210d9ebe033727673b8d2de16fc1fbb9dab78d610c24，OWNER_REGISTRY=dbd47c01e72e0d129acc0760f7edbe355b482436be54d507fbfa52ba1e83595c。REVIEW_REQUIRED 仍 claims_reviewed=false，profile 尚无 READY/admission。BINDING_SLOTS.json 的 null 是故意保留的阻断值；不能当成通配符、零 SHA 或默认通过。

## 最小机械绑定流程

1. root 完整审阅实际 NOT_READY、pipeline、registry、来源与 typed NA；保留原文件不变。九个部件都必须审过，只有当前数值推理路径的 tokenizer 使用 typed NA，其他缺失证据不改成 NA。
2. 在独立批准文件 OPERATOR_REVIEW_APPROVED.json 中，以原 REVIEW_REQUIRED 为基底，只改 claims_reviewed=true、reviewed_components=固定九项、typed_na_claims=["tokenizer"]；这必须是 root 的实际审阅决定。
3. 单独 metadata GO 下用原 prepare_profile.py activate，传原 PROFILE_NOT_READY 与批准 review 的实际完整 SHA，输出新的 PROFILE_READY.json。原函数只允许 status=READY、unresolved=[]、review 文件引用的差异，并重核全部 proof。这个 metadata 激活不等于 native admission；本包不执行它。
4. root 从实际 READY、registry 和 pipeline 生成下述唯一 envelope，单独批准 exact-byte effect admission。填八个固定 metadata 角色 bytes/SHA、metadata/activation 的实际发布/请求/收据身份。完整 provenance 是 root 的受信收据引用，哈希不是签名；launcher 不访问 H 管理接口来证明这些外部收据。
5. 用 materialize_native_request.py 序列化这三份原始字节（actual binding、envelope、admission）及固定源，生成 exact H_REQUEST / EXECUTION_PACKET / MATERIALIZATION_RECEIPT；root 核完整 SHA、发布并给唯一 native GO。物化脚本不会 SSH、执行代码、自动生成批准或改变 profile。

所有路径固定在 profile_context_after_application_fence_v1；不能借用旧 profile_context_v1 或另一父本/profile。metadata 与 activation authority 状态必须明确 ROOT_REVIEWED_COMPLETE，binding 必须 ROOT_REVIEWED_READY_AND_EFFECT_APPROVED；缺失值一律拒绝。文档中的未来时态不构成实际批准。

### Envelope 与 admission

canonical 使用原 support.canonical 的 sorted compact JSON UTF-8 bytes，无换行。request_id=SHA256(canonical({purpose:"wsp-local-hia-real-precomplete-window-5177-v1",profile_sha256:实际 READY SHA,adapter_protocol_sha256:固定6e409bcb…}))。

session=ws_12a5ac0e805788dfe56b39f3，op=patch，recipe=q26_wsp32_current_profile，schema=hepta.weight.local-hia-retained-request.v1，profile=fit53-retained-f64-local-v1，training.policy=inference_only。registry/pipeline SHA 取实际整文件，identity 五项逐项等于 registry 此 recipe；parent artifact 取其 parent_triplet[0]；input_binding 固定8b543328…a881；goal 固定2245dee7…1941。远端会按这个公式重建 expected_tx 逐项比较，再由原 adapter 重核。

admission 恰为原八字段合同：schema=wsp-local-hia-effect-admission-v1；request_sha256=**原始完整 envelope 字节**SHA；profile_sha256=实际 READY SHA；adapter_protocol_sha256=原6e409bcb…；effect=one_isolated_retained_transaction；native_hard_cap={controller:11,patch:2}；retry=0；production_eligible=false。语义相等不能代替原字节相等。

## 状态链与原生预算证明

| 次序 | 控制器/参数操作 | 必须观察到的结果 |
|---|---|---|
| C1 | INSPECT | INSPECTED，整父 artifact 已保留 |
| C2 | PLAN | PLANNED，三重身份/程序固定 |
| C3 | BEGIN_EDIT | EDIT_PENDING |
| P1 | 147 条 expected-old forward patch | 完整 196-word 候选参数返回 |
| C4 | EDIT_RESULT(PASS) | STAGED，完整 canonical/保留 gzip 一致 |
| C5 | BEGIN_VERIFY | VERIFYING |
| C6 | VERIFY_GATE1(PASS) | artifact readback |
| C7 | VERIFY_GATE2(PASS) | 原完整 forward 的受信证据 |
| C8 | VERIFY_GATE4(PASS) | 固定有限目标证据，VERIFIED |
| C9 | ACCEPT_LOCAL | ACCEPTED_LOCAL，仅隔离 handle |
| host | 原 _publish_complete 固定一次 OSError | COMPLETE 尚不存在 |
| C10 | BEGIN_ROLLBACK | ROLLING_BACK |
| P2 | 147 条 expected-new inverse patch | 全部 196-word 回到父本 |
| C11 | ROLLBACK_RESULT(PASS) | ROLLED_BACK |

这是完整阅读固定 qualifier/backend/controller/owner/journal 后的静态推导，尚不是本次 actual 观测。backend 永远只用一个 ledger case=local_registered_candidate；每 case hard cap 是11/2。旧全套 ledger 的 global47/6 不等于这次可用预算；case 从未切换，也没有可达的未 reserve 直接 FFI 路径。reserve 先递增 upper count、写/fsync，再调用原生；返回后才保存完整缓冲区 transcript 与 returned。未知返回不能算通过。

正常固定故障路径的 host 解析不能冒称 metadata-only：
- Snapshot.read 共7次：backend父/候选2，构造器父1，inspect父1，plan候选1，rollback fresh/disk父2。每次均解压并解析整 checkpoint JSON。
- rebuild 共14次：初始 checkpoint_facts 2，tx.plan 1，materialize 1，三个 owner gate 各3，rollback 1。每次解析整父 canonical JSON。
- 合计21次完整 checkpoint JSON parse；四次 checkpoint_facts。196是物理 head 视图，不代表整个 JSON 只包含196个数。
- RetainedAuthority 对固定 Q26 execution 的20成员与 source ZIP 的39成员完整 byte 身份认证，共59成员；不解码 NPZ 数组，不重新 forward/DP。

这些是正常路径的静态计数；异常会更早停止。actual 回执必须另记实际 ledger/调用结果，不把期望数冒充运行测量。原 metadata 提案的零 checkpoint decode 不能套用到真实参数事务。

## 参数 inverse 与整 artifact 恢复是两个证明

每条有序唯一 patch (index,old_bits,new_bits) 的 inverse 是 (index,new_bits,old_bits)。原核事前检验 expected-old 和完整程序，第一次输出完整返回时，第二次逐词恢复全部改变位置；未改词保持，故整个196-word视图回到父本。Q26改变前三行各49词，共147，剩余 Belief49词不变。

这不意味着重新压缩 JSON 能回到同一 gzip。原 fit53_adapter 还从 inverse 参数重建**完整 canonical**并对父本验证恒等；artifact_store 则保留整个原始 parent_original.bin，回滚将其原始完整 gzip 字节写到独立 returned_parent.bin，fsync 并全文读回。qualifier 再比较两个文件完整 bytes 与原 artifact SHA；完全不重新压缩。最终须分别证明 native 参数、canonical、整 gzip。生产 checkpoint 从未被替换。

## COMPLETE 与 UNKNOWN

固定错误可能发生在正常 RESULTS/MANIFEST 已写之后；没有 COMPLETE 时，它们不是接受终态。随后应有 FINALIZATION_FAILURE、FAILURE_FINAL_STATE、完整控制历史和原 gzip 恢复。qualifier 要求 injection_count=1、11/2 upper=returned、ROLLED_BACK、whole_original_gzip_restored=true、failure_record_retained=true、无 quarantine、无 COMPLETE。

只有 native 返回均已知、未 quarantine、terminal 明确 absent 才能 inverse。未知返回、ledger/disk失败、terminal visibility未知保持 INDETERMINATE；不承诺任意断电或磁盘拒写下的持久回滚。COMPLETE一旦可见只读 reconcile，绝不追加 inverse。永久 claim 不删除；EEXIST/UNKNOWN 不能改 key 重投。这个窗口不是任意 crash-atomic transaction 的证明。

## Pipeline 与科学信任边界

九部件完整绑定 weights、encoder、tokenizer、preprocessor、projection、features、input_world_law、numeric_profile、generation。代码/配置与整父 artifact、两个世界 current-H、width49 binary64、原完整 numeric runtime、generation均冻结。新 proposal 27条目与22原始proof读的差异已单独解释；不丢掉原 runtime 或任何生成证明角色。

Gate2/4依靠原 ScopedRetainedOwner 对已根审 WSP32 完整 execution、原源包、当前H与四组有限价值证据的受信解释。继承原 Q26 norm/box/目标，保留旧WSP28的H差异及失败。这里不是新逐态 logit/H/DP 重核，不能证明一般NDU、未知law、未来市场或全局最优权重。HIA核执行相位、顺序、摘要与观察身份约束；owner解释、存储/解压、pipeline/文件/journal仍是host Python。没有注册MCP生产endpoint或部署。

## 有界运输与结果保全

Mac固定Python经/usr/bin/ssh到rog-ts，只尝试一次（BatchMode、ConnectTimeout10、ConnectionAttempts1）。远端源码以UTF-8 str进入shlex.join，保留已修复的编码边界。ROG一个进程设置单CPU、CPU30秒、AS256MiB、core0、独立ITIMER_REAL60秒，再同PID exec原qualifier。默认SIGALRM终止与timer跨exec保持；不依赖SSH断连清理。Mac的SSH等待80秒，必要时只kill自己尚未reap的SSH group、最多再3秒reap；H外限100秒。原metadata operator状态不因此改变。

前置新增28次正常完整文件读：解释器1、两次fence各2、实际metadata8、adapter protocol加14源共15；这不是整个事务I/O数。后续原backend仍受proof32MiB、journal16MiB/256成员、单gzip4MiB/JSON16MiB及CPU/AS/wall限制。源哈希和native images维持原资格身份，不重编译。

两份已成功应用fence字节与parent/gate目录identity在前置检查复核。结论仍只在稳定parent、无外部删除、固定原源码下阻止旧业务写；不是原operator退休或全局quiescence。新的native OUT独占mkdir与journal claim都保留；任何未返回或partial只能收原证据。

actual GO后需只读收集：原H任务终态/完整stdout stderr、EXEC_INTENT、qualifier RESULTS、整个journal、26行before/returned ledger、13份完整transcript、失败状态与两份原/返回gzip。gateway的PASS_REPORTED只转述原stdout，完整字节/状态审计仍由root执行，不再次native/forward/DP。此源码包尚未作任何执行资格。

