# 精确 dyadic norm：90 个固定原生用例的独立资格协议 r4

## 1. 唯一目标与当前状态

本包是原 FUTURE_ADMISSION_ONLY 整数范数附加门的**原生实现资格准备 r4**。当前 r4 尚未执行 SDK metadata 或科学资格。r2 与 r3 的真实整体失败均保留：r2 在 candidate 的资源导出声明处拒绝，compile/VM/native/lease 为 0；r3 已完成 page 的 66 VM/66 native/2 编译/1 acquire-release，但 merge workload 的 97,914 字节 inline artifact 超出正式 65,536 字符限制。r4 使用正式 path API 捕获同一冻结 canonical workload，见 PATCH_R4_ZH.md；不提高 API 上限，不绕过 store/profile。先前的 stdlib 90 例、SDK v4 四资格和十事务仍是独立历史，不重放。

本包通过时，只能说：固定 Hepta 329f 的 Core admission、相同编译实现重新生成的 encoding check、以及本文 90 个固定用例的 actual VM/native 观测通过。不能说任意输入上的机器精化已获证明，也不能说真实完整父/候选矩阵来源已获资格。

附加门只用于未来：
TRUSTED_FULL_IMAGE_CUSTODY ∧ ORIGINAL_NORM_REPORT_PASS ∧ 三层 EXACT_GATE ∧ 全局 EXACT_GATE。
原 norm_report 仍执行。历史 r5、旧 whole-A 域、native head 事务结果均不追认、不扩域。此次资格不读取 Pocket 数组，不构建 591104 词的真实范数输入，不执行未来的 578 page + 3 layer merge + 1 global merge = 582 调用。

## 2. 固定来源与独立 oracle

原完整 23 件放在 upstream_exact_norm/，逐 SHA 原字复制；其 DELIVERY_MANIFEST 的 SHA 为 e4a85cad485577a00f891d4836a6ce822e0f69c095ce63945d001826cdc27fa1。原 Trader immutable tree 为 cc81e299c7529328b10ad2675b76a13387561d69。

原始 assembly 的身份如下；它们完整保留为历史来源，不由 r4 直接导入：

| 模块 | 原文件字节 | SHA256 | 固定用例 |
|---|---:|---|---:|
| page | 9877 | 8dbb40abe17d013211461eaea98e9f403c31f219516374556a8e744ed1263d04 | 33 |
| merge | 15898 | c3d8bf93d5b1623e85d20426ffef6152d8f7be2e4cca338e4077d05dc1aa93fc | 57 |

FIXED_NATIVE_CASES.json 固定 176479 字节、SHA 11d2668ac0aa1a3094ef1ecc61656bdd855ad66eecee69c758255ba34bbb247b。其 90 条既有输入、初始输出、状态和输出期望的顺序不变。已有 Core JSON 留作原始生成材料，保留原错误 exports 声明；r4 不导入它们。r4 继续导入 declaration_r3/ 的两份派生 assembly：page 9848 字节/SHA 78f49b62757bc8dd3d4c43d188ecb77aee22ac3b26f0130d9a7e840e18b8e68a；merge 15868 字节/SHA cf9f524625f6781ab5f0a2b0130110817ef6f69af71dd847959e3edd6e90f2af。每件只删除第二行 exports(...)，全部函数体逐字不变；原 workload 的 foreign_buffer_exports 仍负责正式借用缓冲区导出。详见 DECLARATION_PATCH.json、PATCH_R3_ZH.md，不重新运行生成器。

Session.evaluate(built,built) 的自比较**不是独立算术 oracle**。本包在原服务验证以外逐例核对：

- 63 个 status=0：与原精确整数参考预先保存的完整 expected_output_hex 对应的字节 SHA 一致。原 exact_reference/test_fixed_cases 源与先前 stdlib 终态同包保留；本轮不再调用它们生成新期望。
- 19 个 expected_output=null 且 output_must_be_unchanged=true：13 个格式拒绝和 6 个 NaN/Inf 拒绝；必须返回原规定的 1 或 2，完整 mutbuf 与输入的哨兵字节相同。原 failure_output_must_be_discarded 同时为 true，并不与“不变”矛盾。
- 8 个 expected_output=null、仅 discard 的拒绝用例：6 个零分母状态 2，2 个溢出/宽度状态 3。只要求原状态、readbuf 未改、输出长度、必须丢弃；不对 scratch 的数值正确性作独立数学断言。SDK 仍记录并比较 VM/native scratch hash，但此一致性不被称为整数算术证明。

全部 90 条都核 readbuf 的完整字节 SHA 未变。全部返回码是正常返回的 u32，不是 trap；不得把返回 1/2/3 当成附加范数门通过。status=0 时也必须解读其原 decision，而非一律当作阈值 PASS。未追加 alias 输入，读写参数由原 SDK 以不同文件/mmap 分配；任意非法重叠指针行为不在本轮范围。

## 3. 固定 SDK 与正常接口

SDK 固定 TrillionniumFoundation/Hepta@329f2fa161091262ae6f24bff91256a66047e4f5。原 492 文件 compiler freeze f5393ea9b18305606dde82af70cbd2310ddebb7edc012df7ae95c971b11e2aee 不改；原 198 资源及 pyproject marker 使用补充 52874888062453912b66378f78dcf7616e5902632a72d2ccae0be86999849c33。没有新 opcode、替换编译器、修改 profile、改变 selector 或绕过服务拒绝。

唯一资格路径，两个模块各一次：
FixedWorkloadSession（仅 workload 文件传输适配）→ 原 freeze → import_program(hia-asm.v1) → verify(core_admission) → emit(shared) → encoding → evaluate(built,built) → 独立固定期望验收 → 新 task-private slot adopt → acquire → release。

- core_admission 是原 whole-program checker 接受精确 Core，不是行为等价证明。
- encoding 是同一已绑定实现重新编译、链接后完整 artifact 与 object 相等，不是独立机器精化证明。
- loops、borrowed buffers 与多 limb 算术不伪称属于 straight-line SMT profile。
- adopt/acquire/release 使用新独立服务 store/slot，不更新 installed service，不复用 v4 的 released lease，不部署模型。
- 原无 selector 的普通 direct route 被观察并强制；任何已选择 native-control/hosted/typed profile 直接拒绝，不清除环境来绕过它。

原成功 v4 的 BoundOpenGuard 原字保存在 history/r3_source_bound_open_guard.py。r4 在其上窄增正式 artifact resolver 的两个冻结叶文件读取例外；原 source loader 规则不变，profile 回调仍先过滤 event/co_name。具体 code-shape、实际 fd、文件身份与只读 flags 检查见 PATCH_R4_ZH.md。guard 仍是可信源/非恶意文件系统下的 Python audit 边界，不是 OS syscall sandbox。原 loader 及新的 artifact resolver 文本各作一次 Python compile 身份检查，不执行该准备代码体，不能称 Python compile 为零。

## 4. 准入与运行环境

环境来源仅读原 b5c471… ACTUAL_INPUT_ENVIRONMENT_BINDING 的 actual_environment/runtime_key_files 两项，不访问 copied_outputs/张量。92 个 key files 包含实际 Python 3.12.3 与当时依赖，**不构成完整运行时镜像证明**；libm/libc/loader 的所有字节并未由这些 92 项覆盖。

GNU ld 单独冻结并重读：
/usr/bin/x86_64-linux-gnu-ld.bfd，1890472 字节，SHA0dcc0b9181fe2263dc83173d516728c3894eab796e32c498539dcb778ecfe6ad。
原编译器仍独立检查 GNU ld。metadata 与 qualification 的 actual installation/profile/source/linker 完整稳定字段比较，只去掉 fresh store 必然变化的 profile_refs；其余字段不删除。

metadata 必须先由 Root 单次派发。它核来源、构造工作负载字节和普通服务 profile，并通过正常 API 捕获两份冻结 canonical workload，不请求两个 fixture subject 的 Core 解析/验证；构造服务的 discovery 可能解析/验证 SDK 自己的固定材料，不能泛称整个进程 Core parse=0。metadata 明确禁止产生任何 subprocess/fork/system；emit/VM/native/lease 均为 0。

qualification 必须另外具有：
实际 metadata RESULT；独立 source review；Root 对实际 config SHA/source freeze 的单次准入；全部固定输入仍匹配。模板和调用者自报布尔值不自行产生执行或生产权限。

## 5. 成功计账：90 用例不等于 90 target calls

每模块的 workload warmup=0、repetitions=1。evaluate 分别执行 baseline 与 candidate，即使两者是同一个 built artifact，也真的运行两遍。

| 项目 | page | merge | 合计 |
|---|---:|---:|---:|
| 唯一既有用例 | 33 | 57 | 90 |
| VM case 执行 | 66 | 114 | 180 |
| native export 入口 | 66 | 114 | 180 |
| VM batch 子进程 | 2 | 2 | 4 |
| native batch 子进程 | 2 | 2 | 4 |
| emit | 1 | 1 | 2 |
| encoding 重新编译 | 1 | 1 | 2 |
| 原 _compile 入口/预计链接 | 2 | 2 | 4 |
| 独立资格 slot acquire/release | 1/1 | 1/1 | 2/2 |

成功必须同时满足 profile 的真实入口账、原 runner terminal report 的 completed/measured 账，以及逐 case 四份 VM/native 观测。SDK 工具调用数和分页读取数实际记录，不用恒定猜测值代替。内部函数和每条整数指令的实际成本不被 180 入口数穷尽。

首次返回结果之前已发生的调用不会被失败账重置为 0。每个 compile/runner 入口与 SDK API intent/return 都 fsync；异常留下已确认下界、未返回入口及由进入批次决定的未确认上界。不能把零已确认结果解释成没有执行。unknown 只观察原身份，不重试、退款或新建 namespace 重放。

没有新模型 forward、fit、训练、统计样本或 seed 选择。不能把 SDK UUID/OS entropy 生成统称成“所有 RNG 为 0”。

## 6. 固定资源、生命周期与计时

拟用已成功的 ROG 普通 CPU SDK 路径；本包不调用 H。外部资源须由 Root 真实绑定，不能将模板当已获资源。优先云路线的既有资源/认证限制不通过修改 profile 绕开。

| 阶段 | 成功墙钟（含 owner import/spawn、后核与终态 fsync） | 失败清理绝对余量 | worker CPU soft/hard | H 外层超时 |
|---|---:|---:|---:|---:|
| metadata | 45 s | 8 s | 35/36 s | 55 s |
| qualification | 240 s | 8 s | 220/221 s | 250 s |

任务 cgroup 1 CPU、1 GiB；worker AS 4 GiB、原 SDK 各 VM/native 子进程 AS256 MiB；owner AS256 MiB/硬上限4 GiB，owner CPU15/256用于保留 child 能继承的硬上限。每模块 context 最多180 s，且不超过 outer 剩余预算减10 s；该模块 native 子预算10 s，原 runner 的准备/哈希也在它的墙钟中。两个模块无自动预算扩张。

owner Popen→PID/PGID 登记这一段屏蔽 ALRM/XCPU；finally 恢复；worker 安装 handler 后解除继承屏蔽。正常与失败都先 WNOWAIT 观察、持有 unreaped leader，向原 PGID 最后一次 kill，再直接 reap。SDK 自己的子进程使用原独立 PGID 与 PDEATHSIG。失败时不据 worker 已回收推定所有 SDK 孙进程终态，须保存原 journal/SQL 及 host cgroup 的实际证据。

日志每份≤65536字节；文件≤64MiB；最终 evidence≤128MiB/8192文件；journal≤32MiB。manifest 与 receipt fsync 在同一成功预算，不另起无限包装任务。失去真实外层 terminal 则 owner 文件只说明计划退出，不等于实际 process exit。成功后 Root 仍需回收 provider authoritative terminal。

native elapsed 是原 SDK ctypes call（含 FFI）计时；reset、哈希、序列化在 subprocess wall 内，但不在单次 call latency。结果同时保存 worker/SDK 子进程/owner CPU、prefix wall 与外层终态，不把 prefix 当全任务耗时。不能由 90 个小样本时间预测完整 591104 词/582 调用成本。

## 7. 保全与拒绝升级

新 source tree 可公开；actual store、SQL、SDK 返回、journal、lease/context/artifact refs 含私有能力，全部先私留。Root 另做只含 hash、计数、范围与数值资格的公开投影。没有任何 branch/ref 自动更新。

必须保留：metadata/qualification各自 actual intent、真实外层 terminal、service artifacts、完整 measurements、逐例资格、已发布原始期望、所有失败或未返回记录。失败不改源后偷偷续跑；修改需新版本、源审、独立预算，旧失败永存。

本包不能关闭：实际完整 tensor custody、原 norm_report 对同一 image 的真实通过、nested F32 matmul/forward 误差、Call/Put/Reset/Continuation 语义、完整收益 coupling 或 NDU/交易质量。资格通过仅为下一独立 582 阶段提供两个确切原生实现身份。

## 8. r2 最终证据上限补丁

详见 PATCH_R2_ZH.md。成功退出前最后一次只读整树统计包含 manifest 与 terminal 自身，不再写文件；超限保留全部原件，以真实外层非零退出判失败。无模型 patch，本轮未执行模型回滚测试。原90用例、SDK接口、预算及科学主体不变。

## 9. r3 接口修订与历史边界

PATCH_R3_ZH.md 是本轮声明适配合同。原 r2 实际拒绝、其完整 metadata/qualification 终态和源审范围独立保存；不得继续把 r2 写为尚未执行或因本次补丁追认为成功。r3 采用 v3 的独立 source/run namespace，必须重新取得与新 source freeze 相同的实际 metadata。执行环境仍为原 ROG 绑定；最新云端查询可用性不自动授权迁移编译器/运行时环境。


## 10. r4 文件捕获及累计账

## 正常调用与读取边界

小型 FixedWorkloadSession 只在参数对象就是该次固定 workload 时，调用正常 `hia_artifact(source.kind=path)`。调用提供绝对路径、精确字节上限与 SHA；随后检查服务返回的长度、digest 和两个“无执行/程序准入”标志。其他 artifact 仍走原 Session helper，原 freeze/import/verify/emit/encoding/evaluate/adopt/acquire/release 函数不改。固定文件在 source_root 顶层，原 artifact_roots 仍只含 source_root，因此 metadata 与 qualification 的 profile 稳定身份继续逐字段相等。

原 audit guard 会拒绝没有可解释 dir_fd 的相对 open。r4 只增加一个可审的正式 resolver 例外：源码 SHA 与编译后的完整 code-shape 固定的 `hepta.hia_agent_store.capture_path/stable_read`，精确 module/global/code 身份，原 posix.open，原只读 flags，实际父 fd 的 dev/inode，以及两份冻结顶层文件的 dev/inode/size/mtime/ctime 必须一致。只允许这两个 basename，限额等于其真实长度，不允许中间相对目录或其他叶文件。SDK 自己仍完成 O_NOFOLLOW、前后稳定读和 expected_sha256 检验。此 Python audit 边界仍依赖可信解释器和非恶意文件系统，不冒称 OS syscall sandbox。

metadata 新增两次正常 path capture，先验证文件传输和 guard 可用性。它不建立 context/candidate、不编译、不跑 VM/native、不获取 lease；SDK describe/read 的实际分页数记在 journal，不能猜成零。qualification 使用新 source/run namespace、同一冻结文件和新的 Root 准入，重新完成全 90 例。

## 成本与结论

本轮成功计划仍为 180 VM、180 native、4 编译、2 acquire/release；原 r3 已发生的 66/66/2/1 不扣除或隐藏。两轮合计若 r4 成功为 246 VM、246 native、6 编译、3 acquire/release；唯一 fixture 仍是 90。metadata 文件捕获不计作目标调用。全部实际预算、WNOWAIT 清理、最终 evidence 总量门和失败保留原字不变。

原 63 完整整数输出、19 不变哨兵拒绝、8 只丢弃 scratch 的策略原字保留。自比较不能替代独立 oracle。没有 582 次真实矩阵检查、没有模型更新或模型回滚测试，不关闭 whole-A actual-domain、nested F32 forward、Brier/ACT/NDU 或端到端收益问题。
