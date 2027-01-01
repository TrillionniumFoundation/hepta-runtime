# 原 owner 单候选 587 调用接入草案 v1

## 1. 身份与当前状态

本包是新的 source-only 控制器，不是实际调用记录。唯一候选固定为已保存的 DIRECT_RIDGE：完整 adapter SHA 为 `02c7c02a25a8326ebc491ac0e3d96f202359c561bee89feec25ad152e4132d86`，原 CHILD SHA 为 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。不产生新权重，不在 DIRECT 与 BP 之间选择。

本包制作只读源文件、保存证据及 Git 原件，并运行 Python AST 解析；没有导入任务模块、读取原数组值、调用模型、SDK、H、编译器、VM 或 native。三个当前 SQL 库的实际只读 metadata、完整 target-word IR 原字、独立 source review 与 Root admission 均仍未签发。本包中的所有执行模板保持 false。未来 metadata 会从原十事务 RESULT 的完整已保存 stage 复制 768 个 triples，核两个不同编码的 digest，并在确认当前完整 head 等于原恢复后 head 后，生成新 stage key 的 canonical IR；不解码 adapter 数组，不计算新目标字，不调用 FixedPlan 或 lowerer。不得沿用旧 IR 离线资格、旧 582 或两候选十事务的 admission。

原始事务实现保持原字：`pocket_factor_owner.Scorer3AOwner`、`AlwaysRestoreIssuer`、`TransitionOnlyControl`、`PagedF32Owner`、`SnapshotOwner`、`LeasedBackend`、F32 page，以及 `FixedPlan`。审阅副本曾把第一个文件命名为 `scorer3_a_owner.py`；实际固定输入环境使用 `pocket_factor_owner.py`。新入口按真实模块名和原 SHA 加载，不以审阅文件名替换部署模块。

## 2. 三个数据库及版本连续性

参数 service、精确范数 service、DIRECT 原 owner SQL 必须是三个不同的 canonical regular inode。新 metadata 与科学阶段都先对三个已关闭库取 advisory inode locks，并只读核对原字及全部逻辑行；不存在 WAL/SHM，不存在 active lease，不存在原 owner 的非 complete 操作。锁只协调本研究，不宣称防御不合作进程或恶意文件系统。原 SQL 的 CAS 仍是状态转换权威。

参数 service 固定为 `wsp-pocket768-sdk-route-bd719729-v4/native_service`。owner 路径从真实旧 RUN_TRANSACTIONS_CONFIG 的 `output_root` 推导 `DIRECT_RIDGE.owner.sqlite`，并核旧配置原 SHA；不新建或 initialize owner。旧十事务的完整 ready head 是身份基线，不把离线派生 head 当当前权威。

范数 service 固定为原 norm90 v4 qualification_r2_once/phase/sdk_store。旧 582 已成功在该库增加两条 released lease，故新入口不能再次要求最早的 2 条。保存的最新 SQL 原件是 1,085,440 B，SHA `d43979550ba8809f4b7ae744930ca17ea393245e975e2d72ffa9bb12a7e47429`；其逻辑 AFTER 为 966,684 B，SHA `32c21d79dd1501962c961cdd961a578a08e529225b229178aa66cd30bb72290e`。新 metadata 必须在真实路径读到这一原件，否则停止，不还原旧库、不覆盖、不静默接受新增历史。

全部 baseline 在任何新 HIAAgentService 构造之前取得。构造可能追加 discovery/profile artifact，不得把构造后的状态冒充原基线。两个 service 使用两组原已资格的 native artifact/profile；不创建新 context、slot、version、code 或 evaluate budget。

原 negative-only stage 保持 generation 不变、epoch +1；AlwaysRestore 完成后 generation 仍不变、epoch 再 +1。入口要求真实整 head 的 generation 是 `[0,2^63-1]` 内 int，epoch 是 `[0,2^64-3]` 内 int；不是只核 epoch 而忽略 SQLite 有符号 generation。新 stage 与 decision key 固定且均不得已存在。成功时所有旧 operations、versions 原逻辑行逐项不变，恰好追加两个 complete 操作；head 只能通过原事务变为同 parent、同 binding、ready、epoch +2。native_control 的新 lease/receipt 由原 owner 写入，控制器不直接改 SQL。

## 3. 实际调用图与条件分支

先按原 qualified parameter slots acquire 两个 fresh lease。每个 lease 必须为 generation 1、原 native artifact，且 ID 不在既有 released 集合中。原 parameter context 每次至多 10,000 ms 和 256 MiB，不放宽任何 context。

调用顺序固定如下：

|阶段|实际原接口|target 调用数|
|---|---|---:|
|stage|原 F32 page + 原 transition proposal|2|
|同图像 capture|一次原 norm、三次同次 full_effective 返回；finally 恢复私有 receiver|0 native|
|精确附加范数|原 page 578 + merge 4；同六个捕获 F32 文件|582，原 CPU 门失败则 0|
|AlwaysRestore|原 transition reject + 原 F32 page inverse|2|
|postcommit|原 transition observation|1|

主路径合计 587 个指定公开 target export 调用；原 CPU 门拒绝时合计 5。582 指整三层 591,104 个 F32 word pairs 的完整检查，不是 591,104 个可编辑 A 参数。另有原 stdlib exact-reference 578 page +4 merge，必须单列。两组均不运行新的 HIA VM/reference、emit、encoding 或 link。服务构造内部 discovery 的 parse/verify 不称为零。

参数组 profile 与范数组 profile 互斥。原 norm capture 要求没有 SDK profiler，使用自己原有 full_effective 观察；capture 返回和 private restore 确认后，才为六个固定图像注册原 fd guard，并构造范数 service。范数 profile 结束后才恢复参数 profile，执行原 inverse/postcommit。不得同时安装两个会互相拒绝目录的 audit hooks；新有限 guard 只增加第二个明确 service root 与一个明确 owner SQL/WAL/SHM 集合，原相对 fd 调用认证、frozen 写拒绝、网络拒绝、六文件 inode 规则不放宽。它仍不是 OS sandbox。

`native_pages.run_complete` 及原精确字词算法原字复用。范数 SQL 对新 baseline 使用原 comparer：原全部逻辑行不变，新 2 lease inactive，只有单一明确图像 artifact-root profile 增加。原 invoke_lease 不扣 evaluate execution_budgets；本包不伪造扣账，由新总 owner 与原每次 context 同时限制调用。

## 4. target-word IR 与数值事实

IR 必须是已保存候选的精确目标字，完整 raw digest 与语义 body digest 分开。lowerer 仍核全 FixedPlan、全容器非 A 字节、全 typed ready head、精确写集与非有限词拒绝；bool 不能冒 int。此层只把目标字请求降到原 stage 参数，不增加 native opcode 或新的接受权。

stage 返回后，原 owner 保留并读取实际 native 完整 adapter，逐字等于原 selected adapter，才允许 private receiver 安装同一保存 A。六个 full_effective/parent 图像、原 CPU gate、精确 integer gate 绑定该 stage context、全 adapter、A 原字、父 snapshot、三层 parent anchors 和完整 FixedPlan。此处是 artifact 与私有预算 receiver 的字节连接；没有 live model tensor pointer patch，也没有 forward、训练、标签读取或收益评价。

精确 gate PASS 或 FAIL 都只是数值事实。唯一 issuer 仍为原 AlwaysRestoreIssuer；不创建 VerifiedQuality，不调用 acceptance，不创建生产采用分支。恢复使用原字 inverse，不作浮点相减。数字事实没有权限让 owner 采纳候选。

## 5. 失败、finally 与 UNKNOWN

复用已离线核过 85 病例的 `drive_once` v2 原字语义。任何 stage 尝试先标未确认。非 dict、未知 status、畸形或普通 rejected 返回不能凭 status 自行证明原 native/SQL 已闭合；保持 UNKNOWN，不猜逆变换，不宣称零调用。

只在得到完整 staged head、且 numeric scope 明确未启动或全部 native 返回/lease 释放、私有 receiver 已恢复时，finally 才调用原 AlwaysRestore。普通 Python 异常或 note/fsync 失败不能跳过已成立的 cleanup obligation。SIGKILL、hard CPU、进程死亡或未确认 native 不能由 finally 保证；保留 reservation/journal/lease，失败必须另读原状态，不自动 release/retry/retire。

worker 先持有 Boundary 对象，再进入其初始化；资源句柄和计数在首个可能失败的校验之前初始化。即使初始化中断，仍记录已有状态并显式关闭已登记的 journal、advisory lock 和 SQL 句柄。SDK 构造本身若中途失败、未返回完整对象，不能据此声称所有内部资源已由 Python finally 闭合；仍保留构造 attempts/completed 和原状态供外部观察。

所有 entry/attempt 与 return/completed 分账；失败 return 是下界。参数五个 runner 逐函数、service 对象、真实 fresh lease、一次 case、warmup 0、repetition 1、captured buffer 核定。仅返回对象中的 termination/report 支持实际完成数；不能把计划 587 当实际数。

## 6. 总预算与时间口径

计划继承已完成 fullnorm 的 600 s 成功期限、608 s 绝对 cleanup、H 610 s 外部期限。worker CPU soft/hard 550/551 s、虚拟 AS 4 GiB；owner CPU 15/551 s、虚拟 AS soft 256 MiB / hard 4 GiB；实际整个 H cgroup 要核 1 CPU、MemoryMax≤1 GiB、nice≥15。没有测得这些当前值时不签最终执行。norm 阶段使用全局成功截止前 60 s 的内部期限，为原三次恢复/观察（每次既有 context≤10 s）、release 和最终存证保留空间；这不是另开 60 s 墙钟。参数 stage、restore、postcommit 入口分别要求至少 90、35、15 s 剩余量，与每次最多 10 s 的原 context 相容；这些只是更早拒绝进入新调用的保守门，不扩展总期限。

单 Popen；SIGALRM/SIGXCPU 仅在 spawn+登记临界段屏蔽，child 安装 handler 后解除继承 mask；PDEATHSIG、WNOWAIT、一次 PGID kill、direct wait 保持原顺序。成功必须真实 worker exit0、最终 source/input hash、全部恢复/释放、manifest/terminal 后全树≤128 MiB、≤8192文件、单文件≤64 MiB、双日志各≤1 MiB，并在成功截止内返回。原 service custody 最多96 MiB，不能单独通过后忽略总树。

worker 与 owner CPU、monotonic wall 均注明起点和前缀，不相加成未经测量的端到端成本。metadata 是独立 future 45 s wall、30/31 CPU、256 MiB、2 GiB hash-read、8 MiB/文件任务；不属于模型或 native 重跑。

## 7. 尚待闭合

需要 Root 真实只读 metadata：原 transaction config、三个闭库当前原字及逻辑行、全部旧 artifact 原字、原 runtime/compiler/source/input 再核。该阶段同时将原完整 stage 中的已保存 triples 复制为绑定新 stage key + 当前 typed head 的完整 IR 文件；不得把旧离线 CASE summary 当请求原字。IR 的 supplemental digest 明确引用历史582 RESULT，仅作身份，不冒本次尚未产生的数值事实。随后由独立 source review 与 Root 新 admission 绑定本 source freeze、实际 metadata 与完整请求。

这些前置条件没有完成，本包只能审源，不能派科学。旧两次 IR 未执行版本、成功 v3 离线85病例、旧 norm90/582、旧 SDK 十事务都保持原身份，不补写成此587实际结果。


## v2 追加修订

以 V2_CHANGE_CONTRACT_ZH.md 和 OWNER_IMPORT_CLOSURE.json 为准：原七模块精确输入闭包包含 word_patch.py；新的 source/run/metadata/operation/provider 身份全部为 v2。v1 原导入失败保持失败，不重放。cgroup 实际观察在原检查通过后、controller/SDK之前立即保存。原算法、原候选、5+582上限、所有CPU/墙时/存储界及AlwaysRestore/UNKNOWN门不变。新版本源码尚未执行或AST解析，Root源stage完成全AST后才能做metadata。此段追加覆盖上文仅对v1当时六模块/未执行状态的历史描述，不声称旧文件已变。

## v3 直接审计入口修订

v2r2 实际失败的原因与 stderr 固定在 history/V2_FAILURE_OBSERVATION.public.json、history/v2_worker.stderr.txt。新 v3 按 V3_CHANGE_CONTRACT_ZH.md 直接接收 audit 事件；原方法除六行既有第二 store/owner 绝对范围外逐字不变。没有 super().audit 中转、跨帧搜索或新增 relative 例外。原 code/module/fd/flags/leaf 与冻结写拒绝保持。

source、metadata、run、scope、stage/decision/provider 均改为 v3；旧身份不重入。原 upstream guard、全部科学/事务算法、预算、三库比较和恢复门不变。新模板绑定新 freeze 且许可 false。此段更新当前版本，前述 v1/v2 是保留的历史记录。Root stage 必须先全 hash/AST 后 create-only；本次源码制作未执行 Python AST 或目标调用。
