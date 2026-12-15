# 1024 状态分支内核：独立依赖准备与单次构建请求

这份包只准备两项分开授权的操作：先恢复固定编译器与支持源码，再运行原封存 build.py 一次。没有派发新依赖准备、编译、native、参考 DP、资格、checkpoint 或模型调用。此前实际 AST v2 的 9 次解析不重跑。

## 已完成的只读事实

唯一授权的定位作业 1a2772c459e-10ced-1bcbd 在两个原任务目录内、深度不超过五层，观察 61 个目录和 682 条条目，没有找到 compiler checkout 或 support 同名文件。这个结果只覆盖声明的范围，不能推广成主机不存在编译器。因此新准备使用独立 create-only 目录和固定 Git 提交；不修改旧目录、已有 checkout、认证或研究分支。

Git API 的固定 commit 与完整递归树、实际根树三者已经交叉核对。Hepta commit 为 4eb5d1242f49745f5bceb2134e2db5f189952478，tree 为 6f45fc642d03dc3500229b86b32540424cc42929。完整树有 3,168 个普通文件、317 个树目录，原 blob 总量 82,785,539 字节；最大文件 7,203,152 字节；无 symlink/gitlink、无截断。所有文件 mode 都为100644。阶段会对实际工作树每个文件重算 Git blob SHA1 和长度，并额外核三项冻结 SHA256 anchor；这只是依赖字节身份检查，绝不导入编译器或执行其代码。

四个支持文件均已从固定 Runtime e94b8e00735fcb4f6f73b70bd9e6f954c1dbf30d 取回，SHA256 与原科学协议一致。18 件输入是原14源加4支持，共143,673字节。STAGING_BUNDLE.json 153,953字节；固定树清单加该包的 DEPENDENCY_STAGE_ENVELOPE.json 659,249字节，低于单次 stdin 上限。

## 阶段一：只恢复依赖

ROOT 先审读并发布本包，精确读回后只填写 STAGE_REQUEST_TEMPLATE.json 的最后 publication commit 占位。stdin 必须来自声明的 immutable envelope blob，核对完整 bytes/SHA 后原样传递。

H 仍使用已成功的 Mac → rog-ts SSH 路线。Mac 只作运输；请求不包含平台不支持的 CPUQuota 或 MemoryMax 字段。ROG 准备进程及其 Git/credential-helper 子进程继承单 CPU affinity、2 GiB RLIMIT_AS 和120秒 CPU 上限。GOMEMLIMIT=256MiB 仅为 Go 的软堆限制，不冒称硬内存限额。采用2 GiB是为了已知 credential helper 的虚拟地址预留需求；它不会传给下一阶段的原生构建。

新目录：
`/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp_branch_dag_dependencies_20261215_5177_v1`

只在此目录建立 Hepta repository，按正常已有 Git 认证 fetch --no-tags --depth=1 固定40位提交，detached checkout。每次 Git invocation 仅对本命令禁用 hooks、固定 LF checkout 与 fsck；不写全局 Git 配置或新认证。完整工作树和支持源码逐字核对后写 STAGING_RESULT.json。失败保留部分 clone、日志和所有计数，不自动重试。

容量门在开始时要求至少448 MiB可用，以给192 MiB任务分配预算和256 MiB保留空间；运行中及结束仍要求256 MiB。任务分配量和条目数会在 Git 步骤后检查。这是可观察的准入/停止门，不是文件系统 quota，不能声称阻止同主机其他工作消耗空间。任何门失败都保留失败；不放宽阈值。单 Git 输出文件另有128 MiB RLIMIT_FSIZE。

该阶段的成功只是 STAGED_EXACT_NOT_BUILT。它不授权编译，更不运行旧资格。

## 阶段二：原封存 build.py 一次

ROOT 读取实际 STAGING_RESULT.json 的完整字节并绑定其 SHA，再发布具体 BUILD_REQUEST_TEMPLATE.json，填入该 SHA 和发布 commit，给予独立 build GO。尚不存在该实际收据，所以当前模板不能执行。

编译器路径固定为上面目录的 Hepta；14源及4支持在 runtime/examples 下维持 build.py 原来要求的 sibling 布局。build.py 保持 SHA20268349…，科学 SOURCE_PROTOCOL 保持 c39c33ca…；不改算法、ABI、常数、资格矩阵或科学预算。

新的 transport claim 与 native_build_v1 输出分别 create-only。包装器只启动原 build.py 的一个子进程；原源自己在 authoring 前再次校验源码、compiler commit/clean tree、anchor 和 support。真正的构建子进程继承单 CPU affinity、1 GiB 地址空间和120秒 CPU限额，并由原 build.py 设置同一限额；原120秒 cooperative gate 和180秒外层预算都保留。包装器从自身原起点算160秒 child wait、165秒 alarm，超时只终止自己创建的进程组。SSH断开或回执不明确时只查原 job/claim，不能重提。

只允许一次 build_program_machine API 调用、一个 shared image、零 object artifacts，且 native/参考 DP/资格/模型/solver/checkpoint 都为零。编译器内部的身份复核不被误记成第二次外部 API 构建。成功标签必须是 BUILD_COMPLETE_NOT_QUALIFIED；ROOT 独立核 BUILD_BINDING 与 image 之后，78个固定 native资格仍需另一个 GO。

## 回执范围和限制

每阶段有独立 key、claim、日志、源码身份、调用意图与返回计数。Git输出日志保留在任务路径，公开运输结果只带长度/哈希和有限状态；不输出凭据。build阶段完整 BUILD/FAILURE、binding、HIA/image和 stdout/stderr 留在新目录。

出版 commit 的格式由程序核验，远端是否已发布由 ROOT 在外层独立读回，程序不伪造联网发布证明。可见性、逐字读回与 fsynced 小回执不等于任意主机掉电情况下的全文件系统持久性；构建会重新核验源码和依赖身份。

这两项操作恢复并检验一个受限算术构件。它们没有安装权重、运行实际图、证明真实 law 或产生模型能力提升。fit53适配器的20-call草案仍是另一阶段。
