# X230 F64 READ49：HIA 实际载荷接正式 MCP 的唯一事务审阅包

**当前仅源码及字节封装准备，尚未加载新 Runtime、HIA 库或执行 MCP。** 完整协议是 `PROTOCOL_DRAFT.json`，12,042 B，SHA `07936e3812825132972160d60a98dd528c7660851b8ce43c4ebcb915e643a6ab`；两项执行授权均为 false。根审通过后只冻结状态、两授权及相应请求 SHA；任何其他改动另保留差异。

## 1. 已经完成的依赖与本次范围

X230 唯一构建 job `1a29d1a1c58-d253-939e` 已 durable exit 0。固定源 commit `3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d`、tree `0239a5b8aacf88df4aad5a074962e19b7486b4a6`，1,137 件选定源码闭包前后全字相同。新的 all-features release 使用 opt0、无 LTO、单 codegen unit；其身份明确不同于已经丢失的旧优化 release，旧构建失败、取消及退役记录仍保留。

唯一保留二进制为 X230 `/home/qian/HeptaWspRead49X230Build0b80V1/retained/hepta-runtime`，61,627,936 B，SHA `1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52`。独立 file_info 已核 UID/GID 1000、0700、nlink 1。构建终态与完整清理清单已推 `TrillionniumFoundation/hepta-runtime` commit `d5d1be70d392f79390e473aef03c769ef788d034` 的 `experiments/weight/read49_f64_x230_build_20261221_0b80/completion_v1`，29 文件全部读回。没有为新 opt0 二进制运行测试或 smoke；本事务是其首次计划运行，旧源码测试不得冒称这个二进制的既有运行结果。

本次仅把既有 HIA READ49 stage 的真实输出接入同源正式 Rust MCP 工具，验证参数事务。0 新 Actor/模型前向/DP/拟合/样本/ HIA emit/verify/VM。原 minimum_norm_qp49 科学候选不合格，仍拒绝；任何事务成功都不构成模型能力提升、生产采纳或 NDU 资格。

## 2. 原件恢复与最小源变更

五份原审阅源码从持久 `pocket4_f32_hia_payload_preparation_v1/RECOVERED_TOOL_RECORDS.json` 中原工具全文恢复，分别核原 SHA。16 件固定输入合计 6,886,627 B，全部等于原 `SOURCE_INPUTS_STAGE_RECEIPT.original.json`；14 件取自已封存 a467 证据 ZIP，另外两件为原工具合同和不可变 header 的确切旧 H 读取。未重新运行原 raw bridge、旧 24 案例资格或任何科学评估。

`run_bridge.py`（21,059 B，`4a930347…03d4da`）与 `native_stage.py`（4,481 B，`92f26a41…24bbf`）原字不变。`ORIGINAL_TO_X230_SOURCE.diff` 完整列出其余三源的差异：

- 新私有 X230 base/event，完全独立于此前退役 ROG 目录。
- Python 及 MCP child 的 NOFILE 512；CPU soft/hard 10/25 秒、FSIZE soft/hard 2/64 MiB，使既有 parser 能设置其原 25 秒/64 MiB 限制。AS 768 MiB 不变，未修改 Runtime 守卫。
- launch 在任何本次模块执行前核两项显式授权；数学/资格收据不会自行成为执行许可。
- fsync 输出根时同时 fsync 其直接父目录；首次 claim 也 fsync 所属目录。这只是本次证据耐久补充，不更改参数或算法。

`STATIC_SOURCE_AND_LAYOUT_CHECK.json` 记录 AST 解析与全字差分。准备脚本只做 SHA、JSON、AST、字节比较及排列，不导入事务模块、不进行浮点数值运算。

## 3. HIA 原生身份、ABI 与权限

实际复用的 stage.so 是 **21,920 B / `a7304ec0a2795dba0f7fec25412c0137d780cb789624a301cbcbddafdb8aa4ef`**，不是另一个后续 owner-integrity 版本。原 HIA 源 `4154eeec…f92214`、Core `e6999906…ac0b9`、编译器观测 commit `10ffde1cc407f6779fb42a575ddc14edc8a14b95`。BUILD 明确该产物为 ELF64 ET_DYN、EM_X86_64、唯一动态导出 `wsp_f64_words_stage_v1`，未解析符号为 libc `abort`。独立的原 RESULT 记录 24 功能案例、19 拒绝案例、196 字回滚通过；本次不重复它们。

该程序是 **research v9 synchronous borrowed-byte ABI**。源程序接收 readbuf/mutbuf；实际入口是 SysV AMD64 `(read_ptr,u64 read_length,write_ptr,u64 write_length)->u32`，调用端用 u64 观测寄存器并要求上32位也为0。固定实际输入 4,376 B，输出 1,568 B。分离匿名映射、只读输入页、首尾 canary、输入全字不变由原 `native_stage.py` 实施。原生核检查完整 snapshot 字、有限 F64 指数字段、编辑索引递增及旧字相等，所有检查完成后再复制和替换输出。

load 权限只来自本次经根审冻结的 operator 执行合同及精确 SHA。通过同一已打开且哈希核过的 inode `/proc/self/fd/...` 加载；不把 serialized proof 当 authority，不修改 live 安装，也不推断 live v8 已支持 borrowed buffers。本程序没有全后端 refinement 或整个事务内存安全的形式证明；链接器、动态加载器、libc、有效独占映射和硬件仍是明确假设。

## 4. 真实张量和字节映射

事务父是此前 `direct_joint196`，1568 B / `b242da13…4b075`；候选是 `minimum_norm_qp49`，1568 B / `64789423…67c763`。这些是同一既有科学事件已经封存并评估的 196 个 F64 参数字。仅 theta indices 49..97 改变，共49字；其余147字保持。

| 表示 | 确切布局 |
|---|---|
| theta | 4 行，每行48个 W2 字加1个 bias 字 |
| network.w2 | F64 [4,48]，payload [0,1536)，本次只改 flattened indices48..95 |
| network.b2 | F64 [4]，payload [1536,1568)，本次只改 index1 |
| safetensors view | 8 B 长度 +672 B 原 header +1568 B payload，共2248 B |

父完整 view SHA `c6eeb734589cbf0312622b21c33deae9297eed287bd80429ce18f49b15fd365d`，中间 W2 view `e38fb0af97a4f1545ef47ece71654daabbd3c78e63b631c4fbdae0dbaaa35f8c`，候选 view `81e044820a1ac31b40663b33a8ac473f5322c52d108be34f6a8107e61a39178b`。本次不改变原 header，其 research_event/epoch 是历史谱系描述；新事务身份在 protocol/HEAD/receipt 外层。`view_contract` 明确当前 payload 身份在外部，不能把历史 header 当作新事件执行证明。

## 5. 正式 MCP 与两条逆恢复路径

新私有 base 为 `/home/qian/HeptaWspRead49F64Bridge0b80V1`，Runtime state 仅在其 `controller-state`。独立配置的唯一 controller root 是这个 base，`weight_workers={}`，fixture SSH 指向 `never-connect.invalid` 且不会被调用。它是本次私有 stdio 实例的配置，不改任何安装配置、现场 host root、服务或生产参数。

固定源码 `weight_artifact.rs::patch/restore` 仅使用本实例 roots/state，不需要 resident weight worker；`rea_model.rs::inspect_tensor_descriptor` 明确接受 F64/F32/F16/BF16。相关源码 SHA 均与实际本次构建的 SOURCE_MANIFEST 相符。运行时仍要求 seven tools/list 的完整描述、schema、annotations 与原冻结合同相等，不能仅靠源码推测服务端能力。

成功路径：

1. generation0 父 view 全字创建，host slot 锁与完整 CAS；MCP inspect/read 和 immutable session 绑定父字节。
2. HIA forward 实际输出与封存候选逐字相等。两次 MCP patch 的 `replacement_hex` **只从此实际输出排列而来**；host 不拿期望候选直接充当补丁来源。每次要求完整 source SHA 和精确旧 F64 字，Rust 发布独立 artifact，源文件保持不动。
3. MCP inspect/read 候选，原 immutable session 仍返回父。对真实 MCP 候选 payload 执行第二次 HIA 调用，生成完整 native inverse；此时 active slot 仍是 generation0。
4. host CAS 到 generation1，绑定既有质量拒绝；按 b2、W2 次序各调用正式 restore。它们使用 Rust 保存的 inverse manifest，是与 native inverse 独立的一条恢复路径。**不声称 restore 的 replacement 源是 HIA inverse**。
5. 正式 restore 的完整2248 B 必须等于 native inverse view 和最初父 view；196字全部恢复。host CAS 进入 generation2，完整输入、五源、配置、generation0 和父 snapshot 不变。

| 工具 | 成功次数 | 源级预期 parser |
|---|---:|---:|
| rea_inspect_model | 2 | 2 |
| rea_read_model | 4 | 4 |
| rea_model_session_open | 1 | 1 |
| rea_model_session_query | 1 | 0 |
| rea_model_session_read | 2 | 0 |
| weight_artifact_patch | 2 | 2 |
| weight_artifact_restore | 2 | 2 |

因此是 **14 tools + initialize + tools/list =16 个有响应 RPC**，另外1个 initialized notification；不是15 RPC。11 parser 是静态路径预期，不是假造实际进程观测计数。Host Python 保管谱系、质量决定、CAS、序列化和槽位；Rust 实现文件编辑、snapshot、哈希验证和正式 restore；HIA 替代实际正/逆参数字构造与逐字前置校验。整个闭环不声称全 HIA 自举。

## 6. 一次封套、资源和失败

预定唯一 key `wsp0b80-hia-read49-x230-formal-bridge-reviewed-once-v1`。H 为1核、MemoryMax1.5 GiB、nice15、75秒 supervisor；Python alarm60秒。Python/MCP AS768MiB、CPU10/25秒、FSIZE2/64MiB、NOFILE512；正式 parser 自行设置 CPU25、AS768MiB、FSIZE64MiB、NOFILE64 与30秒墙钟。保持每 RPC 5秒，响应未知不重派。

Python Writer 写前总预留4MiB、每文件2MiB，MCP stdout总2MiB、stderr64KiB、单请求16KiB。原最终8MiB验收只覆盖 Python 输出加已确认 Runtime artifact/manifest；Runtime 自有 snapshot/audit 等额外元数据不在这个8MiB口径内，未声称所有 Runtime 写入有8MiB硬帽。固定输入小、调用数固定，仍保留 Runtime 自身8GiB artifact store 默认守卫而不修改它。

SELF+已 wait CHILDREN 的24秒 CPU 是 post-fsync/post-flush **完成验收门**，不是所有后代的硬聚合 CPU 限。H 的1核/75秒与MemoryMax覆盖后代；累计 child maxRSS 不叫单阶段峰值。原 runtime close、输出 fsync、最后 stdout flush 和 H durable exit0/日志完整都必须满足。外部强杀、SIGXCPU 或原生 trap 不承诺 Python finally 必然运行；逆核在 generation0 预计算减少 active candidate 遗留，但不是 crash-atomic 全系统保证。

失败保留原 output 与 job identity；只有已确认 artifact 可在14工具总帽内各 restore 一次。未知写入不 replay，任何 forced MCP close、未知回复、emergency host recovery 或资源超限都仍为 FAILED。新事件不关闭旧 fee UNKNOWN、odd/bound 尚未完成的 native/VM 资格或 ROG 旧构建失败。

## 7. 下一步与交付

根审这五源、协议、完整 diff、实际 source/ABI references 后，才进行机械冻结和单次执行。源码/输入运输本身只允许验 SHA、O_EXCL 写新自有目录、fsync、全字 readback；不加载库或调用 Runtime。最终保存两次原生寄存器/输入/输出/canary、全部16 RPC、两次 patch bindings、两次正式 restore、snapshot、完整2248B恢复对象、generation/quality日志及真实成本。结果发布仍保留质量失败，0生产采纳。
