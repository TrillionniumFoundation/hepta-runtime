# B49 保存输出质量判定与正式 F64 参数事务

## 已完成的结果

本次将两个既有 B49 候选接入了同一条隔离研究事务：HIA 原生输出提供全部替换字，正式 Rust MCP 完成参数工件修改和读回，客户端根据完整已保存输出自动判定是否实现固定教师，随后完整恢复父参数。两次原 H 任务均 durable exit 0；没有新增模型前向、拟合、LP、DP 或 PMF 生成。

| 项目 | original_qp：原浮点 QP 候选 | exact_repair：精确修复候选 |
|---|---:|---:|
| 原 H job | `1a29ef523ec-d253-c063` | `1a29ef5d6ae-d253-c07d` |
| 事务机制验收 | 通过 | 通过 |
| 固定教师支持行 | 1,236 | 1,236 |
| 由保存 Q 重算的教师动作不匹配 | 1 | 0 |
| 相对父策略的支持行动作变化 | 25 | 24 |
| 可变 / 保护参数字 | 49 / 147 | 49 / 147 |
| 原精确球、保护字、固定 Q0…Q3 | 全部通过 | 全部通过 |
| 客户端固定教师质量判定 | 拒绝 | 通过 |
| 恢复原因 | 自动质量拒绝 | 预先声明的研究收尾 |
| 最终 HEAD 代际 | 2，完整父工件 | 2，完整父工件 |

两份 [RESULT](cases/original_qp/RESULT.json)、[exact_repair RESULT](cases/exact_repair/RESULT.json) 的 `passed=true` 表示对应事务按协议完成；原 QP 案仍明确 `fixed_teacher_realized=false`。一个动作不匹配足以拒绝“完整实现该教师”的声明，但本事务没有据此计算或断言其收益一定下降。精确修复案的通过只绑定这份已保存的 177 个已曝光 own-law 世界及其教师正概率支持，不是新世界确认。

## 质量判断来自实际保存事实

[`source/saved_quality.py`](source/saved_quality.py) 绑定原科学 H 的请求、协议、完整终态、日志，以及 prepare / origin / actual 的封存记录。它核对实际 MCP 读回的候选参数体，要求其与产生已保存 Q 和动作的候选字节完全一致。然后逐行读取固定轴、合法动作、教师动作、父 Q 和候选 Q，通过有限 F64 原字的有序比较重现 first-legal、严格 `>` 的解码规则。

每案实际做了 2,472 次保存输出解码检查，即父与候选各 1,236 行，共检查 14,832 个 Q 字；这不是新的神经前向。原记录中的已汇总布尔值和不匹配计数仅用于事后交叉核对，不能代替这一逐行判定。两案还以实际参数原字的精确有理差检查同一原球，逐字检查 147 个保护参数，以及保存 Q0…Q3 的固定性。

原球平方为 `7473634191514381335401/18889465931478580854784`。本轮没有重新求解原 1,977 条约束，也没有把序列化约束检查当作全盒 OpenBLAS 舍入证明。实际前向结果的来源仍是已完成、已封存的原生产器事件。

质量结论见两份 [`BOUND_QUALITY_DECISION.json`](cases/original_qp/BOUND_QUALITY_DECISION.json) 和 [精确修复判定](cases/exact_repair/BOUND_QUALITY_DECISION.json)。`quality_is_client_derived=true`，`runtime_server_quality_enforcement=false`：质量含义由本研究客户端解释；HIA 内核和 MCP 服务器不自行推导教师、风险或 NDU。

在同一固定初始状态、own law、费用与合法动作规则下，若候选在教师自身全部正概率可达支持上选择同一动作，就能按路径归纳复用该教师的已保存分布。此处精确修复案满足该绑定条件；没有新增 PMF 计算。该结论不涵盖新的转移律、未见世界、生产交易语义或新资源价格。

## 参数、原生输出与正式存储怎样相连

196 个 F64 字的布局是 W2 的 `4×48` 行主序字，再接四个 b2 字。B49 可变轴为体内索引 `144…191` 和 `195`；其余 147 个字保护。研究用 safetensors 视图具有固定 464 字节头部和 1,568 字节参数体，总计 2,032 字节。头部保存不变谱系；当前候选参数身份置于外部清单，避免修改张量后留下错误的“当前参数 SHA”头部字段。

| 对象 | 字节 | SHA-256 |
|---|---:|---|
| 父 BODY196 | 1,568 | `f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033` |
| 原 QP BODY196 | 1,568 | `7a4919bc25811c1a33f0a2ed8921c2c67c968a83177937a0ed5aba3cf8da8e82` |
| 精确修复 BODY196 | 1,568 | `471acc6fb29e3d36f0093cf8c4bdd5bb20f3a8ee271730df63918283448f9f33` |
| 完整父视图及两案最终活动工件 | 2,032 | `9104d948e1e2f114934f07125841863e81b4efc27ce6d23f2c5a4d061df24df8` |
| 原 QP 完整视图 | 2,032 | `92550cdade056f2c46af2b58bb2c4ffde46940b86067a18c67a6dcfc84f71725` |
| 精确修复完整视图 | 2,032 | `578eeca45f9f8dfe10c000f376cb117a961a45c2705d4b0011b64621141c3285` |

每案先在 generation 0 准备 HIA 正向和逆向输出。正向输出是两次正式 patch 的唯一 `replacement_hex` 来源：W2 的 48 个字和 b2 的 1 个字。MCP 实际读回后形成 generation 1，并按完整父 HEAD、epoch、候选与原始来源身份执行客户端 CAS 转换。质量拒绝或正常研究收尾均使用两次正式 restore 恢复；正式恢复的完整父字节还必须与预先计算的 HIA 逆向输出一致。最后依据磁盘实际 HEAD 指向的工件检查完整父文件，结束于 generation 2。

[`SAVED_TRANSACTION_BYTE_AUDIT.json`](review/SAVED_TRANSACTION_BYTE_AUDIT.json) 对保存的 RPC 记录作了逐字核对：两案各 49 个替换字确实来自相应原生输出，逆向输出等于原父 BODY196，generation 0 与 generation 2 以及正式恢复工件全字相同；原不可变会话的前后快照也全字相同。这项归档审阅未再次调用内核、质量解码器或模型。

| 执行层 | 本次实际负责的工作 |
|---|---|
| 已固定 HIA v9 原生核 | 有限 F64 字、索引、旧字匹配、正向与逆向字节生成 |
| Rust MCP | 模型检查、会话快照、张量 patch、读回和正式 restore |
| Python 客户端 | 来源及质量绑定、精确球/保护字检查、代际 CAS、研究收尾与成本记录 |

这是独立 v9 原生工件与正式 Rust 存储工具的集成，未完成 live v8 的 v9 导出，也不表示整个事务或质量解释已经改由 HIA 执行。

## 原生与 RPC 的实际调用边界

每案恰有 2 次原生调用、14 次工具调用、16 个带 ID 的请求及对应响应，另有 1 次初始化通知。两案合计 4 次原生、28 次工具、32 个响应 RPC 和 2 次通知；以下调用没有被算作新的策略或 PMF 评估。

| 工具 | 每案次数 |
|---|---:|
| `rea_inspect_model` | 2 |
| `rea_read_model` | 4 |
| `rea_model_session_open` | 1 |
| `rea_model_session_query` | 1 |
| `rea_model_session_read` | 2 |
| `weight_artifact_patch` | 2 |
| `weight_artifact_restore` | 2 |

四次实际原生返回寄存器均为 0，高 32 位也为 0；原 runner 观察到输入不变和输出 canary 不变。两块活 mmap 被显式要求互不重叠，输入设为只读，加载的是经打开 inode 复核的固定动态库。私包保存 wire、output 和这些运行时检查回执，没有另存完整 before/after 内存页，因此独立归档审阅没有重核整页。该证据不扩展为任意裸指针、任意别名、任意后端或整个程序的形式证明。

复用 Runtime 二进制为 61,627,936 字节，SHA `1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52`；配置为 404 字节，SHA `0f2e7b3eb5437692e009c0e5bbc92fb415a32a8637624319f1445d36acd13002`。HIA `stage.so` 为 21,920 字节，SHA `a7304ec0a2795dba0f7fec25412c0137d780cb789624a301cbcbddafdb8aa4ef`，入口 `wsp_f64_words_stage_v1`。源、Core、构建身份和原生加载授权均由冻结协议绑定，没有新构建、重新 emit、重新 verify 或现场安装。

## 已修复并实际覆盖的 HEAD 故障窗口

同行源审发现初稿在 `os.replace(HEAD.pending, HEAD)` 成功之后、目录 fsync 或读回抛异常时，内存仍可能保留 generation 0。若据旧内存决定是否回滚，就会漏掉磁盘上真实 generation 1。最终 [`slot_state.py`](source/slot_state.py) 登记待写 HEAD 后再修改，并在恢复及终验时读取真实磁盘 HEAD 和其指定工件。

唯一确定性资格 `1a29ee28b56-d253-beee` 实际注入了这一窗口：磁盘 generation 1、显式保留旧内存 generation 0，再由同一恢复器恢复完整父并得到 generation 2。资格 durable exit 0；只有一个小型 ASCII 工件夹具，0 原生、0 MCP、0 模型。共享代码与两案所用字节一致，见 [`qualification/RESULT.json`](qualification/RESULT.json) 和 [资格完整回收](review/QUALIFICATION_FULL_OUTPUT_READBACK.json)。

恢复保证限于该单写者隔离研究槽位中的可捕获异常。损坏或未知 HEAD、未完整写好的恢复工件不会被记为成功；本次没有宣称 SIGKILL、断电或任意并发写者下必然自动恢复。原初稿差分和发现均保留，没有用成功资格覆盖该源级缺陷记录。

## 实际成本与资源口径

下表来自原 H stdout 中 post-artifact-fsync 的终末记录；两案完整 stdout 分别为 599 和 589 字节，stderr 均为 0，Runtime stdio 进程正常退出，没有观察到 UNKNOWN 请求。

| 终末观测 | original_qp | exact_repair |
|---|---:|---:|
| self CPU 秒 | 0.503923 | 0.463696 |
| 已等待子进程 CPU 秒 | 0.901116 | 0.874408 |
| 合计已计 CPU 秒 | 1.405039 | 1.338104 |
| wall 秒 | 1.478025504 | 1.409445703 |
| self 峰值 RSS KiB | 28,348 | 28,540 |
| 已等待子进程峰值 RSS KiB | 60,256 | 60,688 |
| Python 输出字节 | 814,649 | 814,563 |
| 已确认 Runtime 工件字节 | 21,102 | 21,104 |

子进程 `ru_maxrss` 是累计已等待子进程中的峰值，不能解释为父子同时存活的内存总峰。原 H 单 CPU、1.5 GiB cgroup、75 秒外层上限，Python 60 秒 alarm；父和 Runtime AS 768 MiB、NOFILE 512，CPU soft/hard 10/25 秒。解析 worker 可自行设置 25 秒 CPU 与 64 MiB 文件限制；因此 24 秒合计 CPU 是完成事件验收门，不是统一跨进程硬帽。Python Writer 写前总帽 4 MiB、单文件 2 MiB；8 MiB 终末总量只包括 Python 与已确认 Runtime 工件，不包括未枚举的私有 Runtime 审计/快照。

独立小资格的 post-fsync CPU 为 0.052707316 秒、主函数 wall 为 0.020100602 秒；CPU 包含较早的解释器准备，两个时钟起点不同。纯字节归档 H `1a29ef9df06-d253-c0c1` 的 CPU 为 0.254629961 秒、主函数 wall 为 0.213524115 秒，也单列而不混入两次参数事务。源准备、传输及历史科学事件的成本不被这些数字替代。

## 交付、身份与复核

两案最终协议 SHA 分别为 `a0375cab3ef7f7618cb67468d93e114a2fae17c23d2c74be05f0db84ca06c40e` 和 `664273ba01e203a078cdb3f813eb58bcb28fcf468b0ee5a0c5dfdc54f634dd33`。最终 stage 的 84 个源、输入与协议文件共 2,447,387 字节均完整读回，见 [`FULL_STAGE_READBACK.json`](review/FULL_STAGE_READBACK.json)。每案 38 个输出清单成员加清单自身，共 39 个完整输出已回收。

私有归档 `Hepta_B49_Saved_Quality_Formal_Bridge_20261222_0b80.remote.private.zip` 为 **1,085,985 字节**，SHA **`973a48584fa559f0b1438f3df2fc9ef432ff1a8cb106777ced259c185ac8e094`**。194 个 ZIP 成员 CRC、193 个清单成员的完整 SHA/集合、4,173,750 个展开字节均核验通过。它包含两案全部固定输入、七源、参数、完整 Q/动作与实际事务输出、确认的 Runtime 工件，以及共享故障资格。新 operator H 原始控制回执另随本交付保存，不冒称它们位于该 194 成员包内。

归档远端位置及固定 version 见 [`PRIVATE_ARCHIVE_INDEX.json`](PRIVATE_ARCHIVE_INDEX.json)，完整回读见 [`FULL_ARCHIVE_READBACK.json`](review/FULL_ARCHIVE_READBACK.json) 和 [ROOT 独立完整回读](review/ROOT_FULL_ARCHIVE_READBACK.json)。公开仓库仅收源码、协议、有限结果、计数、身份、审阅和原 H 控制回执；私有参数体、Q/动作数组、轴载荷、session 全字和完整 MCP 参数内容保留在私包。Library 的既有容量拒绝仍保留，本批没有重复上传。

本交付完成了真实候选、已保存质量事实、HIA 原生字节输出和正式参数存储之间的闭环。两案 `production_NDU=false`、`eligible_for_adoption=false`、`production_adoption=false`；隔离研究槽位已经恢复完整父，生产文件未修改。
