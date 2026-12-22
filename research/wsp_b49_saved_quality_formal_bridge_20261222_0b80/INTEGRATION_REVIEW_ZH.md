# B49 保存输出质量绑定与正式 F64 事务：源码审阅稿

本包准备两次独立、顺序执行的研究槽位事务，先行一次极小故障资格。均未执行。复用已经完成 READ49 正式桥接的固定 X230 Runtime 和固定 HIA 库；没有新编译、安装、生产模型/配置/服务修改。

## 参数、原证据与范围

BODY196 是 `W2[4,48]` 后接 `b2[4]`，共 1,568 B。仅改变索引 `144..191,195`，其余 147 字逐字保护。新 safetensors 视图使用同一不变头部，当前参数身份放在外部协议/收据，不声称新视图与原科学文件的完整 SHA 相同。

| 角色 | BODY196 SHA-256 | 原事件 |
|---|---|---|
| 父 | `f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033` | 原 prepare |
| original_qp | `7a4919bc25811c1a33f0a2ed8921c2c67c968a83177937a0ed5aba3cf8da8e82` | `1a29e8e91f9-d253-b7bd` |
| exact_repair | `471acc6fb29e3d36f0093cf8c4bdd5bb20f3a8ee271730df63918283448f9f33` | `1a29ebdb782-d253-bbe7` |

每次质量检查绑定既存 1,236 行完整父/候选 Q6、动作、支持轴、逐行实际执行记录，以及各自原 H 启动、durable 终态、完整日志、原协议、阶段 RESULT/seal。该支持来自原 177 个已曝光世界的固定过滤教师自身正概率路径。没有 H48、CSR、世界原数据、active23 或新前向/LP/DP/PMF。

元数据准备只对三个参数体共 4,704 B 做哈希/视图拼接，没有解码浮点数或打开 Q/动作/axis 数组。两份 case 各列 30 个已有输入，约 1.1 MiB；先行资格成功后还须填入四份真实原件，新增总量预留 64 KiB。

## 质量由保存事实机械产生

`saved_quality.py` 核原 H 请求/协议/全日志/top RESULT/阶段 seal 来源链，再交叉绑定 prepare 的父体、支持轴、父 Q，solve/repair 候选体与 actual 的完整 Q/动作/逐行记录。正式 MCP 读回候选 payload 必须与已评价参数逐字相等。

宿主按保存 Q6 有限 F64 字的整数序键，重做全部 1,236 父动作和 1,236 候选动作的 first-legal/严格 `>` argmax。±0 仅在比较中作为相同实数零；原字身份仍独立核验。每行检查 source/teacher/mask/action，固定 Q0..3 逐字相等。所有 196 参数有限，147 保护字不变；49 项实际 F64 差的精确 Fraction 平方和不得超过原半径平方 `7473634191514381335401/18889465931478580854784`。

`fixed_teacher_realized` 由这些条件计算，原 summary 的不匹配计数及 accepted 仅在计算后核对，不能产生质量布尔。旧两候选曾分别有 1/0 个教师不匹配，保留原事实。本次不是新 1,977 行 LP 检验，也不推导新收益。两个 case 始终 `eligible_for_adoption=false`、`production_NDU=false`；教师匹配仅涉及已固定 own law 和原支持，不推广到独立 law/未见世界/生产采用。

## HIA、MCP 与宿主职责

| 层 | 本次真实职责 | 边界 |
|---|---|---|
| 固定 HIA v9 库 | 原/预期全字 CAS、有限性/索引验证、49 字 forward/inverse | 不解析科学 JSON，不推导风险或质量 |
| 正式 Rust MCP | F64 inspect/read/session、两个 tensor patch、两个官方 restore | 不解释客户端质量 schema/NDU |
| Python | 来源绑定、保存动作/精确球/保护核验、epoch/generation/HEAD | 不等于全事务 HIA，也不保证任意系统崩溃恢复 |

库为 21,920 B，SHA `a7304ec0a2795dba0f7fec25412c0137d780cb789624a301cbcbddafdb8aa4ef`，Core `e69999069185039f0af756aaa653e366a9321638bf5d7fbc6e853f88adcac0b9`，入口 `wsp_f64_words_stage_v1`，独立 v9 borrowed-byte ABI。复用不等于 live v8 已可导出 v9。新的原生加载仍须精确协议授权。

Runtime 为已成功执行旧 READ49 的 opt0 二进制，61,627,936 B，SHA `1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52`；新只读 file_info 已保存。协议中 runtime_build 的零先前执行计数是构建当时历史字段，不是当前计数。

使用原 `/home/qian/HeptaWspRead49F64Bridge0b80V1/runtime-config.json` 和原 state；不增加 admitted root，`weight_workers={}` 不变。两个新 case 均在既有 root 内独立目录。

## 每次调用和代际

先核全部源/输入/故障资格原件/配置/二进制，再创建研究槽位及独立父 snapshot。原生 forward 的真实输出是 MCP replacement 唯一来源；先改 W2 的 48 字，再改 b2 的 1 字，读取完整候选并核父 session 未变。

原生 inverse 从实际 MCP payload 构造，在 generation 0 时先完成。完整返回父体后才切 generation 1 并判断保存质量。两种质量结果均走官方 restore（b2 后 W2），全字比较官方父、native inverse 与原父，随后 generation 2。

每 case 固定 2 native、14 tools、16 有回应 RPC、另 1 initialized 通知。工具：inspect2/read4/session-open1/query1/session-read2/patch2/restore2。第一 case 机制失败或 UNKNOWN 则不自动派发第二个；预期质量拒绝且完整恢复可构成机制通过。

失败只对本次已有确认收据的不可变工件，在原 14 tools 内尝试逆序恢复；UNKNOWN 不重派。紧急宿主恢复将机制标失败，不能替代官方 restore 成功。

## HEAD 修复和唯一小资格

初稿窗口：HEAD replace 已成功，但 fsync/readback 抛错，内存仍旧 generation0。现实际事务使用 `slot_state.py`：写前登记允许 HEAD，恢复首先读磁盘真实 HEAD 及其工件，最终也按真实 HEAD 指向的文件核全父。未知 HEAD 或损坏/部分 recovery artifact 记 unresolved，不用旧内存指针替代。

`qualify_slot_once.py` 只用固定 ASCII toy bytes，运行同一 common/slot 源。唯一注入在真实 replace 后、目录 fsync 前；确认磁盘 generation1，再显式将内存设回 generation0；调用同一恢复入口并要求 generation2 与完整父相等。0 HIA/MCP/模型/科学数组。common 仅允许两个 case 根和精确第三个资格根；真实 launch 仍只接受两个 case 根，没有伪造 `__file__`。

四份资格原件必须源 pin 相同、durable0、全日志、postflush CPU/wall 门通过；实际事务只核原件，不重跑资格。保证限单写者独立研究槽位的可捕获异常；不声称任意并发、SIGKILL、断电均可恢复。

## 资源和剩余冻结步骤

真实 case 复用原资源：1CPU/H75s/MemoryMax1.5GiB/nice15；Python/runtime AS768MiB、NOFILE512、CPU soft/hard10/25s、FSIZE2/64MiB。parser 自设25s/64MiB，Runtime 守卫不改。RPC5s，Python alarm60s，Writer 写前累计4MiB/单文件2MiB。

终末24s是self与已回收子进程 CPU 验收门，不是跨进程硬总帽。8MiB字节验收只计 Python 与确认的 Runtime 工件，不含不可枚举的私有 snapshot/audit 元数据；原store quota不变。子 `ru_maxrss` 不是同时峰值总和。once claim/锁文件在Writer根外单列。

资格独立限1CPU、CPU2/3s、AS128MiB、H256MiB/8s、alarm5s、NOFILE32、FSIZE64KiB；Writer写前32KiB，65B once claim/H stdout另列。必须同时具备durable0、完整日志、fixture通过和postflush门。

当前两个 case 协议授权 false，资格四原件显式空缺。先审阅并冻结唯一小资格，完整原字回收后机械填四件/hash再审实际冻结。输入运输均create-only/全SHA/原upload身份恢复。首次本地缺文件准备错误与两份1,568B原参数回收记录保留，未重新计算。
