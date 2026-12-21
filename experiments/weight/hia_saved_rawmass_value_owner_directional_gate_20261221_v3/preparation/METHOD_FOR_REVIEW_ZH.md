# 已编译 typed owner 的单次五补丁功能资格

## 已完成与本次新增

V5 唯一修正构建已完成：desktop job `1a29782fced-d253-2c5b`，Cargo 离线 `--lib --no-run` 一次，真实 test ELF 214,954,256 B，SHA `ded84345c6a67b979cf9ac4ea3e0aea6c06c3b3d047228d3e86f664038362955`。本请求直接执行该原 ELF 的一个显式 ignored test；不调用 Cargo，不新增源编译，不重跑原 24 图、原 46686、Actor、DP、量化或训练。本冻结时新测试和五次原生补丁均尚未执行。

测试精确名为 `mcp::weight_artifact::f64_gzip::tests::real24_value_owner_native_functional_gate_once`。参数使用 `--exact --ignored --nocapture --test-threads=1`。当前 Rust test 是 35419 B 源（SHA `a8cf877699b22bf9668c5b21a27ebe84e4dbd7f893fec685b4bb2ede42154f9b`）中的 24201 B append，属于 V5 的 723 文件构建闭包；本准备不改变 Rust 源或该 ELF。

本版是新 Python 封套和只读原件复核器。它们只做有界输入恢复、单子进程监督、保存原件与完整输出验收，不提供另一套权重编辑实现。原五次调用由已审 Rust test、typed owner、原 HIA `q147_f64_bridge.so` 完成。没有独立 head forward 调用。

## 原失败与本次修复的边界

原 V2 功能请求已实际失败，并保留完整原件：一 forward、一 inverse 共两次 HIA 调用，完整 R3 已恢复。旧 consumer 无条件要求 `negative_numerators=0`，因而把实际 upper 图的正确负残差误拒；它未完成 known-loss value consumer，不把这两次调用追写成价值分支成功。本次 consumer 区分 lower 的 `T(L)-L>=0` 与 upper 的 `T(U)-U<=0`，保留计数全覆盖、checked u64 求和、方向、零拒绝与 first-refused 哨兵检查。

修复后的第一次 V4 构建因新增测试调用了不存在的 Rust 模块路径而失败，未启动测试或 HIA。V5 只将该测试调用改为实际同级模块 `super::rawmass_value`，production consumer 字节及十二源 implementation 不变。V5 构建实际已通过；V2 的两次 patch 和 V4 构建失败均原样计入历史。新请求是独立 root、独立 key、独立 owner，绝不是覆盖失败状态重发旧请求。

新增 key 为 `wsp601614-real24-value-owner-directional-native-test-20261221-v1`。若本次五次 patch 全部通过，累计真实 patch 为旧 2 + 新 5 = 7；若中止，仅按实际 intent/return 和原始终态报告，不用计划数填完成数。

## 22 项纯元数据方向检查

同一个已编译 Rust test 在任何新 patch 前，调用 production `check_residual_counts` 的固定 22 项纯元数据用例：lower 正数、upper 负数、两方向全零及符号与零混合应接受；反向符号、正负混合、不完整或过量计数、u64 求和溢出、方向不匹配或未知、负整数/字符串/浮点/null 类型、非哨兵 first-refused、非零拒绝数、缺少计数字段应拒绝。恰 6 接受、16 拒绝。

这 22 项只是保存元数据 predicate 的功能检查，不是新图、reference、Bellman 行、模型或 DP 调用。完整输入与实际返回保存为 `00_DIRECTIONAL_COUNT_GATE.json`。独立 Python 复核器核该文件全 SHA、精确顺序与 JSON 类型、22 个 actual_accept/error，并核 Rust RESULT 记录的 SHA 与计数；不会把 `3.0` 或 `true` 当整数 3。随后仍完整核原来的十个 owner case 和五个真实 native 回执。

准备阶段已直接读取原 24 项 CALL_RESULTS 的完整保存 JSON（51112 B，SHA `fc2d6d5639951baea36a44844735cc4f7b15064b8b99c73ec81efeb21f8e9050`），确认实际 lower/upper 方向、所有非负 u64 计数、合计12968行、upper 正数0/lower负数0、零拒绝与最大 u64 哨兵；这是一项保存元数据核对，没有重新运行原生图或求值。

## 固定输入与新 owner

输入恰为 27 件、2,194,675 B：R3 与 fcfc 两份完整 gzip、对应完整 196 个 F64 参数字、原 42664 B HIA 补丁 ELF、原 688 B profile，以及已编译 consumer 固定的 21 件保存价值证据。27 件单独保持原 SHA；唯一输入 ZIP 使用原字存储，大小在冻结协议中实测，展开总量不能依赖压缩率。

模型从原已完成单轮 endpoint 私包恢复；其 114 份原 manifest 内容已逐字核验。R3 head 由保存 `SHARED_PARAMETERS` 的 q0 字节和 B49 字节拼接；fcfc head 由原保存的 lifted Q147 字节和同 B49 拼接。拼接无 F64 解码、计算或量化，得到两个已知完整 head SHA。Rust 在实际执行前独立解析完整模型，要求同样 196 字和完整非 Q 原始字段一致。

固定 V5 research root `/home/qian-qi/.local/state/hepta-research/wsp601614-real24-value-owner-test-path-fix-20261221-v1` 下新建 `functional_run_v1`，输入在其 `inputs` 内，三个 owner 的状态和产物在 `artifacts` 内。旧八源 owner 不被接管；使用当前十二源 implementation `9573c412241ad341b166d24a754659de182bcd1bbcbedba56a6bd9a10309e27a`。每个真实 forward 的 source generation 为 0，发布为 1；inverse source generation 为 1，恢复 artifact 发布为 2。恢复原字，不把代际倒退或生产指针回滚写进结果。

独立 `PATCH_PROTOCOL_BOUND.json` 先冻结两个模型、head、问题和五次补丁预算，其 SHA 写入 fixture。完整执行协议再绑定 fixture、两个 Python 源、所有输入与原构建结果；没有把 contract 与其包含的 SHA 做循环自引用。

## 固定调用矩阵

| 分支 | 新 forward | 新 inverse | 其他检查 |
|---|---:|---:|---|
| 完整六负根证据 | 1 | 1 | 确实完成 value consumer，明确原 23 旧、4 新结构失败 |
| 同完成请求对账与改变绑定 | 0 | 0 | 完成结果原字复用；不同完整参数拒绝 |
| owner、发布 generation、非 forward 代际 | 0 | 0 | 消费者/入口身份拒绝 |
| 原 roots 证据明确缺失 | 1 | 1 | UNKNOWN 与已证明亏损分开，仍恢复原 R3 |
| 真实候选后合成 inverse.intent | 1 | 0 | 真实 value gate 完成；无 returned 的 inverse 拒绝重放；再对账仍拒绝 |
| 调用者 `passed` 字段 | 0 | 0 | typed 参数拒绝 |

合计五次真实 HIA patch：三 forward、二 inverse。完整日志应为六份 native.intent、五份 native.returned；第六份是显式合成前缀，不是实际 crash，也不是第六次调用。保存十个功能 case。四份正常返回的实际本次调用数应为 `[2,0,2,1]`。只读复核器重新枚举真实 journal、验证每份 request digest、source/target 196 字、full-u64 返回、只读缓冲/canary 与完整 `output_hex`，不只信 Rust 中的 `calls +=` 常量。

known-loss 分支必须完成同 owner/模型/代际绑定的保存价值消费，返回六严格亏损；不会先执行原 46686 并把该结构拒绝冒称价值触发。旧 46686 的失败索引仍原样保留。UNKNOWN 分支不得被写成新证明了价值亏损。两次真正 inverse 后，完整 162023 B R3 gzip 和完整 head 都逐字核对；失败 fcfc artifact 继续保留。

## 一次性封套与实际成本

原平台为 Linux x86_64、little endian、64-bit 指针、Python3.12；冻结真实 Python、libc、loader 文件，以及原构建协议、结果、唯一 test ELF。先核全部来源，再导入已经核 SHA 的只读复核器。输入 ZIP 在新 run 目录逐件 create-only 展开，核 27 件名字、完整长度/SHA 和 2 MiB 单件界。运行前再次核完整 fixture、输入及原件；结束后核相同 inode 元数据和完整字节。

只启动一个测试子进程，精确 argv 与 clean environment 入协议。子进程 CPU 30/31 s、AS 1 GiB、单文件 1 MiB、FD256、affinity {0,1}；新 session 与 parent-death SIGKILL。父进程在同原 h systemd 封套内，CPUQuota 100%、MemoryMax1GiB、nice10、outer100s。子进程 wall60s；父 driver alarm90s 覆盖预检、测试和后检。cgroup CPU40s 是实际成功门与运行中采样停止门，不称内核精确总 CPU 硬限额。所有超限/异常保留原前缀，不能自动换 key 或重跑原生。

只记录 wait4 的实际子进程 CPU/RSS，并分别保存 driver CPU、cgroup 前/后/收集后完整 CPU 和 memory.peak。每流最多1MiB；截断、未 EOF、非零退出均拒绝。除了两根原 h job launcher/driver，若有新的 cgroup process 残留，成功门拒绝。出现已写 intent 而没有 return 只能按同身份只读对账，不能把 intent 数当实际完成数。

父 Python 即使在 Popen 返回后写 TEST_STARTED/打开日志失败，也终止其已知子进程组并 wait4，保留未知调用前缀，不遗留无监督测试。元数据前置失败可仅有原 h job 终态。driver alarm 在 finally 中取消后，收集由原 outer100s 继续约束；另核实际完整 wall<=90s，不把它称为 alarm 覆盖收集的硬墙。

## 输出和保全

Rust 产物最多510文件、14MiB，每件最多1MiB。父元数据最多262144 B 每件，每流1MiB；完整 snapshot 原字总量不超过20MiB、ZIP<=24MiB，均不依赖压缩。含原完整候选/恢复模型、head、native 请求/回执、validation gate/outcome、十 case、合成 UNKNOWN 标记和失败记录。ZIP 使用原字存储，全成员实际读回核 SHA。

`LAUNCH_RESULT` 表示功能与监督结果；`COMPLETION` 另要求 archive 完整和收集后的资源门。失败时一个完整 snapshot 不代表测试通过。若部分文件损坏或超界，保留原 remote 文件与错误，不把未收全前缀称完整证据。新的科学调用不会为了补收集而重放。

这一次是 typed owner 的本地 Rust 事务功能资格，不经过 MCP transport；`MCP_transport_exercised=false`、`actual_crash_recovery_claimed=false` 和 `production_eligible=false` 恒定。当前 live HIA discovery 不可验证；研究 F64 ELF、本地 owner 测试与当前已安装 Agent/MCP profile 分开。即便五次补丁及完整恢复全部成功，也不增加 fcfc 的模型能力、NDU 或生产资格。

## 完整来源与实际历史成本

输入 ZIP 与 patch contract 继续引用原 V2 路径和原 SHA；新 fixture 将全部27件展开位置映射到 V5 research root。准备已经把完整 ZIP 的27件原字与新协议逐件核对，所有模型、HIA ELF和21件价值证据不变。没有重新选择候选、修改旧24图结果或删除原46686失败。

V2 功能失败的实际 cgroup CPU 为5.545821s，child CPU4.324517s；V4 构建失败 cgroup CPU77.919016s，Cargo CPU70.577693s；V5 成功构建 cgroup CPU224.541656s，Cargo CPU214.357678s，memory peak5653475328B。这些成本不混入未来五次patch的实测成本，也不删去失败成本。V5 完整小证据包已 Library 保全 `libfile_fde3_f-76bfd542e8f0819193328f006f92b198_8da960a3c0b48191a74898256d846263`；完整214954256B ELF目前原 remote 文件保留并已全SHA核对，尚未称已经上传 Library。

READY 中 execution=0 是冻结时事实；后续准入和实际完成记录单独保存，不修改本冻结准备来伪造先验资格。当前 live MCP F64 入口仍未验证，本请求也没有 MCP transport 调用。
