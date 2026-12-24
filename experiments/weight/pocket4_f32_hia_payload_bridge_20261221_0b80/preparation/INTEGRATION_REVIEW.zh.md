# 实际 Pocket4 F32：HIA 输出进入正式参数事务的审阅包

## 当前状态与具体增量

本包仍是源码审阅稿，尚未派发 HIA import、verify、emit、evaluate，尚未加载新原生函数，尚未调用参数 patch 或 restore。已经完成的工作仅包括固定输入的原字恢复、源码与合同读取、33 个功能夹具的纯整数/struct 参考值生成，以及源码 AST 检查。生成器的实际成本在 `INPUT_GENERATOR_RECEIPT.json`；该生成动作不是原生 HIA 执行。

拟实现的增量是：**正式 live-v8 HIA 导出的函数实际返回的四字节，成为真实适配器正向和逆向 MCP 补丁的唯一 replacement 来源**。随后独立调用正式 Runtime restore，要求两种恢复均逐字等于原 9,988 字节适配器。文件快照、事务和 CAS 仍由既有 Rust Runtime 与受界 Python 控制器承担。不能把这个增量称为全 HIA 系统，也不能称为新的模型质量改进。

## 直接连接器与桌面正式 MCP 路线

当前工具表确实公开 `weight_artifact_patch`、`weight_artifact_restore` 与 `weight_linear_forward`。前两项的合同与本包选用的桌面正式 Runtime 原生工具一致：单 tensor、1 至 1,024 个精确 F32/F16/BF16 元素替换、完整源 SHA、精确旧字、独立候选工件与逆补丁；restore 必须恢复完整父 SHA。它们不依赖 resident model worker。

但直接连接器的 `path` 是控制器本机已准入 workspace 路径，参数没有 `host`。本轮只对已经存在并已核验的 desktop 路径做一次只读 `rea_inspect_model(summary, full)`：返回 `INVALID_ARGUMENT: unsafe or missing directory component`。`effective_config` 仅披露 live 控制器配置了一个 workspace root，未披露其位置，也未证明该桌面文件可访问。原回执完整保存在 `reference/LIVE_CONTROLLER_ROUTE_READ.json`。没有尝试其它猜测目录，没有改 roots 或配置。

因此本次准备使用已存在、精确 SHA 绑定的 desktop Runtime，经其正式 stdio MCP 入口执行相同七个工具。`weight_workers={}`，不启动或附着 Pocket4 resident 模型；不复用其它会话的 session_id。新 snapshot 由本次 stdio owner 在同一既有 policy 下创建和读取。直接 live 连接器对这个具体文件的事务路线目前未获得资格。

桌面 Runtime 为 `/home/REDACTED_OPERATOR/hia-release-closure-2382-runtime-rebuilt-59ae/target/debug/hepta-runtime`，63,676,760 字节，SHA `de1c731ef7999c0ea2e253f6f15318557fe3228cf0c0f84fe33eaa0d89128c92`。运行时在同一已完整读哈希的 fd 上经 `/proc/self/fd` 启动，实际 `tools/list` 必须与冻结的七个完整工具合同逐项相同。其构建 source commit 未被独立证明，协议明确 `source_commit_attested=false`，不将邻近 checkout 当成该二进制的完整构建证明。

已有配置为 `/tmp/wsp0b80-runtime-admission-20261221-v1/runtime-config.json`，322 字节，SHA `ecdcd136b0f37e1163053b467cac1ab67b46543f438dc9c0e7bfef5ed62147ac`。唯一已有 controller workspace root 是该目录；新研究子目录 `pocket4_hia_payload_v1` 位于其内。配置、根目录定义、已安装二进制和生产适配器均不改。

`weight_linear_forward` 是有界 Rust F32 单层顺序累加，不是任意图推理接口。本协议不用它，避免为纯事务资格加入新的模型计算。

## 真实输入和唯一修改

| 项目 | 完整字节身份 | 选中字 |
|---|---|---|
| 事务父：当前 child 适配器的隔离副本 | 9,988 B；`94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` | 文件偏移 9,984：`5107e93b` |
| 谱系父，仅用于提供已有目标 word | 9,572 B；`52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73` | 文件偏移 9,568：`f75d813a` |
| 预期隔离候选 | 9,988 B；`2e8d86f031e08ac0f4a12e134e01d289565909834942ac0dfdef2f5206af6312` | 仅选中字替换 |

两份输入的选中 tensor 都是 `model.scorer.3.B`、F32、shape `[1,1]`、flattened index 0。事务父的 header 为 464 字节，tensor 数据相对偏移 `[9512,9516)`；谱系父 header 为 312 字节，相对偏移 `[9248,9252)`。其它字节保留。最终恢复对象是 9,988 字节当前 child 副本，不是将整个文件换成 9,572 字节谱系父。

本轮输入已从实际 desktop 文件按固定版本完整读取并核 SHA；`ACTUAL_INPUT_RECOVERY_RAW.json` 保留原接口结果。此前同一 word 的正式机制实验及其拒绝记录来自 `TrillionniumFoundation/hepta-runtime@7771c16975141de0769036582182255dce990163/experiments/weight/pocket4_real_adapter_roundtrip_20261221_0b80`。不将 E6 的质量回执重标成 Pocket4 的证据。

## HIA 原生部分与 ABI

固定程序 `wsp_f32_word_payload_v1` 使用已公布 `hepta.hia.program.v8`，一个函数、一个 block、21 个操作、三个 `u32` 参数和一个 `u64` 返回。没有 borrowed buffer，没有浮点运算、乘法、移位或外部调用。

输入依次为 expected、observed、replacement 的原始 F32 位模式。它计算三个拒绝位：旧字不匹配为 1，observed 指数字段全 1 为 2，replacement 指数字段全 1 为 4。全部通过时返回 replacement 的零扩展整数；否则返回 `2^32 + flags`。所有返回值都小于 `2^53`，JSON 整数传输精确。有限 subnormal 和两种 signed zero 均允许并保持原字；所有 NaN/Inf 拒绝。Python 仅将已实际返回寄存器值序列化为四个 little-endian 字节，不另行计算、选择或舍入补丁值。

固定 33 个夹具包含两个真实正/逆输入、十个有限边界、八个旧字非有限、八个新字非有限、五个组合错误；覆盖拒绝位 1 至 7。参考值由 `struct.unpack('<f')` 与 `math.isfinite` 独立生成。资格事件计划 baseline/candidate 同一个原生工件各跑 33 次，共 66 native 和 66 VM；事务事件另计两次实际 native 调用。功能通过不代表科学接纳。

第一阶段必须经正式 HIA artifact → context → candidate → core verify → canonical shared emit → native verify → evaluate，并完整回收 Core/object/ELF、两份 proof、build、measurements 和 cost。沿用固定 published profiles 与原五个验证义务、原 solver 60 秒合同；不以已通过的其它 13-query 分区实验替代这里的证明。任何 unsupported、UNKNOWN 或反例终止本轴，不换源码、key 或预算追通过。此前 describe-manifest UNKNOWN 单独保留。

第二阶段只有在上述完整原字绑定成立，且根审阅明确授权本次 operator 调用后，才通过同一 SHA 核验的 ELF fd 进行两次同步加载/调用。Linux x86-64、little-endian、SysV LP64，`ctypes.c_uint32 × 3 → ctypes.c_uint64`。proof、context 或序列化数学回执都不授予加载权限；授权来源是这一精确隔离事件的审阅许可，`qualification.py` 仍检查回执中 `execution_authority_granted=false`。

## 正常事务顺序与失败行为

1. 冻结源、实际 Runtime、配置、两个真实适配器及旧拒绝记录全部核 pin；建立 generation 0 的完整父副本。
2. 正式 inspect/read 两个选中字，创建 owner-bound immutable snapshot，query 并完整读回 9,988 字节。
3. HIA 正向实际返回四字节，唯一用于 `weight_artifact_patch`；候选完整文件必须等于预期固定候选。
4. 正式 inspect/read 候选、再次完整读取旧 snapshot，要求旧快照未变。
5. generation 仍为 0 时执行 HIA 逆调用；其实际输出唯一用于第二次正式 patch。逆工件完整 9,988 字节必须与父相同。
6. 主机隔离槽位通过完整 HEAD 与参数字节 CAS 从 generation 0 到 1。写入 parent/candidate/epoch/Core/ELF/实际返回与既有质量拒绝的绑定。
7. 对正向工件调用正式 `weight_artifact_restore`。它的完整结果必须等于 HIA 逆 patch 结果和原父，再 CAS 到 generation 2。

正常工具计数为 inspect 3、read 3、session open 1、query 1、session read 2、patch 2、restore 1，合计 13 个 tool attempts；另有 initialize 与 tools/list 两个请求和一次 initialized notification。源记录实际计数，异常路径不伪造正常计数。

任何回答丢失或超时只保存原请求和 UNKNOWN，不重派。已确认的正向工件可在未尝试 restore 且总调用仍不超过 13 时做一次正式恢复。若隔离 HEAD 已到 generation 1 且其它恢复失败，可将明确已保存且未修改的 generation 0 副本选为新 generation 2；这种主机恢复仍判整个事件失败，不冒充正式 restore 成功。外部终止、I/O 或资源错误可能阻止 finally，因此最终 PASS 必须同时有 durable exit 0、原始完整收据、post-fsync/post-flush 资源门和最终父全字恢复。

## 资源与成本口径

桥接父 Python 和唯一 MCP 子进程各 CPU soft/hard 10/12 秒、AS 768 MiB；H 事件单 CPU、MemoryMax 1.5 GiB、nice 15、75 秒外层上限，Python guard 60 秒。成功终态的累计 SELF + 已退出 CHILDREN CPU 必须不超过 24 秒；这是完成事件验收，不是跨后代的单个硬 RLIMIT。

Python 输出逐写预留总 4 MiB、每文件 2 MiB；MCP stdout 总 2 MiB、单行 1 MiB、stderr 64 KiB、单请求 16 KiB、每次等待 5 秒。终末确认的 Python 输出加三组 Runtime artifact/manifest 不超过 8 MiB。共享 private snapshot 与 audit 存储开销明确不计入这项和；不能据此宣称整个 Runtime 状态目录存在 8 MiB 的硬总帽。完整 HIA 功能资格与原始准备、读取、工具调用和失败成本单独保存，外部 NDU 定价仍未知。

## 接纳边界与既有阻断

实际候选复用原机制拒绝理由 `MECHANISM_ONLY_NO_SCIENTIFIC_QUALIFICATION` 和 `NDU_PRICING_UNAVAILABLE`，`quality_qualified=false`、`production_eligible=false`。没有新增 Actor、DP、拟合、单层 forward 或生产激活。原生有限性/位匹配资格和完整回滚成功不能推导模型能力提升。

当前桌面原生工具只覆盖 F32/F16/BF16。READ49/196 F64 的已审源码和旧成功资格保留，但缺失其精确 Runtime binary，三次 ROG build 的 OOM/取消与清理记录均不重写。本事件不能填上那个 F64 缺口；X230 仍只有最小依赖清单，不新编译。旧 fee-v3 UNKNOWN、risk-bound 和 odd 111-case native/VM 未闭合范围也保持。

## 审阅入口与最终封存

先读 `PROTOCOL_DRAFT.json` 与 `HIA_QUALIFICATION_PROTOCOL_DRAFT.json`；运行源为 `launch.py`、`common.py`、`mcp_bounded.py`、`native_stage.py`、`qualification.py`、`run_bridge.py`。准备工具为 `build_inputs.py`、`prepare_requests.py`、`freeze_bridge.py`；它们不直接派发 HIA 或 MCP。

`freeze_bridge.py` 只在显式审阅调用、实际资格文件全部存在并通过纯文件绑定后，生成不可覆盖的 `PROTOCOL.json`。它仅补十个实际资格输入及 hashes、Core/ELF identity、资格绑定和最终授权状态。算法、预算、真实 checkpoint、工具合同、根、运行时二进制发生任何变化都必须另外审阅。

原先草案字节留在 `pre_review_source_v1/`；`PRE_REVIEW_TO_SOURCE_REVIEW.diff` 记录新增协议 Core 绑定、实际 JSON-RPC 计数与 direct-live 路线拒绝。当前没有一个正式科学或参数事务 key 被使用。
