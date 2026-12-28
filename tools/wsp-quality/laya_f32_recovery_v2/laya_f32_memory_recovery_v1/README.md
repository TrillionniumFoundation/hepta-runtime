# Laya F32 原生参数事务：证据恢复批

本组件在隔离内存中，以真实的 Laya 六 tensor 适配器为前像，完成 HIA 原生正写和逆写，并实际执行 7,379 个固定资格调用。135 次成功、7,244 次按契约拒绝、零意外状态；全部相邻 canary 和只读输入保持不变。没有调用模型前向、训练、GPU、留出世界或模型质量门。

## 旧证据丢失与本批身份

先前本地批次确实执行过 7,379 个调用并完成本地归档，但临时执行器重置前，原始观察和私包没有上传到持久位置。旧 F32 生成器、原生库、逐次观察、持久事务 journals 的完整原始字节现不可用。保留的旧执行摘要与旧 SHA 只能说明此前观察到的完成记录，不能替代丢失的原始文件。

本批从仍持久保存的真实输入、已发布的两遍事务源码和固定 F32/ACT 契约重建实现，重新冻结源码并执行。它不是把推测的观察写回旧文件，也不冒用旧哈希。RECOVERY_LOSS.public.json 分别保留旧批次摘要、遗失范围、重构来源与新增成本口径。原生 loader 与旧 loader 字节相同；生成器、Core、构建产物和资格脚本均以本批的新身份为准。

| 工件 | 本批身份 |
| --- | --- |
| 提交 Core，13 blocks / 68 operations | 13551 B，1860185a0e5cfc01f7a4c06d9b2265d1688f222b2acc67a83d594b2ebca2c1f5 |
| 规范 Core | 13550 B，81a3ced2f589baa95e5724edce2065954a9a01a3798831fed26acddafaead3ec |
| 最终 ELF | 17832 B，e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c |
| Object | e8fe2ab288b809e70cfa3f68f9568abb582359399f8d67d0a64ad633cf10ac2a |
| 实际资格结果 | 8f46e2c0f60337d6147fa224ddb065490f46ababee95854a669456a2b6e44984 |
| 完整 7379 次观察 | 5560511 B，7bd69b9b320f50a12ebef462126b76ef2116c8de4e4290dbee1948bb896fed9e |

旧 ELF 是 17768 B / dc9b46889d0bc5fe6e839a2100496c98e8015f7de57b34eb34663a1c5a1cbb1e。它和本批 ELF 不应互换。本批在原 pinned upstream direct emitter 上重建，并使用实际记录的 GNU ld 2.42；不声称与旧本地链接产物逐字相同。

## 真实输入和目标

当前六 tensor 适配器为 9988 B，SHA256 为 94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0。诊断目标同为 9988 B，SHA256 为 9df4e4f18d21c76fc0c661e20e7970733a41e1ee86be34ef83ec48882fbdb3e2。

目标的四个 scorer tensor 来自已观察到的历史父适配器，两个 ACT tensor 保持当前值。历史父工件只有四个 scorer tensor（9572 B / 52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73）；没有观察到完整历史父 ACT。诊断目标因此不是完整历史父模型，逆写恢复的是当前六 tensor 前像。

| 区域 | 文件字节范围，右端不含 | 处理 |
| --- | --- | --- |
| 原 safetensors header | [0, 472) | 不写 |
| 当前 ACT A/B，66 个 F32 词 | [472, 736) | replacement 必须等于 expected；不写 |
| 四个 scorer tensor，2313 个 F32 词 | [736, 9988) | 全部校验成功后才写 |

Payload 为 9516 B / 2379 个 F32 词。实际目标改变 2214 个词、7882 个字节；66 个 ACT 词逐字保持。逐词身份、tensor 坐标和来源清单 SHA256 为 a3feaa7df716698ef1cc50a52fb9856db7aa3a961f77b59bc8a4df17c6a28741。

## HIA 契约与 ABI

导出符号为 wsp_f32_laya2379_transaction。调用使用六个 u64 ABI 参数：artifact 指针和长度、expected 指针和长度、replacement 指针和长度。所需长度为 [9988, 9516, 9516]。返回 u64 的高 32 位为借用字节 ABI 状态，低 32 位为 Core 状态。

Core 状态 0 为成功，1 为长度错误，2 为 expected-old 字节不匹配，3 为 expected 或 replacement 含非有限 F32，4 为 ACT 保护区 replacement 不同。ABI 非零状态分别覆盖 extent、null、地址加法溢出和 mutable alias；两个只读输入可以互相别名。

第一遍逐字检查二进制有限性，逐字节检查全部 expected-old 和 ACT 保护约束。F32 指数位全部为 1 时拒绝，因此 NaN 和正负无穷都会拒绝；有限值包含正负零和 subnormal。没有 F32↔F64 或十进制数值转换。全部验证完成后，唯一 store 路径从 payload offset 264 开始；第二遍只写 scorer 区域。逆写交换 expected 和 replacement，使用同一原生入口。

固定边界使校验 offset 为 0..9515，F32 指数位读取不超过 9515，artifact 访问不超过 9987。范围推导依赖传入缓冲区真实存活且长度诚实、同步调用期间没有并发修改、mutable 区域独占。数值指针守卫不证明指针存活性。两遍校验保证正常返回的校验拒绝路径不写数据；它不构成进程中断或任意硬件故障下的内存原子性证明。

## 实际资格

固定总数为 7379：真实正写/同一存活 allocation 逆写 2 次；逐 2379 词 expected mismatch、replacement NaN、current+expected NaN 共 7137 次；66 个 ACT 有限变更拒绝；11 个跨 tensor 边界坐标 × 6 种有限字形 × 正逆写共 132 次；20 个正负 infinity/signaling NaN 边界；13 个长度失败；8 个 null、wrap、mutable alias；1 个 readonly alias 成功。

每个参数 allocation 的两侧各有 32 B canary，三块缓冲区共六个 guard 区。资格检查完整输出字节、实际状态、全部 guard 和只读输入，记录每次调用的六个真实 ABI 参数字。ACT 坐标的有限成功控制在调用前将前像、expected、replacement 设置为同一个测试词，并不允许 native 修改 ACT。

实际 7379 次均符合预期。原前像正写后完整等于诊断目标，逆写后全部 9988 B 恢复。原始观察保留在私包；公开源码、协议和结果可复查资格构造。

## 构建、成本和边界

构建固定 upstream commit 321daf28ef230a532f0f382469a9f6fc4f4fa249，21 个编译器源码文件共 386712 B，全部按 COMPILER_SOURCE_PINS.json 校验。Direct emitter implementation 为 929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe。Core admission、native emission、实际字节 ABI 和真实执行分别留证。机器码直接由 HIA emitter 生成；没有 C、Rust、LLVM 或外部 assembler fallback，GNU ld 仅链接已生成的 object。

本批完整构建子进程及其等待的 linker CPU 为 0.272174 秒，wall 为 0.314978965 秒。完整资格子进程（含 import、输入核验）CPU 为 0.69228 秒、wall 为 0.714774137 秒。资格函数内部 CPU 0.648426851 秒是其子集，不能另加。此前丢失批次观察到的完整资格 CPU 1.856666 秒单独保留，不作为本批成本或速度对照。

本组件没有对循环/借用内存进行完整 Core→最终 ISA refinement，有限测试不能替代通用证明。它不解析任意 safetensors header、不提供持久文件事务、不授予模型质量或部署权限，也没有注册新 MCP 工具或更改运行服务。配套的 laya_f32_durable_recovery_v1 把此内存入口接入已冻结的宿主持久恢复层；锁、fsync、journal 和 snapshot 仍属于宿主。

复现时先取得私有输入和固定编译器源码，运行 generate.py 和 build.py，明确指定 compiler root、输出目录和 linker；随后运行 run_with_cost.py，指定实际新 ELF 的 SHA256、fixtures、全新 out 与 receipt 路径。重建应检查新 ELF 身份，不应把旧 ELF 哈希硬塞给新产物。构建脚本记录 linker 及其输出，失败不会转为 fallback。

## 未计量成本

COST_COVERAGE.public.json 区分完整子进程成本与未计量项目。Agent 推理、MCP/provider 与网络、源生成/复制、Library 物化、归档读回和外层 wrapper 的 CPU/能耗没有完整计量，不能视为零。上述资格成本不是端到端总成本，也不构成全局 NDU 收益证明。本次文档和持久性索引更新没有新增原生、模型或世界调用。
