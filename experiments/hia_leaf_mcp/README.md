# HIA 叶函数计划的本地只读 MCP

使用官方 Python MCP SDK 1.29.0，已在真实 stdio 子进程里走通工具发现、故意引入错误、诊断、选择合法编辑、按 ELF 字节定位和跨进程冷复验。服务只处理内联文本、受检查的收据和编辑。没有文件读写工具、任意路径、命令、原始对象、执行、发布或部署参数。

这是基于 Runtime d63f2221431a2dbe30f6c3b773888b77cee99ae4 的独立开发实验。未启动 HTTP、SSH 或生产服务，未变更 Runtime 默认工具。Hepta 绑定到 **0785eef9cebb818efdf88cfb31617acaeb839466**，与本次 M3 源配对一致。

## 可选的 x86-64 与 AArch64 共同契约

启动参数增加 --evidence 后，同一个 stdio 服务会发现另外三个工具，合计九个。省略该参数时仍为原有六个工具，原始工具列表哈希和三组回归结果均保持一致。没有将额外工具注册到生产服务。

此处有两份独立的 Hepta 输入。

- H 仍为 **0785eef9cebb818efdf88cfb31617acaeb839466** 的干净 Git 检出，使用原有完整的 4,611 项身份核对。
- E 是 **d65451fc5a91bff9068fcbd277b1f3c238c65cb3** 中 experiments/hia_context_evidence 目录的规范绝对路径，直接包含 v5-leaf-contract、v5-arm-leaf 和 v5-leaf-plan。亦可用只提供 contracts.lock.json 中 32 个文件、保持相对目录不变的受保护副本。本次按提交中的 Git blob 逐一确认了这 32 项的 SHA-256。运行时 E 无需 Git 元数据，其他实验目录和草稿不参与判断。

扩展模式额外依赖 Linux x86-64 的 libLLVM.so.19.1 版本 19.1.7。实际共享库、桥接代码、输入模块和样本均锁定 SHA-256。LLVM 用于静态反汇编。使用启动示例前，请先准备下文列出的 H、Z、CV，确保本目录的 SHA256SUMS 通过。

~~~sh
python3 -I -S -B server.py "$H" "$Z" "$CV" --evidence "$E"
~~~

| 新工具 | 输入 | 结果 |
| --- | --- | --- |
| hia_leaf_contract_profile | 空对象或 example | 取值 clock_domain、clock、clock_short、weighted。返回已验收样例、闭合表达式类型、两个架构的约束、证明及 next_call |
| hia_leaf_contract_check | source、contract、x86_64、aarch64 四个字符串 | 回验同一 Core、两份完整计划及七项跨架构关系。返回六个目标的对象摘要、用量、允许上限和证明摘要 |
| hia_leaf_contract_choices | source、contract、candidates | 每个候选只含 x86_64 和 aarch64。最多四组。固定同一原文和契约核验全部计划，按从零开始的序号列出通过和拒绝的候选。selected 保持为空 |

先调用 hia_leaf_contract_profile，默认 next_call 可直接提交给 tools/call。返回的 result.receipt 与上游 reply.json 的 JSON 内容相同。receipt_sha256 对按键排序、无多余空格的 UTF-8 JSON 求哈希。原始 witness 是 u64 数值数组，JavaScript 等可能对大整数舍入。服务同时提供 witness_decimal 十进制字符串数组，重算原始摘要请用无损整数解析器。

hia-leaf-contract.v1 共九行，依次是标头、Core 摘要、effects none、stack-local 0、两个架构各自的正文字节与指令数上限、requires、ensures-return 和 witness。表达式使用前缀形式，限定参数、u64 常量和已列出的操作符。见证必须满足前置条件。两份计划相对 Core 的返回和已标注值关系对所有输入成立，只有契约的返回表达式受 requires 限制。这里的资源上限只覆盖局部栈、正文字节及指令数量，不预测周期或执行时间。

默认时钟样例的 x86-64 计划占 19 字节、6 条指令，AArch64 计划占 16 字节、4 条。真实客户端在同一契约下提交以下四组候选。

| 序号 | 变化 | 观察 |
| --- | --- | --- |
| 0 | x86-64 比较立即数改为 32 位 | 22 字节超出 20 字节上限，诊断指向契约第 5 行 |
| 1 | AArch64 切换到双选择指令方案 | 20 字节、5 条指令，均超出 16 字节、4 条的上限，指向第 6 行 |
| 2 | 反转 x86-64 的选择方向 | 证明找到不等价输入，指向 x86_64 计划第 14 行 |
| 3 | 恢复原来的两份计划 | 完整收据匹配上游，客户端自行决定是否采用 |

失败诊断的 field 指明源、契约或对应架构的计划。若位置可用，edit_span 给出从 1 开始的行号和从 0 开始的 UTF-8 左闭右开字节区间。服务不会自动提高资源上限或放宽前置条件。choices 的 ok 表示批量检查完成，accepted 仍可能为空。

### 复验及限制

~~~sh
set -o pipefail
python3 -I -B contracts_session.py "$H" "$Z" "$CV" --evidence "$E" | cmp - contracts_session.json
python3 -I -S -B contracts_admission.py "$H" "$Z" "$CV" --evidence "$E" | cmp - contracts_admission.json
~~~

- 官方 MCP SDK 的两次冷启动会话共完成 7 对并发调用、14 项工具响应和 16 项模式拒绝。覆盖 hia-asm.v1 与 v2 的等义原文、错误语言版本、过期或错误的契约条件、错误的 AArch64 比较标志和两架构资源拒绝。重送计划和候选得到相同收据。
- 扩展模式的三个协议版本各测试一次超额并发、两次撤回及一次新 ID 重试。另有 12 项文件误配拒绝。实际会话内改动临时 reply.json 后拒绝该请求，恢复原件后以新 ID 在同一服务内通过。只在本实验目录内用临时的 131,740 字节文件集做这些故障对照，旧证据目录保持只读。
- 模块只从经核验的字节加载，保留 review.setup 对 modules.sha256、AArch64 依赖清单、源、求解器和向量的原始检查。启动阶段预解析固定 LLVM 函数，预分配受限缓冲区。请求期间保留原有拒绝文件、网络、ctypes 动态解析和子进程操作的审计钩子。每个工作进程在返回前再核验来源。检查可重复性优先，每个跨架构请求都会产生额外的身份核验开销。
- 范围限 weighted 和 wsp_clock_select 两个无副作用的四参数标量入口。六个目标记录包括 x86-64 Linux、AArch64 Linux 和 Android、Apple Silicon macOS、iOS 设备和模拟器。AArch64 Linux 与 Android 的此类 ELF 可以完全相同。这里没有运行目标、链接或验收设备。双求解器共享建模假设，无法由这两个例子推出任意程序安全或全局最优。

## 原六个工具的实测

| 验收 | 结果 |
| --- | --- |
| session.py，官方 ClientSession | 两个冷启动会话，14 次工具级响应，14 个额外参数拒绝。完整实验再次运行，输出逐字节一致 |
| admission.py，真实 stdio 消息 | 3 个协议版本，3 次并发忙，7 次撤回，其中 1 次在 worker 报告进度后撤回，4 次新 ID 重试，4 项异常帧或 ID 拒绝，2 项启动配置拒绝 |
| compatibility.py，直接调用同一个适配器 | 复验原 1f4cca1 上的 53 份计划与全部收据哈希，迁移至 0785eef 后 53/53 相同，共 51 个 Core、902 条指令、3,336 个正文字节 |

第三项用同一适配函数直接检查固定样本，未将它们计入 MCP 会话。三份原始结果分别为 session.json、admission.json、compatibility.json。

### 一个完整编辑过程

1. 客户端从 tools/list 发现 6 个只读工具。hia_leaf_profile 返回已验收的 weighted 计划与下一次请求，hia_leaf_describe 返回官方解析的 Core 值、计划头和位置。
2. 客户端故意把计划第 13 行 sub 改成 add。hia_leaf_check 返回 not_equivalent，指向计划第 13 行、源第 6 行。并发核验的另一份合法寄存器安排具有相同 Core、不同对象摘要。
3. hia_leaf_choices 验证 7 个同行改写，6 个被拒绝，唯一通过的是 sub rax rcx => result。客户端选择该补丁，hia_leaf_apply 检查旧源、Core、原计划摘要和原行，重新验证后返回受检查的编辑和新收据。修改仅发生在客户端持有的字符串。过期补丁被拒绝。
4. 客户端再次核验修复后的文本。hia_leaf_locate 将 ELF 文件偏移 75 归到区间 [74,77) 内的减法，位置为指令内第 2 个字节。仅在源首加一行注释，旧收据也会被拒绝。另查 WSP 时钟规则偏移 70 的临时 cmov.e，直接归属为空，仅返回依赖它的源第 11 行。
5. 关闭服务，启动另一个进程，重新发现六个工具。客户端重送源、计划和收据，复验及位置结果相同。服务不保存请求、补丁或机器对象。

## 启动和复验

使用 Linux x86-64、CPython 3.12、Git，按 dependencies.json 预先审核 Hepta 源树、Z3 4.15.4 和 cvc5 1.3.1。Z 与 CV 指向 Python 包的父目录，Z 下须有 z3，CV 下须有 cvc5 和 cvc5.libs。实现锁定了两个求解器包的实际文件哈希，包括共享库。仅版本号一致可能不足以通过。session.py 的客户端环境另外需要 mcp 1.29.0 和 jsonschema 4.26.0。服务端不加载客户端依赖。

从本目录运行。H、Z、CV 仅为操作者启动时预设的规范绝对目录，不能通过 MCP 请求传入。建议使用受保护的只读副本，避免并行改动。H 必须为上述干净 Git 检出。移除所有 HIA_ 和 HEPTA_ 环境选择器。无需在线安装、服务注册或修改原有仓库。

~~~sh
sha256sum -c SHA256SUMS
python3 -I -S -B server.py "$H" "$Z" "$CV"
~~~

上面第二条命令等待 MCP 客户端，标准输入输出使用每行一条 UTF-8 JSON-RPC 2.0 消息。以下三条自测均自行按需启动子进程，无需预先打开服务器。客户端脚本保留 site，以导入官方 SDK。

~~~sh
set -o pipefail
python3 -I -B session.py "$H" "$Z" "$CV" | cmp - session.json
python3 -I -S -B admission.py "$H" "$Z" "$CV" | cmp - admission.json
python3 -I -S -B compatibility.py "$H" "$Z" "$CV" | cmp - compatibility.json
~~~

## 接口约定

先发送 initialize 和 notifications/initialized，再调用 tools/list。协议 2025-11-25 与 2025-06-18 同时提供结构化响应和等价的 JSON 文本。2025-03-26 保留文本表示。三个版本使用同一套参数和验收规则。客户端能在工具列表查看完整输入模式。

| 工具 | 参数 | 输出 |
| --- | --- | --- |
| hia_leaf_profile | 空对象 | CPU、ABI、可用指令、上限、已证明的示例和下一次调用 |
| hia_leaf_describe | source | 原文、规范 v1 和 Core 哈希，计划头、可用值与位置 |
| hia_leaf_check | source、plan | 完整证明收据、指令数和归属统计 |
| hia_leaf_choices | source、plan、line，可选 alternatives | 已验证的单行编辑和拒绝诊断，不代选 |
| hia_leaf_apply | source、plan、patch | 重新验证的 checked_edit 与收据，交由客户端修改内联文本 |
| hia_leaf_locate | source、plan、receipt、object_offset | 重新生成并比对收据，再返回一条指令的位置、角色与源码依赖 |

输入支持 hia-asm.v2 或 v1，官方规范形式为 v1。目标限 Linux x86-64 SysV ELF，单一纯标量基本块、1 至 6 个 u64 参数、一个 u64 返回值。指令只允许受限寄存器和立即数形式。无数据访存、栈操作、分支、调用或裸字节。ret 假定入口调用者已提供正确返回槽。原文和计划分别限制为 32 KiB 与 16 KiB。参数采用闭合模式，额外字段经 JSON-RPC -32602 拒绝。语义失败返回 isError 和结构化诊断。没有任何接口返回 ELF、机器十六进制串或原始指令字节。

机器编辑由客户端决定。每次核验重放计划两次，检查实际编码及显式寄存器、比较标志、返回值和 SSA 断言。Z3 核验原始反例公式，cvc5 另对加乘交换次序进行一致处理，需要时在同一反例查询验证任意两个 u64 的交换律。两者必须均为 unsat。它们共用同一指令模型，无法证明整个平台、所有程序、安全部署或优化收益。复制和布尔清零等辅助步骤只在有证明或依赖关系时关联源码。收据哈希可核对完整性，不提供签名、授权或远程身份。

### 并发与撤回

每个客户端进程最多两个活动 worker。第三个调用返回 -32001。每个会话至多 4,096 个唯一请求 ID，重复 ID 被拒绝。使用 notifications/cancelled 携带 requestId 撤回尚未完成的请求，旧结果不再发送，重试要使用新 ID。_meta.progressToken 可请求进度。没有持久队列。

每条输入帧至多 256 KiB，交给工作进程的内联请求至多 128 KiB，单份结果正文上限 512 KiB。worker 使用独立进程组，墙钟时限 100 秒，CPU 软上限 45 秒，虚拟地址空间上限 2 GiB。父进程和各 worker 核对 Hepta 提交、树、4,611 项文件清单和固定依赖，worker 还复算 weighted 基准收据，并在返回前再次核对来源。逐次启动和全树核验会增加延迟。Python 审计钩子在处理请求时拒绝文件打开、网络、子进程等事件。可信解释器、Git、系统动态装载器、求解器及本地只读源仍属于信任边界。审计钩子和资源限制不能替代操作系统隔离。

## Runtime 开发分支继承

runtime-inheritance.json 列出建议位置 experiments/hia_leaf_mcp、入口、锁文件、默认与扩展工具、必要文件及回归材料。建议按以下顺序处理。

1. 独立开发分支先核对 config/hia-capacity-v97-m3-source-pair.json 的 SHA-256 和 hepta_source_sha。dependencies.json 同时记录了参考传输实现 experiments/hia_plan_mcp/preview.py 的固定哈希。服务运行不需要导入该文件。
2. 将本目录整体作为独立实验引入，保持 hia_leaf_plan/ 四个源文件和五个 samples/ 样本的原始字节。四个模块与前一份冻结的 v5-leaf-plan 完全一致。compat.json.gz 保存由早期 53 份计划抽取的源、计划及预期收据哈希。这里保留已有的 12 项生产工具清单。
3. 在新检出重放上述检查，另记集成分支的确切 Git 提交和配对。当前 runtime_commit 为 null，因为这里没有创建或发布 Runtime 分支。生产合并、Rust 路由、已安装服务及远程工人的验收仍须分别进行。
