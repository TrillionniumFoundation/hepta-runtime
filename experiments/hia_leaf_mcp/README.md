# HIA 叶函数计划的本地只读 MCP

使用官方 Python MCP SDK 1.29.0，已在真实 stdio 子进程里走通工具发现、故意引入错误、诊断、选择合法编辑、按 ELF 字节定位和跨进程冷复验。服务只处理内联文本、受检查的收据和编辑。没有文件读写工具、任意路径、命令、原始对象、执行、发布或部署参数。

这是供 Runtime 开发分支继承的独立实验。未启动 HTTP、SSH 或生产服务，未变更 Runtime 默认工具。Hepta 绑定到 **0785eef9cebb818efdf88cfb31617acaeb839466**，与本次 M3 源配对一致。

## 实测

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

runtime-inheritance.json 列出建议位置 experiments/hia_leaf_mcp、入口、锁文件、六个工具、必要文件及回归材料。建议按以下顺序处理。

1. 独立开发分支先核对 config/hia-capacity-v97-m3-source-pair.json 的 SHA-256 和 hepta_source_sha。dependencies.json 同时记录了参考传输实现 experiments/hia_plan_mcp/preview.py 的固定哈希。服务运行不需要导入该文件。
2. 将本目录整体作为独立实验引入，保持 hia_leaf_plan/ 四个源文件和五个 samples/ 样本的原始字节。四个模块与前一份冻结的 v5-leaf-plan 完全一致。compat.json.gz 保存由早期 53 份计划抽取的源、计划及预期收据哈希。不要把六个实验工具注册进已有的 12 项生产工具清单。
3. 在新检出重放上述检查，另记集成分支的确切 Git 提交和配对。当前 runtime_commit 为 null，因为这里没有创建或发布 Runtime 分支。生产合并、Rust 路由、已安装服务及远程工人的验收仍须分别进行。
