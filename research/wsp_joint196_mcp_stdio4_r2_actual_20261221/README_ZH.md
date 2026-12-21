# Joint196 四路 MCP：真实 stdio R2 已通过

该事件在已编译、固定哈希的隔离 HeptaRuntime 二进制上，经真实 JSON-RPC 完成了 **2 个服务进程、12 次工具调用及 12 项固定断言**。4 个禁用拒绝、4 类已启用路由、4 个固定错误用例全部通过。原生产服务没有安装、替换或重启；本事件没有模型、Actor、DP、HIA 内核、优化器或 owner 参数修改调用。

这是已登记计划和证据的接口资格。它使 Agent 可以读取该 Joint196 模型的语义目录、从 operator 已批准登记表准备 Q147 计划、检查指定线性比较，以及构造已绑定 owner subject 的逆操作请求。本次没有重新证明模型质量，也没有把 host 精确线性检查器称为 HIA 优化器。

## 实际覆盖

| 路由 | 固定成功条件 |
|---|---|
| weight_joint196_catalog | 返回固定 Joint196 语义、Q147 可编辑坐标及受保护 Belief49；确认该目录不代表一般电路发现 |
| weight_joint196_prepare | 只从 operator 固定登记表选择计划，绑定源/目标、非 Q 内容及既有证据；调用者只能提交受限 key 和摘要断言 |
| weight_joint196_check_linear | 对登记的三个人工传输用比较行返回预期精确结果；不把三行等同原科学约束全集 |
| weight_joint196_prepare_inverse | 只读原 owner subject，核定登记关系并返回既有 RestoreRequest；本事件不执行发布或恢复 |

第二进程的 4 个错误用例分别检查陈旧登记表摘要、不存在的计划、禁止调用者传入的证据字段，以及陈旧计划摘要。第一进程中四路均未出现在可用工具列表，四个调用均按固定禁用合同拒绝。两进程均 exit 0，所有请求/响应与 stdout/stderr 原件保留。

前后检查确认 **60 个静态文件、26 个原 owner 文件、2 个隔离 artifact 文件**字节一致，且没有新增 owner journal。外层监督也完成全部最终 pin 检查。原 owner 的历史事务和模型资格在这里仅按字节引用，不计成新调用。

## R1 的失败如何保留，R2 改了什么

R1 实际执行了 11 次工具调用。第 11 次未知字段确实被拒绝，但其响应为 result.isError=true；R1 driver 要求顶层协议错误，因而 R1 仍然是失败事件，第 12 次调用没有执行。R1 原始结果、完整日志、CPU 成本及公开报告均保留。

R2 依据固定 rmcp 3.9.0 的真实反序列化和路由源码，将这一项断言改为精确的工具错误对象：外层 JSON-RPC 成功，result 只能含 isError=true 和一个 text，其全文必须匹配预定未知字段与两个允许字段。额外字段、其他错误、顶层错误或不相符文本都不能通过。其余 11 个用例、二进制、注册表、三个人工行、资源上限和全部不变性门保留。该解释也与 [MCP 工具错误处理规范](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling) 区分工具输入验证错误与协议错误的规则一致。

修订后的源和协议经独立审阅、完整预运行包保存、远端逐字回读后，才以新事件唯一派发。本次没有重新编译，也没有重试 R1 原身份。

## 资源及累计成本

本次 driver 与回收子进程合计 **4.493440461 CPU 秒**；worker 墙钟 **14.065966356 秒**，外层墙钟 **15.720005099 秒**。最大单个子进程 RSS 206692 KiB，不能将它当作 cgroup 峰值。

固定上限为 driver 90 秒、独立 systemd 用户 unit 120 秒、h 观察 140 秒，unit 配置 CPUQuota 100%、1 GiB、CPU 0 和 KillMode=control-group。该 unit 独立受监管，并非 h 的嵌套 cgroup；不能用外层被终止推断独立 unit 已被终止。

| 事件 | CPU 秒 | 终态 |
|---|---:|---|
| Focused21 R1 | 22.071933476 | 编译失败，0 tests |
| Focused21 R2 | 474.518275041 | 编译阶段超时，0 tests |
| Focused21 R3 | 273.836938534 | 21/21 tests 通过 |
| 隔离 main build | 277.457596233 | 一次构建成功，构建阶段 0 server calls |
| stdio R1 | 5.706245244 | 11 calls，错误层级断言失败 |
| stdio R2 | 4.493440461 | 12/12 calls 通过 |
| 此工程链累计 | **1058.084428989** | 包含上述失败事件 |

这是这条工程链的累计成本，不是整个研究成本。归档和传输的纯 I/O 成本另存私有回执，不伪计成模型或优化计算。

## 证据与边界

固定服务二进制为 98135424 B，SHA256 335219cde1bdee5f5ea082125f14b64a95a75e621be05a8f028c7fd297e041a4。源码来自原 726 文件冻结闭包。R2 原始 worker RESULT 为 9810 B，SHA256 69ad5a9768437e2e3b340ff0e0de1ffab8347a42e64770100aa530eb46751f3d。

完整原输出有 52 文件、5418838 B，归档 536129 B，SHA256 1372a85af9633fcb33b0aa17b33388cc56c6963aac089cbd7e779a4607fd4341；固定版本分片、全包 SHA、CRC、52 个成员 SHA 均已核验。源、根审阅、预运行保存记录、实际请求响应、保护检查及两层监督终态存于授权用户的私有完整证据包。模型字节、私有登记表、输入路径与原协议不公开。

quality_admission=false、native_solver_qualified=false 和 production_service_installed_or_replaced=false 在本事件保持不变。这些字段只限定本模块和本事件；不否认仓库其他独立研究线可能已有原生构造算子。下一步模型层实验仍须独立绑定真实约束、候选、逐状态动作和原 law 下的根价值，不从本次传输资格推导新收益。

公开精确计数见 [AGGREGATE.json](AGGREGATE.json)，执行源码位于 [source/](source/)；公开内容清单见 [PUBLIC_MANIFEST.json](PUBLIC_MANIFEST.json)。

