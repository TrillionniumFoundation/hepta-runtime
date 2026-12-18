# Q147 KKT 原生证明消费入口：隔离重建 v2

## 状态与版本来源

这是明确的新源码版本。最初本地 v1 九源因临时文件系统重置丢失，不能声称与丢失源码逐字相同；当时已保全的七份准备草案仍在独立的 offline_preparation_staging 历史中。本版本以已资格的 678 文件 batched saved-head consumer 为基底，新增六文件、修改三文件，完整构建闭包预期为 684 文件。未改生产服务或生产 incumbent。

本阶段仅完成源码及静态审阅材料。格式化、Rust 编译、单元测试、原生 KKT 和 MCP 调用均为零。只有后续各阶段的完整冻结协议通过 root 审阅后才能执行，保留各次实际失败和未知状态，不以新 key 代替未知旧作业。

## 入口与真正的计算路径

新增 opt-in 配置 weight_q147_kkt_hia，缺省不存在即禁用。新增 MCP 工具 weight_cohort_q147_kkt_verify，通过已有 cohort retained owner、effect fence、不可变 request journal 进入研究证明消费流程。

参数包含严格 schema、单次 request_id、父/候选 generation 三元组（artifact_id、创建 request_id、完整 checkpoint SHA256）、各自记录的来源摘要，以及具体 profile、数学问题、witness、原资格结果的 SHA256。调用者没有任意输入目录、ELF 或导出符号选择权。operator 配置固定安装路径，但每次首验仍核验全部内容 SHA、字节范围及 profile。

完整固定 checkpoint 为 17,592 字节，父为已保存 BP4，候选为已保存 Direct D。子代原 source SHA 必须等于父代 target SHA，创建请求记录的输入路径必须是该父代原保留路径；只有 Q147 的 w2 前三行与对应三项 b2 成员可编辑。同一参数字节但不同创建 generation，属于不同证明请求。记录的 provenance 摘要、数学问题和模型字节分开绑定，摘要不被描述成额外的来源真实性证明。

实际证明使用已通过资格的同一 HIA ELF：
- 34 × 64 位有符号整数验证器，2,176 位容量；
- 同一 hia_q147_exact_kkt_v1 四参数 borrowed-buffer ABI；
- 同一原生 ELF、HIA source、资格 protocol 和 59-call result SHA；
- 原 5 个实际 proof wire，原顺序、完整 SHA 和原期望 output SHA；
- 不重新编码 witness、不运行 host KKT oracle、不重做 54 synthetic controls。

五个 wire 全部读入并冻结后才加载固定 sealed memfd ELF。核对原始资格/证据 13 文件及五个 wire 的字节总量不超过 8 MiB；每个文件和 borrowed range 不超过 1 MiB。模型 Q147 原始 F32 words 与全部原 wire 内的 BP4 和 RN32 候选 words 逐项相同。原 wire 的共同前缀、完整 ABI header、行段覆盖和全部输出 bytes 都有固定断言。

唯一完整证明覆盖 147 stationarity、4 非负乘子、4 active equality、3,423 inequality、294 box、147 RN32 和 1,138 fixed terminal 检查。五次原生调用为 core 以及 0/1024/2048/3072 开始的 1024/1024/1024/351 行段。原生调用成功需 status=0、input 不变、边界 canary 不变、MXCSR 正常返回恢复及整个 output SHA 相同；不能以单个 passed 字段替代完整结果。

## 证明的范围

成功仅证明所绑定的连续冻结内问题的 KKT 及精确 RN32 到固定候选。它不证明任意约束集、原模型端到端质量、R 半径、生产采用或新的最优策略。历史 Direct D planning=false 始终保留；quality_admission=false 和 production_admission=false 是请求、证书与结果的独立固定字段。

完整 source identity 包括原问题 protocol、compiled inner、protected inputs、exact solution、original result、完整 BP4/D checkpoint 与原 HIA 资格。这不是让一个通用 success 证明为新的模型、标签或数学问题背书。新的数学问题必须新版本、新输入身份和独立资格，不能只替换 caller SHA 绕过固定合同。

implementation_sha256 仅枚举七个 consumer/owner 文件并按长度加前缀，明确不等于完整 684 文件构建闭包。后续构建还必须单独保存完整 source manifest、工具链/lockfile、实际 installed binary SHA 和构建原件。

## 事务、预算与失败语义

先验证 request schema 与固定数学身份，再取得原 owner guards。request journal 以 request_id 分域，持有独立 store lock；不可变 request bytes 包含所有参数、installation、state_directory 和实现摘要。相同 key 的任意 payload 漂移会被原 write_record 拒绝。生成代或完整模型字节不符也不会进入 started proof。

预算的 API 域为 0..5，首验必须完整保留五次调用预算后才读 proof 输入。预算 0..4 是已接受的研究请求失败，随后只使用原 inverse owner，将父 checkpoint 全部 17,592 字节恢复为新的不可变恢复 artifact。inverse key 由同一 request digest 唯一派生；失败时核对完整父 SHA、restoration_of 和恢复创建 request_id。

每次 native 调用先写 call-N.started，再写实际 returned receipt。最多五次，连续 ordinal、输入身份和 request digest 不可漂移。成功结果需要完整 5/5 链、完整 certificate/input/kernel 记录、再次读取父/候选 owned bytes 和来源。相同成功请求只返回原完整记录，不重复 KKT。相同已恢复失败请求只返回原结果，不再次 inverse。

如果存在 started 而尚无 outcome，重入只做同一 inverse identity 的恢复，不重复未知 native。明确记录 started/returned 差额、first failure 和恢复失败；无法恢复时 recovery_complete=false，不能伪造已回滚。当前资格矩阵不会注入 fatal crash，这一中断路径只做源码审阅。120 秒是 RPC 响应截止，retained owner 可继续运行，不能解释成内部工作已经终止。

该入口不修改线上 incumbent；研究目录会实际物化父锚、两份固定 D generation 和一次完整 inverse。不能把这项验收写成“零参数文件写入”。

## 有界验证计划

阶段 A：一次 create-only source copy/rustfmt。先以原 manifest 核验全部 678 源，从原树复制到新隔离根，三 override/六新文件的完整 UTF-8 字节先冻结。一次 rustfmt 覆盖七 Rust 文件；两 JSON 必须逐字不变，其他原源不得改变。新的 684 manifest、formatter stdout/stderr 和全部源 diff 保存。此阶段不编译、不执行测试或 native。

阶段 B：复用 desktop 已有离线 cargo cache，一次 main build 和一次 filtered test build；恰好五项元数据/身份/journal 测试。offline --locked --all-features。CPU 1200 秒是每进程硬限，CPUQuota200% 与 systemd 1300+5 秒给出聚合 CPU 物理上界 2610 秒；按 cpu.stat 记录实际成本，不能称总 CPU1200。内存 cgroup12 GiB，Tasks128、affinity0/1；实际 workspace 不建 target。此草案仍需实际格式化 manifest 和 root review 才可执行。

阶段 C：单次真实 MCP 会话 11 tool calls（另 initialize 和 tools/list）。原五 actual proof calls，只对固定 Direct D 执行一次；四次 F32 patch/inverse 原件与七次源码推导 descriptor parser 计数分别报告。覆盖错误 problem、过期 creation request、完整成功、相同 key 成功复用、同 key budget 漂移、相同字节第二 generation、budget4 完整拒绝恢复、失败复用和成功 key generation 替换。全部真实 request、response、journal、完整 artifact 和 cgroup 成本保留。实际 installed binary、profile、完整驱动及源 pins 冻结并审阅前不可执行。

此计划不扩大原生数学控制、不重新验证已通过的 59 项，不新增模型、优化器、Actor 或 DP。结论按实际阶段返回；编译与会话故障保留，并且只能经过明确新版本最小修订再处理。
