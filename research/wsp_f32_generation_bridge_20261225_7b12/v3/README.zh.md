# 实际 F32 六张量：原生补丁、完整新实例加载和质量拒绝闭环

本轮完成 44 项有限验收。两份真实 Pocket4 候选分别经过原 HIA 补丁、完整六因子快照重建和原 ROCm 新实例加载，随后消费此前冻结的科学质量回执并拒绝、丢弃。当前实例的完整参数身份保持不变。原生逆补丁逐字恢复完整 9988 字节父快照，六份原 code lease 均已释放。

这闭合了“候选已经算出来，但加载失败会先改坏当前模型”的一条工程风险：加载只写未发布的新实例。第二次目标 copy 故障确实发生，已经写过的第一项留在被丢弃的新实例中；没有试图对当前模型做不可靠的原地逆 copy。

## 实际科学判定

当前快照 SHA 为 `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。原预算锚是另一份 9572 字节快照，不能把它与事务父快照混为一物。

| 候选 | 完整快照 SHA256 | 原范数门 | 行为门 | 本轮结果 |
|---|---|---|---|---|
| original_cap | d2487fae0964e310679f22e33a71f9a48f2fb888e38a2526a4203220ea23b119 | 通过 | 拒绝 | 新实例丢弃 |
| research_cap | 0a07b3305b10009123e802821fc6997b7294dccd7142879b305897691352462a | 拒绝 | 拒绝 | 新实例丢弃 |

此前冻结的 144 次原头评价显示：两候选 PRICE 都仍为 1/32，ACT 都为 20/40，零修复、零破坏。CE 的小幅下降没有被改写为能力改善。本轮消费原完整报告 SHA `59e13b2995d7310b5abe40e4718b5314627644d147c917d9df33f87c526ced2d`，新增模型 forward、梯度和科学随机样本均为零。`quality_receipt.py` 由受信控制器核完整报告、原源和数值环境；调用者给 true 或改报告会拒绝。

## 原生和宿主分别做了什么

复用 Hepta `efc25976cddc127aca6ec763aea404a723adc7e1` 的原 P321 F32 补丁源，使用未修改的 `4c1b7b8775acbbf4d68b36a42a313bb3a362e7a3` 编译器闭包。P321 原源 SHA 为 `71b61f0b1e3b99183e7543f688ea76056ef1d58e0ffff5fc01cbb32b8bf61e7d`。不重复原来的 29 个合成和 4 个历史实际 adapter 资格。

新的正式 code context 对 original_cap 的 forward、inverse、stale-forward 三项各执行 baseline 和 candidate：6 次 VM、6 次 native。两边是同一原 ELF，收益指标是 unchanged，不能称编译优化。所有返回码和完整外部缓冲字节一致。三项 VM steps 分别为 309947、309947、107341；stale 前像返回 13，其他返回 0。随后两个真实候选各使用原 owner 完成 forward、inverse、stale-forward，共 6 次 owned native。总计 12 次 native，6 次 VM，6 份新原 lease 全部释放，没有悬挂调用。

HIA 负责实际 F32 参数转换；Python 负责快照和 LoadProfile 检查、受信科学回执消费；原 Runtime SQLite store 负责意图、状态和票据持久化。不能把宿主循环或数据库事务计成 HIA 原生实现。有限工作负载通过也没有升级为全输入 lowering refinement 证明。

六因子共 2379 个 F32 字，实际只允许 scorer3.A 的 768 字变化，完整容器中对应字节 `[6912,9984)`。另外五因子和头部原字保持。LoadProfile 还绑定全部 14 参数、4 mask、3 预算参考矩阵、11 个 eval 状态、原 AST、F32 unmerged 算子、exact GELU、线程配置及 autocast/TF32 状态。新实例的目标存储同时与当前、base 和预算参考隔离。

## 已覆盖的失败和身份边界

44 项明细在 `RESULT_PUBLIC.json`。包括晚项非有限值、错误 dtype/shape、重叠区间、重复头键、缺少受保护字与布尔索引；实际第二次 copy 失败；修改完整质量报告、调用者伪造 true；被拒候选不能发布；准备和拒绝期间旧 reader 仍可完成；同一票据不能重发；独立 fixture fence 拒绝旧交付和新票据；相同物理数据库重新打开只返回历史回执；新 resident registry 不能声称旧 worker 存活；复制数据库不能继承执行权。

“重新打开”是同进程内对原物理 store 的资格，不是掉电恢复或跨进程重新加载 GPU worker 的实验。历史回执不是新执行许可。fixture fence 单独标注，不声称科学质量失败损坏了当前实例。

## 成本与保留的失败

v3 实际宿主 CPU 22.154047865 秒、子进程 CPU 3.450314 秒、宿主 wall 26.810555294 秒。源 staging 另为 CPU 0.120979226 秒、wall 0.124561678 秒。保存的阶段计时不包含之后的最终持久化，传输和 H 控制面完整成本也未测，因此没有给全链路加速比。

桥的完整身份 guard 触发 58 次宿主 Core 重组装；这项成本已经包含在宿主阶段计时中。另有 pre-Torch 的 1 次 Core 组装以及原服务 admission 工作，不能把 native 函数的微秒级计时替代这些成本。正式 6 次 native 的 FFI 计时合计 699844 ns，范围仅函数调用，不含快照重置、完整哈希、进程和模型加载。

原 v1 因缺失原源码根 marker，在构造服务前失败；v2 因 112988 字节 workload 进入原 65536 字符 inline 接口而在 schema 处失败。两者各已完成 8 项结构拒绝、1 次原头 factory、6 次初始因子 copy，不能记作零总成本。v1 宿主 CPU 2.778098769 秒、wall 15.598982623 秒；v2 宿主 CPU 3.047976398 秒、末次 SUMMARY wall 4.330755813 秒。两者都是 0 native/VM/forward。两个历史版本、原错误和独立准备资格都保留在 `COST_AND_FAILURE_LEDGER.json`，没有覆盖旧身份后自动重派。

v3 通过原已绑定 artifact root 下的官方 path 输入提交相同 workload，未扩 schema 或 VM 上限；15 个工具参数模板和 6 组 owned 参数在 Torch 初始化前预验。公开原始源保持冻结字节，受限私有输入与完整执行包在 Library 保全。

## 档案复核和明确未闭合项

完成档案包含 261 个原始文件、5832829 字节；压缩包 SHA 为 `08a3e73a09940a5928acde869bd3e7e8a18739b44f0fc8a009a6e9813f2c5601`。本地按原 version 连续读取 28 块，逐块、整包和逐成员校验通过。`audit_completed_state.py` 只读 forensic 数据库复核 124 个 retained artifact、26 个结果附件、6 个真实 owned 完整字节结果和正式 6+6 工作负载，0 新 Runtime/Torch/native/VM/model 调用。该复核不能凭复制的 store 获得原执行权。

本轮没有真实质量正向接受，没有模型发布，没有发布后恢复验收，也未接通当前安装版 MCP 或完整 encoder。`generation_journal.py` 中存在 publish/recover 代码不代表路径已经验证。下一阶段将使用独立、明确标注的机制 authority 验证正向事务；本轮两份 false 科学证据不能更改，noop 或 fixture 接受也不能计为能力提高。安装态 ABI、Linux 控制端、Runtime 入口和 dispatch ticket 绑定见 `INTEGRATION_APPENDIX.zh.md`。
