# HeptaRuntime 已发布 v8：A 终点选择器的真实标量执行资格

## 结论

已通过实际发布的 HIA Agent 接口完成 `artifact → context → candidate → verify → emit → evaluate`，并完整读回冻结的 **213 个输入输出用例**。两个 native 子进程各执行 213 次，共 **426 次原生调用**；每例的 baseline native、candidate native、baseline VM、candidate VM 都与事前冻结的 expected 值一致，**0 个 mismatch**。200 例返回合法 action，13 例返回预期的拒绝码。两个 native 子进程均 returncode=0、termination_confirmed=true。

这里的 baseline 与 candidate 是同一个已接纳 Core。公开验证器据此给出规范 Core 身份的自反等价；实验只验证有限输入上的功能正确性。评估结果 `unchanged` 符合这一设定，**没有速度提升、模型能力提升或生产接纳结论**。A 已知的 independent law 回归仍使其必须拒绝。

依据：[INDEPENDENT_READBACK.json](INDEPENDENT_READBACK.json)、[OBSERVATION_SUMMARY.json](OBSERVATION_SUMMARY.json)、[LIVE_REQUESTS_AND_RECEIPTS.json](LIVE_REQUESTS_AND_RECEIPTS.json)。

## 两个阶段完整保留

第一阶段按原协议完成 object 发射与 encoding_check，原记录的 `native_execution_observed=false` 保留。随后在明确扩展为真实行为检验的授权下，另冻结 functional protocol、创建新 context，将同一 Core 作为双方，发射 shared image，再执行一次配对 evaluate。没有重派未知身份作业，也没有覆盖 object 阶段记录。

| 项目 | 固定身份 / 结果 |
| --- | --- |
| 原标量协议 | SHA256 `72c2cf19409138e30e4913373cf89893187142ed55214eb054b065d0a5674a4e` |
| 源码 7,299 B | `b9854aa06387c267f55b202a95b3d403a864e7b004693ff78ddea99f110e5ba8` |
| 冻结 workload 52,295 B | `4eb402ff56f2e66a1de13d332e8830ed894c604f6c8fc781d6dbee3b2ed89343` |
| 已接纳 Core | `01d80b9d7de69e4bf3b63c80653a49f28c582ca6d2ec13c8366744274eedb02e` |
| 原 object | `7e81d14af80fdc1987d6f290d27f00e2f3ffa14fd027300c57fd0377558b64c3` |
| 新 shared image | `cabe3719bca434a5aa4af1cc216d2446d7ab87af053eb3cedaf74d5b1390d2cc` |
| 唯一 evaluate job | `x230:1a299e2c84a-d253-51d4` |
| 完整 measurements 829,454 B / 13 页 | `f0b0a1974d02eb7423ea33208903920a3b5e8f8e60399eea5f89e58bff8e4604` |
| 完整 cost ledger 457,477 B / 7 页 | `cb24d152bfb50518095473236013d77fdee655270cf8aa3c9be9628b586f046d` |
| evaluation receipt 2,142 B | `e866a0ff28bfae1d165089715a0d151f7c476a11c79755652fda80e9ddf50b05` |

这些完整 retained artifact 的字节 SHA 已在本地独立核对。页面读取过程中遇到只读工具阻塞，仅停止本地收集 cell，随后继续原 artifact cursor、原 read job；从未重发 evaluate。完整执行与读取原始证据保存在同名 private archive 中。

## 精确的可用接口

真实发布目录是 `hepta.hia.program.v8`；普通 Agent 后端的 ABI 是整数/布尔 scalar 输入、至多一个 scalar/unit 输出。此前完整 A 的六路 Q 原字置换采用独立 research v9 borrowed-bytes ABI，不能把 schema 改名后当作 live 支持。

本模块合法缩小为 **action selector**：

- 输入为九个 u64 原字的高低 32 位：Q0…Q5、p、mask、parent action，总计 18 个 u32。每个 JSON 数值最多 2^32−1，避免 u64 经 JSON 浮点传输失真。
- 输出一个 u32：成功为 action 0…5，拒绝为 `(status << 8) | 255`。此入口**不写回六路 Q 缓冲区**。
- 使用 live 目录已有的 16 种整数/布尔原语。源码没有浮点指令，也没有借用缓冲区操作。
- 原字比较处理正负零；要求六个 Q 有限，p 有限且在 [0,1]，mask 范围合法且 action 0/4/5 合法，Q0 为零，Q4/Q5 互为相反数（允许各 signed-zero 组合），parent 与 first-legal argmax 一致。
- 仅当父动作是 4/5 时按 p>0.5 返回 5，否则返回 4；其余父动作保持。

完整源为 [selector.hepta](selector.hepta)。冻结集合为 177 个开发 world 的 root、按规范顺序前 12 个有修改 world 的首个 changed state，以及此前已冻结的 24 个边界行。此选择没有使用本次 native 输出；原 177 的 Actor/DP 均未重跑，没有新拟合。

## 资格层级与剩余限制

`core_admission` 是已安装 whole-program checker 接纳这些确切 Core 的谓词；`behavior_equivalence` 在本次仅是同 Core 身份的自反性；`encoding_check` 是同一 backend 对编码的重新导出核验。它们均没有升级为全语言健全性或独立 Core-to-machine 精化证明。真实 evaluate 补上的是冻结有限用例上的 native 行为观测。

本次 native 正常运行每侧报告 213 measured calls、warmup=0、repetitions=1。总 native 计时分别约 1.177 ms 和 1.233 ms，包含 ctypes 调用开销，且只有一次同程序配对，因此不能用于速度比较。整个 evaluate retained wall 约 12.602 s，其中 VM reference 约 11.649 s；这些是特定执行的账本读数。

成本账本明确 `external_costs_complete=false`、`full_search_cost_complete=false`、`net_optimization_benefit_proved=false`。其中 2,062 条 retained prefix 条目包含无法唯一归属本事件的 discovery/read；不能把其总和称作本事件的精确成本。详见 [COST_SUMMARY.json](COST_SUMMARY.json)。

还没有闭合的接口：live borrowed-bytes 六 Q 写回、F64 参数 patch、可信科学证据注册与服务端质量/NDU 门槛、原子 generation/epoch 生产授权。此事件没有 adopt 调用。研究 A 在 independent law 已有 4 个负根、660 个负状态；这一科学拒绝不因新的运行时功能资格而改变。

