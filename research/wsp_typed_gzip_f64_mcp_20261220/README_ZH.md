# gzip/F64 权重事务已接入真实 MCP，并完成隔离资格

本次将既有的 typed gzip/F64 Rust owner 接入实际 `hepta-runtime mcp` 主程序。**7 项定向软件测试全部通过；随后唯一 stdio 事件的 2 个服务器进程、7 次 tools/call 全部通过。** 禁用配置确实隐藏并拒绝工具，启用配置覆盖 patch、subject、validate、restore 四类真实路由。

此次 stdio 使用已经完成的 R3→576 研究事务及原请求 key。36 个受保护文件、26 个 owner 文件路径前后逐字不变；新 HIA patch、Actor、head、DP、优化器调用均为 0。结果说明新 MCP 路由正确调用原 owner 并核对既有事务，不是新增模型质量或 NDU 增益实验。原始终态的 SHA 与计数见 [AGGREGATE.json](AGGREGATE.json) 和 [STDIO_AGGREGATE.json](STDIO_AGGREGATE.json)。

## 实际实现

| 工具 | 复用的原 owner 入口 | 本次 stdio 覆盖 |
|---|---|---|
| `weight_gzip_f64_patch` | `patch_hia_research` | 同 key 的已完成完整 gzip 发布，对账返回 reused |
| `weight_gzip_f64_subject` | `evaluation_subject` | 已发布目标和恢复源的完整 artifact 身份 |
| `weight_gzip_f64_validate` | `validate_hia_research` | 正确保存策略证据接受；预声明错误绑定的拒绝与既有恢复 |
| `weight_gzip_f64_restore` | `restore_hia_research` | 同 key 的已完成 inverse，对账返回 reused |

源码新增 `src/mcp/weight_gzip_tools.rs`、对应的请求/schema 测试和 server dispatch 测试，并修改 `server.rs`、`mod.rs` 与 `runtime/config.rs`。新 wrapper 逐字段转换后调用原实现，没有重写 gzip、完整头投影、文件发布或恢复。

operator 配置固定原 profile、kernel 和 state root。工具请求无法选择 ELF、编译器、profile 或 backend，未知字段被拒绝，原有文件授权根继续生效。缺省安装关闭，工具列表与直接 dispatch 都受此限制。八个原 owner 摘要输入逐字保持，新 adapter 的四文件摘要单独记录。

原 primitive profile 中 `owner_MCP_route_installed=false` 保持原字节。它记录原资格时尚未接入 MCP 的历史状态；本次隔离 server 的响应另外记录研究路由已安装，且保持 `production_eligible=false`。生产 MCP 服务、线上模型指针和训练作业没有改变。具体保证与边界见 [PROOF_ZH.md](PROOF_ZH.md)。

## 资格链与保留的失败

| 事件 | 实际终态 | worker wall 秒 | worker CPU 秒 |
|---|---|---:|---:|
| MCP R1 | Cargo 拒绝：缺少主程序 required feature `remote-fs` | 35.038686 | 1.059858 |
| MCP R2 | production wrapper 的整体 Digest LowerHex 编译失败 | 237.628569 | 300.866636 |
| MCP R3 | 主程序编译成功；测试中的另一处 LowerHex 编译失败，整个事件仍失败 | 865.245295 | 322.646954 |
| MCP R4 | 仅修 cfg(test) 表达式；原 7 测试一次通过，复用 R3 主程序 | 321.293128 | 228.333639 |
| MCP stdio R1 | 唯一真实 stdio：2 进程、7 tools/call、四种路由与禁用拒绝通过 | 2.745669 | 2.316399 |
| 合计 | 失败成本全部保留 | 1461.951347 | 855.223486 |

outer 时间包含 worker，没有重复相加。文件传输、归档、静态审阅不在这张 worker 成本表内；独立终态读回另记。以前的 example CLI 事务、27 人工 HIA fixture 和 13,452 状态原生 head 资格是各自的既有事件，本次没有重跑，也没有把其成本归零。[BUILD_FAILURE_COST_LEDGER.json](BUILD_FAILURE_COST_LEDGER.json) 保留三次失败；[TEST_R4_AGGREGATE.json](TEST_R4_AGGREGATE.json) 保留 R4 单独测试结果。

R3 生产二进制为 97,019,344 字节，SHA256：

```
79bd26cc712240abfb5e77fe0b3029e690e6459648dc02ae17847e95261a3eb5
```

R3 生产与 R4 测试各有独立的 719 文件 manifest，唯一差异是测试源中的逐字节十六进制表达式，其余 718 文件相同。R4 测试仍编译测试程序，其成本已计入；不能称“零编译”。

## stdio 的实际观察

执行前完整输入包已保存，再落独立 release 并启动原唯一 key。实际监督使用拥有的 systemd cgroup，CPU 100%、1 GiB、120 秒；driver 的 90 秒上限、原输入、请求与失败规则未随结果改变。

禁用进程先完成 initialize/list，再对有效 patch 请求返回 `-32602`，正常退出。启用进程执行六次工具调用，分别核对已有 patch、目标 subject、已接受验证、预声明错误绑定的拒绝、已恢复 inverse 和恢复 subject。所有变更类请求返回 `reused=true` 和本次 native patch 为 0。错误绑定的负对照不是一次新模型质量失败。

两个进程均正常退出，原始 wire 共保留 13 个请求或通知、11 个响应；7 个 tools/call 均有有效响应。独立终态读回再核协议、主程序、原缓存和原始 wire 字节，结果与外层监督和 durable job 一致。原 native intent 与 return 各两份保持不变。完整原文在 private 证据中，不把含模型与物理路径的原协议发布到公共仓库。

## 可复现性与剩余工作

[REPRODUCTION_ZH.md](REPRODUCTION_ZH.md) 说明命令、固定工具链与特性、资源边界、private 输入映射和失败处理。[SOURCE_MANIFEST.json](SOURCE_MANIFEST.json) 给出公开源码身份。完整冻结源码、保留二进制、缓存、协议、worker/outer、原始 wire 和 durable terminal 均已分别保存，档案字节数与 SHA 在 aggregate 中；授权用户可以使用原 private 输入复核。公开仓库本身不含可还原真实 checkpoint 的权重包。

该子系统现在具备真实 MCP 到原 gzip/F64 owner 的研究接口，前一 [CLI owner 资格](../wsp_typed_gzip_f64_owner_20261220/) 保留首次完整发布、原生 patch 与逐字恢复证据。此次没有通过 MCP 再做一次首次发布，也没有崩溃注入或生产安装。

原生 planner 仍需单独实现并验证：张量语义目录、可编辑坐标和约束来源、Q147 修改计划、预计价值证据与计划的身份绑定，以及接入本次 typed patch/rollback 的合同。外部 LP 的成功、缓存的价值结果和参数写入 primitive 均不能称为 HIA 原生求解器或自主最优规划。939b 等后续模型须单独绑定已保存的模型与价值资格；本次协议始终保持原 576 候选。

