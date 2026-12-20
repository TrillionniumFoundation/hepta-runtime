# 真实 ACT 双因子原生编辑与同核恢复：实际执行结果

2026-12-20 的实际执行已经完成：既有 Rust cohort owner 消费 HIA F32 batch 输出，编辑真实 ACT adapter 的 A/B 两个张量、66 个 F32 词，并通过同一 kernel 恢复完整 9988 字节。正向和反向各有一次完全相同请求的幂等重放。四次 owner 调用全部退出 0，driver 用时 1.060012 秒；随后独立回读候选、恢复产物和原 source，三份完整字节分别与固定输入一致。

这关闭了当前候选的原生事务接入、原身份重放和反向恢复合同。`quality_admission=false`，本事务的 `model_calls=0`、`optimizer_calls=0`、`production_changed=false`。已有四臂 ACT 接纳数均为 0、原名义成本均为 0.5 的模型结果不因事务通过而改变。

## 1. 使用的新 owner 有独立资格

历史 example 的 SHA 是 `1613149a428116d9c0b6e1ae87a5c61ddd43038578c643b5484f5b3c3d02d200`，原安装与构建输出均已缺失，不能继承其二进制身份。另一个共享目录中的 MCP 主程序也未被当成该资格程序使用。

本轮核对原冻结 659 个源文件、17,535,408 字节和原 Cargo.lock；360 个已缓存 crate 均与 lock 校验和一致。以原源码和 lock 在独立 source/Cargo home/target 中使用 `--offline --locked` 重建。限制为 2 CPU、12 GiB cgroup memory、10 GiB address space、900 秒；共享 target 和在线配置未修改。构建 228.682 秒，seal regression 编译及执行 141.171 秒，完整流程 385.858 秒。

新 owner 为 13,475,256 字节，SHA `0657c7512c07bedbf641e0a7a72bd9435f5a6b412551fadfaaa9b5eec7b91c9e`，与历史 binary 不同。原 seal regression 一项通过；原 owner qualification 的前 **12 次调用**实际通过，包含精确候选、同核反向、幂等身份、其他 kernel 拒绝及失败不发布新 artifact/journal。历史 legacy backend 缺失，最后 **3 项未重现**，这里不是 15 项通过，也不是完整 release gates 通过。证据见 [OWNER_REBUILD_PUBLIC.json](OWNER_REBUILD_PUBLIC.json)。

## 2. 四次真实调用及独立回读

driver job 为 `1a293bf8c8c-774e-c87a`，稳定操作键为 `wsp4e1f-act-native-four-call-20261220-v1`。以 `h_process_start` 和绝对 Python 路径启动，CPU quota 100%、memory 2 GiB、进程上限 130 秒；内部固定每次 owner 20 秒、四次上限、总软上限 120 秒。终态 `succeeded`、exit 0、无 timeout，日志已持久化。

| 顺序 | 结果 |
|---|---|
| patch | 新 artifact，完整候选 SHA 与原 direct_unprotected 相同 |
| 同一 patch 重放 | `reused=true`，artifact_id 不变，完整候选仍一致 |
| restore | 使用真实返回 artifact_id，原身份和原 kernel，完整 source SHA 恢复 |
| 同一 restore 重放 | `reused=true`，反向 artifact_id 不变，完整 source 仍一致 |

只改变 `model.act_head.2.A` 的 64 个词和 `model.act_head.2.B` 的 2 个词，共 262 个实际不同字节；header 和四个 scorer tensor 原样保留。source 与目标均为 9988 字节：

| 对象 | SHA256 |
|---|---|
| source / restored | `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |
| direct_unprotected | `5f1da94d498f58b5ee0159560841e8073a5185d6e4bb1a803e598a2d49042e9d` |
| 实际协议 | `baf3e9a1a92d4981f830a5ca354150163b503ecd75e2108983ac7daf410fdc97` |
| 原 driver RESULT | `50a16b70a94fc099d8d099b0d5a29ea0997d7f013b3681820995043983e5c813` |
| HIA kernel | `3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b` |
| kernel profile | `c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56` |

四份原生回执均报告 66 条 batch record、FFI return 0、相同原生 identity、`source_modified=false`。原 source 在每次调用前后通过 pin 检查，最后另经完整远端字节读取。独立 verifier 核对了 21 份收集文件的 SHA、4 份请求与退出回执、2 组原 journal intent/outcome 到 manifest 的绑定，以及 3 份完整 9988 字节副本；它不运行 owner 或模型。详见 [ACTUAL_NATIVE_RESULT_PUBLIC.json](ACTUAL_NATIVE_RESULT_PUBLIC.json)。

## 3. 两层预算合同

模型预算来自先前在 Pocket4 实际运行的原 `MaskedActionLinear`、原 v2 门和原三层 `TradingDecisionCell.norm_report`。本候选 direct_unprotected 的 ACT 有效矩阵相对父矩阵范数为 `0.004999949833539924`，完整三层相对范数为 `0.00038658302542880166`，分别通过 0.005 层预算与 0.0025 全局预算。该结果在[原三层 norm 报告](../laya_act_protected_edit_20261220_4e1f/ORIGINAL_NORM_REPORTS.json)中保留；原基座完整矩阵通过固定 snapshot 重建，本次没有重新遍历整份 encoder checkpoint。

原生事务另按实际 F32 因子词之差计算精确平方和。半径是包围精确平方和的最小 F64 值：

| 存储词域 | 半径 |
|---|---:|
| A，64 词 | 0.10111336745552414 |
| B，2 词 | 0.7212201143915761 |
| A/B 合计，66 词 | 0.7282735519577749 |

原生回执以单位 `2^-298` 的精确整数核对平方和，并核对全局 F64 radius bits `3fe74e04560669ad`。这约 0.728 的因子词半径**不是**有效 BA 矩阵的 0.005 相对半径；两者服务于不同合同。原 restore 继承 identity、member/global radii，交换 expected/replacement，反向平方和与词数相同，已按冻结原 `weight_artifact_cohort.rs` 和实际反向回执核对。

## 4. 两次准备启动未知的保留边界

实际 native 之前，两次纯准备 shell 启动返回 `launch_unknown`：一次准备复制输入，一次准备生成协议。未把它们当成成功，也未换键重发。二者均用原请求 digest 完成 `retire_unobserved`；未来原启动已封住，历史执行和历史业务效果仍保持未知，不能把 fence 写成证明从未执行。

后续真实输入通过不同路径的 atomic create 发布并完整回读。协议按同一规范 JSON 在本地生成，直接 atomic create 为另一个文件；原 driver 执行前重新校验 owner、原 12-call 资格、profile、kernel、输入与候选、五个 identity。没有声称远端原协议生成器成功。两个未知身份、digest、fence，以及唯一实际 native job 的边界见 [LAUNCH_RECONCILIATION_PUBLIC.json](LAUNCH_RECONCILIATION_PUBLIC.json)。

## 5. 收尾训练状态刷新

对最初相同的控制状态、评估状态、latest 注册和实际 adapter 做了一次只读刷新。控制快照为 **2026-12-20 09:03:27.760 America/New_York**：RUNNING 0、ADMITTED 0、COMPLETED 114、FAILED 2；latest candidate id 仍为 `8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a`。实际 latest adapter 的 9988 字节再次读取，SHA 仍为本节 source 的 `94a8a227…80ee0`。

该 latest 仍是 `COMPLETED / NO_FORWARD_TRIAL`、`trial_allocated=false`、`future_observations=0`；NO_FORWARD_TRIAL 是窗口没有分配成功，不是性能拒绝，也不能把 latest 称为已部署 incumbent。与 07:47 初次观察相比，09:03 的 current blockers 已不再列出内存 PSI 压力，只保留 `TRAINING_AND_FORWARD_WINDOW_DO_NOT_FIT`。没有启动 trainer、下单或修改线上指针。精确状态和原文件 SHA 见 [POCKET4_FINAL_STATE_PUBLIC.json](POCKET4_FINAL_STATE_PUBLIC.json)。

## 6. 交付与仍未解决的科学问题

本目录的 driver 与 protocol generator 是先前已冻结、实际使用的原版本；验证器只读私有收集证据。公开文件不含实际参数词、捕获特征、逐行私有标签、原私有请求或主机配置；这些保存在统一私有证据包。`SOURCE_MANIFEST_PUBLIC.json` 给出文件及上游身份。

当前结果支持“已能通过原 owner 精确编辑、验证字节与恢复这一真实 ACT 候选”。它尚不支持六个 Hepta Neuron 研究机制已经映射到该检查点、三层联合编辑可行性、跨时间窗泛化或全局 NDU 收益改善。固定 hidden、末层 64 列、现有预算下的不可达分析仍然有效；上游 scorer 数值变化会改变 ACT 输入的统计量，需单独分析。软件事务成功不扩大上述模型可达性证明的范围。
