# Runtime 六文件最终资格：完整八门全部通过

2026 年 12 月 21 日，最终唯一执行 `wsp4f65-runtime-final-required-matrix-20261221-v1` 在 desktop 自然完成，外层 job `1a2983dd187-d253-33a2` 为 `succeeded / exit 0`，无取消、超时或重试。最终源码完整 1,078 文件在执行前后及保全时逐件核验；六个变更文件、原八份 owner 身份、旧资格二进制保持约定身份。此结果仅是 Runtime 软件资格，不是新的模型质量或生产安装结论。

## 实际八门

| 门 | 实际结果 | 子进程 CPU 秒 |
|---|---|---:|
| cargo fmt --all -- --check | exit 0 | 4.987331 |
| check，all-features，all-targets | exit 0 | 1.888285 |
| Clippy，all-features，all-targets，-D warnings | exit 0 | 151.911257 |
| nextest，all-features，all-targets | 2,938 通过，47 跳过 | 770.162544 |
| check，no-default-features，all-targets | exit 0 | 114.118699 |
| Clippy，no-default-features，all-targets，-D warnings | exit 0 | 0.477428 |
| nextest，no-default-features，all-targets | 2,893 通过，35 跳过 | 1,060.264046 |
| release build，all-features，bins 与 examples | exit 0 | 102.399974 |

所有 Cargo 数据门使用冻结的 `--offline --locked`；nextest 单测试线程、零重试并保留完整日志。没有设置 `RUST_MIN_STACK` 或其他栈覆盖。all-features 的 nextest 自身汇总时长为 2,652.775 秒，no-default 为 2,025.166 秒；外层阶段时长还包含编译和进程管理，不能将这两类时长混同。

父进程实际观测的全部子进程 CPU 为 **2,206.289426 秒**，父自身 **8.798681079 秒**，相加 **2,215.088107079 秒**。entry 到最终 receipt 计时点为 **5,101.620034989 秒**，约 85.03 分钟。各八门子进程 CPU 之和为 2,206.209564 秒，差额 0.079862 秒属于父所观察到的其他已回收子进程，不能遗漏或重复相加。最终 receipt 的最后一次 fsync/打印及解释器启动未包含在相应内部测量中。

## 源码与 lint 语义

最终 source manifest 为 `eec1ec9407a4167465fe98de99b38a9c3507a366b3a4502be5bd3821e3a1f10d`。原八份 mutation owner 拼接 SHA 仍为 `63724ac4a1af735bad4280d2143364716f7b486a5e1380d3c62486ac42fffc02`。

六文件包含原四文件有限兼容调整，以及两个 example 的 `Box<PatchParams>` 与 dispatch 解引用。Serde 线格式、传入 owner 的参数值、Cargo 依赖及历史身份门未改变。三处 legacy 风格诊断采用有理由的 `#[expect]` 保留；此前单独的双配置严格 Clippy 与 force-warn 审核已确认精确三个 span、两配置共六条原始诊断。本次八门不重复 force-warn，且**不声称这三个风格问题已结构消除**。旧失败、部分 nextest 消费与 root 指令取消的四文件任务均独立保留。

## 终态与证据保全

外层完整 stdout 12,184 字节、stderr 0 字节均完整持久化，终态确认未截断、无日志错误。保全任务 `1a2988ed551-d253-36fb` 在已观测过的精确 cgroup 路径确认该组已不存在；不是仅根据 leader reap 推断全组结束。随后只读重新核验 1,078 源文件并归档 55 件证据。没有运行额外 Rust 命令、模型、owner patch/restore，未复制 ELF，未修改源码或 Cargo 缓存。

完整归档在 `received_final/FINAL_REQUIRED_MATRIX_EVIDENCE.private.zip`，285,643 字节，SHA256 **5303013aff09d42a9edf842a6e9dc284f621c4d6ef4622669a4da4b6e456ed7b**。五块传输均绑定同一远端 immutable-read version，块 SHA、整包 SHA 及全部 archive member SHA 已核。实际最终结果 `received_final/extracted/run/RESULT.json` 的 SHA256 为 **97f006c091ddae0c2babaaa5a4a47f0b7b949cd5645e93cfddad8f47a3c012ac**。

保全 CPU 另计 **0.516095198 秒**，wall 1.530856817 秒，零子进程 CPU；该测量截止归档生成，最后 archive receipt 的 fsync/打印及解释器启动不含。完整传输工具原回执、collector 原请求、自然终态与原日志保存在 `received_final/ORIGINAL_TRANSFER_RECEIPTS.private.json`。之前四/五/六文件历史的索引在 `history_index_v1/`，本结果不覆盖它们。

可供 root 合入的最终六源原字位于 `received_final/extracted/source/`。当前没有生产部署、live 服务变更、训练、Actor、DP 或新权重候选；Git 合入与最终 Library 总包仍由 root 持有发布权限。

## 发布源码的完整绑定

根复核将远端提交 `285493065a23ac6dd5e54193cc827e3f08872f4b` 的 1,078 个对应 Git blob 与本地原字逐项核对，再只替换下列六文件；得到的 1,078 文件逐项等于已通过八门的完整 source manifest。本次发布对应实际受测源码。

- `src/mcp/mod.rs`
- `src/mcp/weight_gzip_tools.rs`
- `src/mcp/weight_saved_head_exact.rs`
- `src/mcp/weight_saved_head_screen.rs`
- `examples/weight_cohort_hia_owner.rs`
- `examples/weight_cohort_research_owner.rs`

源码通过 Git 分支 `research/wsp-integration-20261221-4f65` 发布。完整私有证据包包含八门原日志、旧矩阵失败、四文件部分测试被取消、五文件 Clippy 失败、六文件严格 Clippy/force-warn 前测，以及独立复核和保全回执。历史索引原字保留，其中最终任务的“运行中”是历史观察，由当前自然终态结果补充。

此包记录源代码和工具链身份，未打包 Cargo 缓存或整套依赖，因此不声称断网即可完整重建。本阶段没有训练、模型前向、参数候选或生产安装；代码资格不等于模型质量通过。
