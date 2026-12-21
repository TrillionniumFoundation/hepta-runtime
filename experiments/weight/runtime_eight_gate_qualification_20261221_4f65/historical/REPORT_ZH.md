# Runtime 资格历史与失败保全

本文件索引已完成的历史执行，不把当前六文件源码的最终八项资格提前记为通过。当前最终任务是 `1a2983dd187-d253-33a2`，最后保全的状态在 2026-12-21 11:16:52 UTC（06:16:52 EST）仍为运行中。最终任务的终态、完整日志和成本另行追加。

## 已完成的四条执行链

| 独立源码与任务 | 实际结果 | 已保存 CPU 秒：父进程 / 子进程 | 实际墙钟秒 |
|---|---|---:|---:|
| 原 repair-v2 完整八项矩阵 `1a297b69e13-d253-2e98` | 八项全部执行；两配置 Clippy 均失败，其余六项通过。整体不合格 | 7.313837537 / 3417.394210 | 5704.451304 |
| 四文件 lint 修订 `1a29810a4e8-d253-31de` | fmt、check 通过；Clippy 在 HIA owner example 发现新增大枚举诊断；随后 nextest 在 root 明确停止决定下取消。其余四项及额外审计没有执行 | 1.884189314 / 970.586167（已观察值，保留部分未知消费标记） | 708.149459 |
| 五文件严格诊断 `1a29827396c-d253-32cb` | 两配置 `--keep-going` Clippy 均失败，定位 research owner example 同型大枚举。没有运行额外 force-warn 或完整矩阵 | 1.465039795 / 144.169826 | 95.778141 |
| 六文件严格诊断 `1a298315f06-d253-332a` | 两配置严格 Clippy 通过；额外 force-warn 审计通过，精确匹配三处保留诊断跨度 | 1.123270092 / 150.359425 | 97.917748 |

上述时间取自各原始 RESULT，不包括这些结果写出后的最后 fsync/打印开销。父进程和子进程分开列示，子进程中的嵌套指标不可再次相加。这里报告资源消费，不把它换算为未取得的货币账单。

## 原始 nextest 完整性与取消范围

原 repair-v2 的保存日志确认：all-features 执行 2938 个测试，2938 通过、47 skipped；no-default-features 执行 2893 个测试，2893 通过、35 skipped。这些是原 repair-v2 的结果，不能直接替代六文件最终源码的 nextest。

四文件取消任务的日志显示 1097/2938 项已运行：1096 通过，1 项收到 SIGTERM，47 skipped，1841 项因信号未运行。该项 SIGTERM 不能当成自然完成的测试断言失败，也不能把取消后的矩阵视作完整。原进程回执、停止原因、取消前快照、完整取消后 stdout/stderr、阶段日志与全组终止证据均保留。其 `unknown_partial_preserved` 标记未改写。

## 六文件修改的边界

原八文件 mutation owner 的字节、Cargo 与依赖、历史 journal 身份保持不变。四个文件处理有限的 lint 兼容问题：模块范围和 Gate 范围的带理由 `expect`、等价的整除判断、删除无调用的测试参考 receipt 方法及其 import。两个 owner example 分别把 `PatchParams` 放入 `Box` 并在 dispatch 解引用，Serde 线格式和传给 owner 的值保持不变。

三处 legacy 风格诊断并未结构消除；它们由明确的 `expect` 保留。额外强制诊断核验的完整跨度为：

| 文件 | lint | 行跨度 | 列跨度 |
|---|---|---|---|
| `src/mcp/weight_artifact_f64_gzip.rs` | `clippy::large_enum_variant` | 45–61 | 1–2 |
| `src/mcp/weight_artifact_f64_gzip.rs` | `clippy::type_complexity` | 280–285 | 6–3 |
| `src/mcp/weight_gzip_tools.rs` | `clippy::large_enum_variant` | 213–240 | 1–2 |

保存的 JSON 编译日志为 403853 B，包含这三处唯一跨度的六次 target 发射，无额外 warning/error。精确跨度不会因同一文件出现同型 lint 而被集合折叠掩盖。两个 example 的大枚举由 Box 改动处理，不增加 expect。

## 当前最终八项资格

最终协议绑定 1078 文件的六文件源码快照，使用已审查的独立 driver、唯一执行键和串行缓存。顺序是 fmt、all-features check/Clippy/nextest、no-default check/Clippy/nextest、all-features release bins/examples。资源和原始 flags 不变，不设置 `RUST_MIN_STACK` 或其他栈覆盖。任一必需阶段失败，driver 立即保全实际前缀并停止后续阶段；只有完整八项均通过才能给出 PASS。

此前六文件 force-warn 日志只在前置准入时重新解析，不重复编译。该前置结果不能替代最终矩阵中的任一必需门。原四文件、五文件任务也没有重复启动。

## 可复核材料

本目录 `RESULT.json` 索引四个原始 RESULT、逐阶段日志指纹、原始 nextest Summary 行、真实 CPU 与墙钟信息；`INPUT_PINS.json` 列出 26 个核对原件。`../build_history_index.py` 是本次纯归档脚本，`TOOL_RECEIPT.json` 保留实际执行回执。该脚本只读取保存证据并计算文件 SHA，新增 Rust 命令、模型调用和 owner 调用均为零，归档核对 CPU 为 0.035928352 秒。

完整取消后私包位于 `pocket4_audit/runtime_lint_qualification/post_cancel_capture/POST_CANCEL_COMPLETE.private.zip`；五文件失败私包位于 `pocket4_audit/runtime_five_qualification/FIVE_CLIPPY_FAILURE_COMPLETE.private.zip`；六文件严格诊断原件位于 `pocket4_audit/runtime_six_qualification/received_clippy_terminal/`。历史大 ELF 仅绑定其 SHA，不重复放入私包。
