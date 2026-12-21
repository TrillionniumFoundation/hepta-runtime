# Joint196 MCP 21 项资格：R1 编译失败保留

本事件真实执行了一次 `cargo test --lib joint196_`，在编译 lib-test 时失败，**21 项测试均未执行**。新增 MCP 路由的资格仍未闭合。此次不启动服务，不调用 HIA、模型、Actor、DP 或优化器，也没有修改生产文件。

## 实际阻断

编译器在 `src/mcp/weight_joint196_tools_tests.rs:37` 报告 `no rules expected '.'`。测试 fixture 的 `json!` 值直接以数组字面量接 `.iter().map(...).collect()`，触发宏的数组分支。后续最小修正是在原整个迭代表达式外增加括号，使其作为 Rust 表达式解析；测试数据、21 项断言、生产源和边界不变。这只是准备建议，本 R1 不重试。

完整 stderr 保存在私包；公开 `CARGO_STDERR_REDACTED.txt` 只将前两行的物理研究目录替换为 `<isolated_runtime>`，未改变错误文本。公开聚合同时保留原 stderr 的 647 字节和 SHA，以区分原件与脱敏文本。

## 执行与成本

| 项目 | 实际结果 |
|---|---:|
| Cargo 命令次数 | 1 |
| Cargo exit | 101 |
| Worker / outer exit | 2 / 2 |
| 测试执行数 | 0 |
| Cargo wall | 119.910947813 秒 |
| Worker wall | 145.482482220 秒 |
| Outer wall | 149.722028887 秒 |
| Reaped children CPU | 14.468387 秒 |
| Driver CPU | 7.603546476 秒 |
| Inner cgroup CPU，worker 终态采样 | 23.667403 秒 |
| Systemd inner 完成日志 CPU | 23.697 秒 |

上述 CPU 口径重叠，不相加；outer guard CPU 未单独测量。子进程最大 RSS 为 912,380 KiB，systemd inner memory peak 的日志显示为 303.4M，两个口径不合并。未触发资源限额或日志截断。

## 已保持的边界

执行前后 726 源、固定运行时、driver / guard / manifest 和两份原服务器的身份检查全部通过。原服务器各为 97,019,344 字节、SHA `79bd26cc712240abfb5e77fe0b3029e690e6459648dc02ae17847e95261a3eb5`。完成回执、完整日志、原 key 和失败状态全部保留。没有自动重试或重放旧 unknown optional audit。

本事件保留此前已完成的 11 项核心资格，并增加一次失败的 MCP 集成编译成本；不能将旧 11 PASS 迁移成新 21 PASS。原 722 基座、3 个修改集成文件和4 个新文件构成固定726闭包。完整原源和执行前授权已先行存储；完成私包绑定源、协议、原始终态和传输回执。

新接口仍是受限 host planner / exact linear checker 的软件接入。`production_enabled=false`、`quality_admission=false`；不将缓存研究值当作新 world 收益，不将 host rational checker 当作 HIA 原生求解器。
