# 故障资格真实完成与两次正式事务待审状态

先行单次资格已完成：原 H `1a29ee28b56-d253-beee`，durable exit 0，完整 stdout 400 B、stderr 0 B。冻结协议为 `4d05c7c452c108f1f96ae58352fed98327ffa8298228b83a8903c39fd5b6fc14`，源码没有执行后变更。

唯一 fixture 在真实 HEAD replace 后注入一次 fsync 异常；实际磁盘已为 generation 1，控制器内存被明确设回 generation 0。共享恢复函数按磁盘 HEAD 恢复到 generation 2，最终完整父 toy bytes 相等。RESULT 为 1,470 B，SHA `8c0c8d41f354dcae5270ed143ca49d81cafe1effd417a4c02d2e063eaec267bd`。五个全部输出已原字回收，共 1,938 B；Writer 预扣 2,662 B 包含被替换的临时 HEAD 字节。65 B once claim 与 H 日志分列。

终末 post-artifact-fsync CPU 为 0.052707316 s、wall 为 0.020100602007005364 s。最终 stdout flush 后仍执行固定预算门，原 durable0 确认其通过。Python CPU 从进程开始计，wall 从 main 开始计，故 CPU 可能大于该 wall。0 原生、0 MCP、0 模型调用，没有科学数组输入。这只验证已知可捕获异常窗口，不提升为任意崩溃/断电/并发写者保证。

全部原件位于 `slot_fault_qualification/`：`H_ORIGINAL_START.json`、`H_ORIGINAL_TERMINAL.json`、完整 stdout/stderr、`downloaded_output/` 五件、`FULL_OUTPUT_READBACK.json` 与原 create-only stage/readback。没有重跑资格。

两个真实 case 的协议现在位于 `cases/*/PROTOCOL_COMPLETE_DRAFT.json`。相比原 DRAFT，仅增加四份真实资格原件的 pin/输入，并将相应待填标记收口；七份运行源、科学输入、原 ABI/资源均未变。两份仍 execution/native-load false，尚未运行真实参数事务。

| Case | 完整待审协议 SHA-256 | 已钉输入 |
|---|---|---|
| original_qp | `8bda4012ffc1723c0f2127bf019e83a65cca9ff881559396c45b5a6d76fbb5ab` | 34 件 / 1,135,397 B |
| exact_repair | `d56c83f5421c46667dbda1776339b99974ce8754dc5fb6d308471941a6a8d11f` | 34 件 / 1,149,322 B |

资格四件共 8,148 B，低于预留 64 KiB。实际事务在任何 native/MCP 调用之前按原 H、日志、RESULT 及 exact common/slot SHA 核验这四件。只在完整源/协议最终审阅通过并对全部源输入 create-only stage/全文回读后，才可按两个不同的唯一请求顺序执行；首个机制失败或 UNKNOWN 停止后续，不自动换 key。两 case 的原科学质量结果不预填到接受布尔。
