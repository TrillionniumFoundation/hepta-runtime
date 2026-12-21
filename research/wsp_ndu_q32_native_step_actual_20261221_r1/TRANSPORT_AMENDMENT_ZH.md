# 执行前工作负载传输补充

原 496 案例与全部独立整数 oracle 仍固定在 `WORKLOAD.json`，SHA-256 为 `7536415de44a6b1a3674792741c5deb0070eaf33dca05e90fa0b0e3bd33aaf6c`。原 HIA 源码、方法、边界、候选数和所有案例均不改变。

静态 retain 原 WORKLOAD 时，工具因 inline UTF-8 上限 65536 字符而返回 INVALID_ARGUMENT；154376 字节原文件及其 88627 字节 compact 形式都超过上限。这次拒绝没有启动 Core 或原生执行，保留原拒绝回执。

执行前改为两个独立数据对象：`WORKLOAD_WIRE.json` 保留原 496 个 function/arguments 及 warmup/repetitions，按顺序且字值完全不变；8 个 trap 的 expected 继续保留，488 个普通返回的 expected 交给独立结果校验。`ORACLE_EXPECTED.json` 保留原全部 496 个期望。原始完整 oracle 文件已保存 Library。两个新对象均在正式 inline 上限以内，不改变 artifact profile 或访问配置。已读取的正式 workload schema 只要求 function/arguments，expected 可选；8 个 trap 继续明确声明。

已有相同 evaluator 的完整观测明确记录逐项索引、函数、参数、baseline/candidate 的原生实际返回和 VM 实际返回。本轮必须完整取回这些原始 observations，并用 `source/qualify_measurements.py` 逐项比对原冻结 WORKLOAD 的独立任意精度整数 oracle。校验先固定原 WORKLOAD SHA，并逐字重建和核对传输投影，再绑定实际 workload/context/Core/native 身份，要求全部 496 案例的四种运行记录分别为 488 个精确返回和 8 个 trap；缺失、顺序/参数变化、任意返回不符均不能通过。

只得到工具的 baseline/candidate 一致性或 VM 一致性不足以完成此事件；单独保存的整数 oracle 门仍是最终功能结论的必要条件。postcheck 不重新执行 Core、模型或原生函数。四份运行记录不自动等于四次实际调用，实际次数依原回执。这里拆分的是传输格式，不减少验证覆盖，也不取消独立期望值检查。
