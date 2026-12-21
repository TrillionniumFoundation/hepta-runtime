# NDU Q32 类型与舍入调用链的补充核对

本补充固定到 hepta-private-ci 提交 `7e6060e2290d126527565933ba74a50836990ed0`，只补齐独立静审指出的类型来源，不改写原数学说明或原静审结果。

`codex-rs/hepta-types/src/lib.rs` 声明 `mod fixed` 并导出 `FixedQ32`；对应 `fixed.rs` 定义 `pub struct FixedQ32(i64)`、`ZERO=0`、`ONE=1_i64<<32`，`raw()` 返回 i64。两个原文件均由 GitHub 固定提交读取，保存全文，并与 Git blob 身份核对。

这里有一个必须保持的语义区分：类型自身的兼容接口 `FixedQ32::checked_mul` 调用向零舍入的 `checked_mul_toward_zero`，其 profile 为 `fixed-q32-toward-zero-v1`；它不是本说明中的递归乘法。`codex-rs/hepta-ndu/src/recursive.rs` 明确调用本 crate 的 `mul_q32_ties_even`，而 `hepta-ndu/src/fixed.rs` 用绝对值、余数和平分奇偶检查实现最近偶数舍入。因此原说明使用最近偶数舍入、S=2^32 和 i64 原字，与实际调用链相符；不能把结论直接套用到使用通用向零接口的其他代码。

| 原文件 | 字节数 | Git blob |
|---|---:|---|
| hepta-types/src/lib.rs | 7350 | 388287159b3052df9311f670b6e1cb7db396d5d1 |
| hepta-types/src/fixed.rs | 3717 | 3c2674dce405fd20f254f5f1816654aae99d7c13 |

类型来源缺口已由源码关闭。原数学说明的固定路径、共同 discount、512 步、量化误差和非全系统范围保持不变。本次没有运行测试、模型、规划器或 HIA；原静审是对三份原源码及说明的审查，本补充作为另一个有日期的静态核验保存。
