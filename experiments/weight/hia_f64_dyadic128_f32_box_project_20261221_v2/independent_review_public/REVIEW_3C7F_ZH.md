# 首轮原生 dyadic128 盒投影审查：暂不准入

冻结协议：`3c7f7d0d87e6c724fbed5189dbaee8ba21cde5005a94f7d7a28df737b729193a`。

冻结 HIA：`c4c7a8590a595c9050266006492e500fac012bb658c27b2f048fe6f66406eaf3`。

结论为 **BLOCKED**。端点、精确半径、最近偶数、容量及全部冻结输入的独立数学核验通过；下面两处控制链必须在唯一 native 执行之前修好。当前仍是 0 assembler/native/model。完整首轮协议、源、driver、模板快照已保留 `input_review_v1/snapshot_3c7f/`。

## B1：导出入口把空盒 8 改成内部错误 7

`box_kernel.py::emit_coordinate` 的 `lo < ux` 失败正确返回 8；但 `emit_entry` 的 `project/one` 使用 `checked_call('box_project_row',...)`。冻结的 `limb_primitives.checked_call` 对任何非零返回都执行 `guard(...,7,...)`。生成的 HIA 也已明确发射这条控制路径：调用 row 后只判断是否为零，失败跳 `error_7`。

因此所有预定空盒执行都将得到 7，无法满足 driver 的 expected_return=8。应采用现有 `validate_one` 相同的显式 status 分支：零则继续，非零原样返回。保留完成标志最后写入的逻辑，不对输入、目标状态或预算作适应性变更。

## B2：worker RESULT 解析及 schema 错误可能绕过终态保存

`launch_once.py` 中，主 try/except 结束后才读、parse `worker/RESULT.json`，并在无保护区域调用 `worker.get` 和 CPU 值相加。截断 JSON、顶层数组、非数值 CPU 等会在写 `LAUNCH_RESULT.json` 之前再次抛出。当前缺失 CPU 字段默认为 0，结果未验证 schema、failure 字段及固定完整计数；结果字段为 NaN/负数/字符串也未得到统一拒绝。它们不应变成有效结果，更不能被解释为 0 成本。

最小修订：受保护地读取/解析并保存 raw pin；验证顶层 mapping、schema、布尔 passed、failure 形状、有限非负 CPU/时间及非负整数计数（排除 bool）；任何错误记录 `parse_error`、`work_accounting=unknown` 并仍写父终态。准入须要求异常字段为空、子进程已回收且 exit=0、完整有效结果、44 对 intent/return、132 对 fegetenv、44 对 fesetenv、1 对 ELF load 以及预定 4 正常/33 结构/7 空盒作用域。未完成、计数不匹配或 RESULT 缺失保留 unknown 与已持久化 intents，不能补写 0。

对失败结果可以保留已知的合法计数与原始回执，但不得从失败状态推定没有做工作。建议纯合成检查截断 JSON、数组、缺字段、NaN/负 CPU、bool/负计数、unmatched intent、failure 与 passed 矛盾，以及正常完整结果；不需要运行任何 HIA 来验证这些控制分支。

## 两项口径校正

1. `SOURCE_ORIGIN.json` 的 generate_box.py prepared 身份仍是导入路径修正之前的 1555 字节版本，而冻结实际文件为 1655 字节、SHA `7cdf7cb80a46280c804fa251a933a13e94d72716fda8d3fd9533d8de77ea9454`。protocol 的实际 pin 正确，失败原件也存在；最终 provenance 应明确更新当前身份并保留旧项，下一次 row 状态修订后的 kernel 身份也应同步。
2. launcher 的 worker_counters 列表仍包含 worker 不会生成的 `fixture_wire_encoder_calls`、`positive_reference_evaluations`，因而落成 null。应记录实际 COUNTERS 字段，例如 `reference_projection_evaluations`，并区分已知 0 和未知。它不是新增科学工作，但影响成本可读性。

## 已通过的独立部分

230 pins、67 AST、44 组输入全核。独立算法从 IEEE 指数与整数除法直接构造端点，不导入作者 rank reference；4 组/1360 坐标完整预期字节全同，7 空盒以及多行中的 1 个前缀合法坐标已确认；原 parent147/R3 查询与精确 eta 全字绑定。见 `MATH_REVIEW_ZH.md` 和 `input_review_v1/RESULT.json`。

修订时不必重新准备输入或再次计算这些数值。只需保留本冻结版本，修控制源及 provenance，重新符号发射一次并记录额外发射成本，生成新冻结协议；审查只核差分与未变 pins。原 v1 源和资格记录应保持不动。
