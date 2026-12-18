# 已保存 BP4：原生 Q147 head 与 first-legal argmax 的完整验证

## 实际结论

在固定的 161 个世界、71,433 个状态上，原生 HIA 顺序 binary64 head 的 214,299 个 Q1/Q2/Q3 分数逐字等于独立整数 IEEE 舍入参考，随后原生 first-legal argmax 的 71,433 个动作全部等于保存的 BP4 动作。

**旧 OpenBLAS 与新顺序 head 有 162,577 个分数字不同。** 本实验明确采用新的顺序乘加合同，不能称旧 Actor 逐位等价，更不能据此宣称模型收益提高。该实验没有生成新状态、运行 Actor、优化参数或执行价值 DP。

| 项目 | 原始回执中的结果 |
| --- | ---: |
| 完整世界 / 状态 | 161 / 71,433 |
| 原生 head / argmax 调用 | 161 / 161 |
| 独立整数逐字分数验证 | 214,299 |
| 旧 / 新分数字不同 | 162,577 |
| 顺序参考不一致 | 0 |
| 旧结果违反 gamma100 S | 0 |
| 新结果违反 gamma100 S | 0 |
| 旧新差违反 2 gamma100 S | 0 |
| 固定 terminal / legal mask 不一致 | 0 / 0 |
| 保存动作不一致 | 0 |
| 完整 worker 墙钟 | 165.54749028710648 秒 |
| 外部监督墙钟 | 166.16301489202306 秒 |
| worker 峰值 RSS | 37,616 KiB |

其中 `gamma100 = 100 / (2^53 - 100)`，`S` 是 48 项精确乘积和独立 bias 的绝对值之和。旧 OpenBLAS 结果按实际保存字验证该界；本实验没有假定其内部归约树或 FMA 次序。

完整整数参考执行 10,286,352 次模拟乘法、10,500,651 次模拟加法及 10,500,651 项精确实数求和。165.55 秒包括这项验证成本，不能当作 head 推理速度或相对训练加速比。

## 输入与数值合同

完整 BP4 checkpoint SHA256 为 `1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134`。H49 来自原已保存 migration 文件；已逐 F32 字验证其依赖的 w1/b1 与 BP4 相同。BP4 的 B49 确实有差异，修订后的封套如实记录该事实；H 不依赖 B。

新 head 将前三行各 48 个 F32 权重精确扩大成 F64，对保存的 H48 按索引顺序执行 48 次独立的 RNE 乘法和加法，最后独立加 bias。H49 的末列 +1 仅用于存储与精确数学核验，不能改造成 49 项 BLAS 点积。

Q0/Q4/Q5 和 legal mask 原样取自原 BP4 replay；它们没有由本 head 重新计算。`output/INPUTS_FROZEN.json` 绑定完整 checkpoint、原 master manifest、world index、每个原 replay / H / graph 源 SHA、完整 head wire、旧 argmax wire 与 expected actions。在首次模型内核加载前，全部输入已冻结。

本实现使用此前已通过的真实 HIA SSE2 内核与整数位 argmax 内核，本阶段没有编译或链接：

- head ELF：`a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d`。
- argmax ELF：`d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24`。
- 结果 protocol：`1415b93e2518a20f69b5dac651eaec0a0fd52c60c3b4a58c3388069738a4c29c`。
- 全部动作 SHA：`2fdea4188c14e79ffc9ed142061c34dc3d75a4005c1b008c03ec64982c9801f0`。

## 失败历史与资源

第一次 phase2 在调用内核前拒绝，因为额外前提错误地要求 BP4 的 B49 与迁移 checkpoint 相同。原回执完整保留，实际 native 调用为 0。经独立审阅，第二次只将这一检查收窄为 H 所依赖的 w1/b1，完整 BP4 与终端来源仍各自绑定；数学、动作门、内核及预算未改。完整 diff、第一次 protocol/result/supervisor 和修订说明均在 `source/`。

本阶段历史尝试数为 2，累计 native 调用 322，编译/链接/Actor/优化/DP 均为 0。worker 单核 CPU 硬上限 180 秒、AS 512 MiB，监督进程 CPU 硬上限 10 秒，整体墙钟上限 240 秒；实际未超时。原生失败、超时或未知状态没有触发自动改预算重跑。

## 证据与边界

`output/RESULT.json` SHA 为 `7012382ede07d1c3d89c4bd6ded61c6f28d5067988928e613d3bcfbd7a2c1fc5`，`SUPERVISOR_RESULT.json` SHA 为 `bc070bb23e31784bdf5bfef9819afcc890959afeb0d22b44f4b96e3cf802bc41`。`CALL_RESULTS.json` 保留每次返回值、canary、输入不变、MXCSR 恢复与输出 SHA；每个 head 输出 SHA 均与随后 argmax 输入 SHA 相同。`WORLD_RESULTS.json` 保存全部 161 个独立世界的完整检查结果。

公开 Library 包 `HeptaRuntime_F64_Head_Saved71433_Public_Evidence_20261218.zip` 为 342,769 字节，SHA `ce28f85a052fab71b4c6f0018730f146295d04a0c3c6e40daea379547f327d7d`。Git 中 ELF 用原字节的 base64 文本保存；Library 包包含原 ELF。完整私有原件包已在原主机生成，为 23,184,559 字节、1,160 个成员，SHA `5ea370f45703ba6877ef6ce31db90b58206499513e0be2c26f66ba9240c06396`；checkpoint、H 和完整 score wire 不公开到 Git。其 Library 传输资格单独记录，不能把远端打包完成写成本地持久保存完成。

本资格只闭合 **已绑定 BP4 Q147 参数 × 已保存 H → 新合同的原生分数 → 原生动作**。原生 body/tanh、Belief 与终端值生成、参数到完整 Actor 的绑定、生产 generation/adoption、完整质量门仍不在本实验结论内。生产 v9 合同和线上 incumbent 未修改。
