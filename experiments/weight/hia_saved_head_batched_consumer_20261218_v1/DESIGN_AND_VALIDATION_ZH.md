# 已冻结保存状态的分批原生 head 消费

## 具体缺口与来源

已通过 MCP 的基线是 hepta-runtime `d1ff33b7ac20ed5221a2093a84f5268f8a0cc0e7`，其已构建 676 源清单 SHA 为 `a3b00bee9fa1bfde5b32c498bcf1af36186ea3edf486ac598d15532bd6624339`。实际格式化 `weight_saved_head.rs` SHA `44d546ca855e1ae3ce9b3b7f68876defa0769c29f5bf68b9a6bafac57c86b0cf` 在 native screen 完成后同时拒绝 `prepared.unresolved > 2048`；`weight_saved_head_data.rs` SHA `28b372192b2d0fff08b8ac82dce64a21cff85f20b177a15df1f2e2e759726b16` 也只在未决总数不超过 2048 时打包一份 head 输入。这两个消费者条件使原 T 的 5,970 未决行无法通过同一入口。

本轮不改变合格的 Gamma34、head、argmax ELF，不改变原 head 顺序 binary64 乘加及独立 bias 的数值合同。单个 head/argmax 仍最多 2048 行。此前完整 T 策略已通过保存 Actor 动作对账；这里只增加同一 MCP owner 的批处理资格。

## 来源与固定策略

完整 BP4 checkpoint SHA：`1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134`。

完整 T checkpoint SHA：`6641175e1ba2f967709db2db7ca8f0c0ea79f994bbafc133ba20f93d4fc9fefe`。

已知 T 完整 71433 字节策略 SHA：`e167f733f4bcad5c8ac0d46cccac6ad384d21d7d8248a50249f1f48a68180fd5`；原稳定掩码 SHA：`5661344b39cc2cf9fff232b567d65234ff1374a7205e6ed30a7716f9298a2e14`，稳定 65463，未决 5970。来源是先前唯一 8-call 结果 `9afea4e1ba0a659aa93ca99699937957089febd58c277f16e05b820f528a1366`，协议 `4587e6e1bad8b81e1d65a1ff0b389e6699b4de3e63f3af030b0f8be180e58679`。输入 manifest `27ce694c5890e148659c571ae184ed78b11cf9e64672a0febcb876abbd19d9ff` 已绑定完整模型、H/terminal/mask、原 Actor 策略和各批次。

运行时不消费外部 stable mask；仍执行原生 Gamma34 的全部 18 批。原掩码只用于固定资格对账，不用于选择新候选。

## 顺序、范围与预算

1. 原准备流程完整核对 161 世界、71433 状态、全部 checkpoint/header/body/B、原 H/terminal/mask、实际旧 BLAS 误差资格，然后冻结 18 份 screen 输入。
2. 每个成功 screen 只在完整输出及原动作检查通过后追加有序 stable flag。
3. 全部 stable flag 完成后，以原全局状态顺序提取未决 ID，按 2048 连续切片。每批保留未决序列 offset、全局 ID 列表、完整 147 个 F32 参数和原 H/terminal/mask 原字节。全部 ID/wire SHA 先写不可变 prepared.json，之后才允许第一候选 head。
4. 总未决数最大只到固定 71433；最多 35 个 head 批。调用上限是 `18 + 2 ceil(n/2048)`，全域最大 88。T 是 `[2048,2048,1874]`，完整调用数 24。
5. 请求预算接受整数 0..88。0..17 在 screen 前拒绝；18 可完成 screen 后拒绝；每个 head 开始前必须同时预留该 head 和随后 argmax 两个名额。奇数预算不启动仅有一个名额的半对。预算 20 对 T 允许首个完整 pair，随后第二批开始前失败并恢复父版。这是明确的有界前缀预算语义，不声称总预算不足的请求零计算。
6. 每批 response 必须按预定 index、offset、完整长度、原 terminal/mask、整数 first-legal 规则通过。先验证整批，之后才修改内存策略。重复、乱序或末行失败不能造成该批部分写入。
7. 只有全部批次与全部未决行完成，才写完整策略并比较预声明策略 SHA。失败前缀不写 policy.json 或作为 selected candidate 返回。

call_counts 扫描范围扩展到 88。原 journal、effect fence、immutable owner 和 inverse 保持不变。started 但无 outcome 的同 key 请求仍只做同一 inverse 对账，不重复未知 native；inverse 校验完整 BP4 SHA 和恢复 generation。request/policy/result schema 变为 v3；实现身份新增 batch 源文件。

## 最小验证计划（尚未执行）

### 定向编译与五个宿主测试

仅一次 main build、一次 filtered test build，复用原 desktop offline/locked Cargo target、Cargo.lock、rustc/cargo/nextest。只运行五个新宿主调度/打包测试：最大域及 2048/2049/5970 边界；稀疏全局 ID 跨批保序与完整参数打包；乱序和末行失败的整批原子拒绝；完整 pair 预算截止与不完整策略门；完整 scatter、稳定行和末个全局 ID 保留。测试使用人工 ABI 输入，不调用 ELF、Actor、oracle、DP 或优化器。原五个 Gamma34 ABI 测试和此前 71433 整数误差验证均不重复。

构建执行协议将在一次源复制/格式化后的完整 678 文件 SHA 清单、原工具链 pin、硬资源限制和唯一身份齐全后提交。当前只有源码和静态差分，0 编译、0 测试、0 native。

### 一次 MCP 八调用矩阵

固定顺序：BP4 noop anchor；T Q147 cohort；预算 89 的入口拒绝；预算 24 的完整 T；同 key 内容漂移拒绝；成功同 key 重放；预算 20 的实际第一 pair 后拒绝并逆恢复；该失败同 key 重放。

实际 consumer 预算共 36 screen、4 head、4 argmax，即 44 native；142866 screen 行、8018 head 行（5970 完整 T 加失败前缀 2048）。额外 3 个原 cohort patch 导出：noop anchor、T forward patch、partial-budget inverse。成功分支逻辑推导的 descriptor parser 5 次、snapshot parser 4 次，共 9；必须与真实 native receipt 计数分开标注。1 session、8 tool calls，initialize/catalog 另计 2 JSON-RPC。

正向结果必须等于原 T 全部 71433 动作和原稳定 mask。预算 20 必须恰好记录 call0..19 返回，后续无 started，无 policy，恢复全部 17592 字节 BP4。两个 completed replay 都返回相同冻结 outcome 且不增加 call journal。prepared/policy 实际 JSON bytes 必须小于既有 512 KiB。

实际 MCP 须待真实构建 binary pin 和完整 driver/资源封套另审。拟复用既有单核 100% cgroup、2 GiB memory/AS、每进程 CPU90、service240s+5s grace；CPU90 是每进程，不是整个 session 累计上限。实际 cpu.stat 与 memory.peak 原件必须保留。

## 结论边界

本轮不产生新 checkpoint 选点，不重跑 Actor、dot oracle、value DP、梯度或优化。它检验固定 T 在保存 H 上的 MCP 消费、顺序和事务语义。原 T 的 training/planning 结果只引用，quality_admission 保持 false。不宣称整个 Actor/OpenBLAS bit 等价，不增加新的模型质量或泛化证据。生产 incumbent 不变。原 34 状态闭包原生复核暂保留为后续方案，不在本轮并行增加实验。
