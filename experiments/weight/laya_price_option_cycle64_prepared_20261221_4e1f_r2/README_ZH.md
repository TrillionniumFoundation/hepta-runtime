# 原 32 条 PRICE 输入：固定选项循环置序的完整模型诊断（准备稿）

本方案只准备一次最多 64 个完整前向：先按原顺序执行全部 32 条 NOOP，全部通过原保存值的数值门后，再执行同 32 条输入的一个固定选项循环置序。不训练、不改权重、不拟合校准器、不新增候选、不读取 480 行来选择操作，也不产生订单或生产晋升。当前没有 root release、远端 staging、资源准入、模型加载或本次前向。

## 为什么需要这个实验

此前原始末层读出在已曝光 480 行为 28/480，固定训练先验为 193/480；旧 32 行的去选项均值和上游投影诊断显示固定选项成分很强，但不能单独判断完整编码器是否主要响应选项文字、序位或状态。本实验直接测试原模型对一个确定的选项顺序变换是否保持 canonical 类语义下的一致输出。

它不能独立分离绝对位置、邻接上下文、选项自身文字三个因素，也不能证明行情字段有用或无用。一次固定循环没有随机化推断含义；32 个历史行是配对统计单位，不把七个选项、两个条件或特征维度当独立样本。不会给置信区间、p 值或泛化结论。现有 32 条训练标签已曝光，标签只用于这两个预先固定条件的描述性评分，不称标签盲测。

## 完整输入和逆映射

源是原 72 行 capture 中索引 0..31 的 PRICE 记录。每行保留原五个整数/布尔输入、两层 PRICE 激活、两层 ACT 激活与原 logits/probabilities；不打开原 ACT 索引 32..71 的记录。原 manifest 和 STARTED 的摘要包含原完整 capture 的身份，并不等于重新读取或复用旧 ACT 监督。历史 PRICE receipt 中 `parent_correct` 等字段随 JSON 被解析，但不进入新的监督、指标或输入。

原输入是实际调用 `encode_rows` 的 `max_len=1024, head_max_len=256, truncate_left=False` 路径，不是默认 512/192。原第一条长度 381，其余 31 条为 832–846；这里长度差异不被解释为截断。

| 内容 | 原位置 / 处理 |
|---|---|
| 指令及其分隔符 | `[0:49]` 原字节不变 |
| 七个完整选项片段 | `[49:60]`, `[60:76]`, `[76:91]`, `[91:106]`, `[106:121]`, `[121:137]`, `[137:149]` |
| 原 marker 位置 | `[49,60,76,91,106,121,137]` |
| 固定新 slot → canonical 类 | `[1,2,3,4,5,6,0]` |
| 新 marker 位置 | `[49,65,80,95,110,126,138]` |
| canonical 类 → 新 slot | `[6,0,1,2,3,4,5]` |
| head 结束分隔符、全部状态和最后分隔符 | `[149:]` 原字节不变，状态起点仍为 150 |

每个片段连同原选项文字和原编号一起移动，不重标号、不重新 tokenize、不改变状态 JSON 或标签。NOOP 直接使用原 token 字节；CYCLE 仅拼接上述完整整数片段并更新七个 marker。全部 32 行已在纯 stdlib 准备阶段检查输入 SHA、固定结构、片段保存及逆变换逐字恢复。模型输入仍为原五键，不启用现有源码中另一个 parallel-layout 接口。

PRICE 的实际预测先在原 slot 顺序取 first-index argmax，再用 `ORDER` 映射到 canonical 类；并列最大不能改为在 canonical 顺序重新打破并列。逐行保存原 slot 预测和全部 canonical 最大并列类。CE/Brier 等分布指标先把 CYCLE 的 slot logits 用逆映射回 canonical 0..6，目标标签保持原类编号。指标同时报告 canonical 对齐与相同物理 slot 对齐，避免把固定 slot 输出误称为语义保持。R1 准备源码/包永久保留，R2 只修正这一执行前计分边界，尚无模型运行。

## 固定模型和数值前提

模型仍是原 HF revision `e4e9ddf21a7b1903b7acffd8814ad4307bf63a67`，base 文件 SHA `9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204`；最新研究候选 `8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a` 的 9,988 字节 adapter SHA `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。该固定研究身份不被称为此刻线上选中的模型。

原 9,572 字节 parent adapter SHA `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73` 用于重建原 norm anchor；保留原 `restore_parent(...,allow_scorer_only=True)` 后恢复 latest 的顺序、原未合并 LoRA 前向、original `ResidentDecisionCell` 和 `load_verified_laya`。

运行前绑定原训练 job 的 122 个源码文件和实际 base manifest。新增数值门逐项核对原保存 runtime：Python 3.14.4、Torch 2.13.0+rocm7.14.0、HIP 7.14.60850、NumPy 2.4.1、gfx1150、线程 2 / inter-op 24、affinity、matmul/后端设置及九个关键数值文件的 505,154,372 字节与 SHA。执行后再次全量 hash 九文件并核已读输入 stat 不变。这是原观察范围的身份绑定，不是完整动态库闭包或事先的逐位数值保证。

原 loader 会构造 tokenizer 一次，但本事件不调用 tokenizer encode。原三个 LoRA wrapper 仍有三个固定 CPU Generator 初始化，种子 20261007、20261008、2026100801，之后全部恢复冻结 factor；不能把整个事件称为 RNG 调用零。没有抽样世界、随机选项或新的种子选择，实际 forward 前后检查默认 CPU/GPU RNG 字节不变。动态 native RNG 算子次数不观测，不用诊断 profiler 冒充计数。

## NOOP 门与 64 次上限

每条 NOOP 是原完整模型的一次 `eval` / `no_grad` 前向。四个原 pre-hook 仍捕获 `scorer.1` 输入 `(1,7,768)`、`scorer.3` 输入 `(1,7,768)`、`act_head` 输入 `(1,772)`、`act_head.2` 输入 `(1,256)`。保存原五输入、四激活、PRICE/ACT logits 和 F32 raw probabilities；另外保存 canonical PRICE logits/probabilities。

对于原七份浮点参考 `scorer1_input, scorer3_input, act_input, act2_input, price_logits, action_logits, raw_price_probs`，逐元素要求

\[
|y-y_0|\le 32\,2^{-23}\max(1,|y_0|).
\]

并要求原 PRICE argmax 完全相同。每条保留 max error、误差/容差、F32 相同词数和全部实际输出。第一次失败即停止，不改阈值、不重复该行、不开始 CYCLE；即使只完成部分 NOOP，也保存真实 started/returned/completed 计数。只有全部 32 条通过，才按原 32 行顺序执行一次 CYCLE，每条也保存全部输出。最多 64 完整模型 forward，无额外 warmup 或探测 forward。

执行前后核六个 factor 字节、原 `cell.assert_frozen()` 的全部冻结 parameter hash、所有已注册 buffer、原九个 head/anchor snapshot 和 norm 不变。snapshot 原数据 2,384,908 字节。这是本次实际模型状态不变的验收，不构造新编辑 artifact。

## 预先固定的描述性输出

两条件各报告 canonical raw correct、预测直方图、F64 softmax CE 与七类 Brier。F64 评分只读取本次已保存 F32 logits，总 64 次，不替代保存的原 F32 softmax，也不执行部署校准。逐行报告预测改变、错转对/对转错、PRICE logit 与 X/H 的 canonical 和同 slot SSE；另报告逐行去七选项均值后的两种 SSE，防止共同特征主导相似性。

ACT 仅报告 pooled CLS、四个 PRICE 统计和原 ACT logits 漂移。**没有 ACT 正确性目标：ACT truth/accuracy/cost 全部 null，不复用旧 parent 正确标签，不强制 ACT，也不将顺序改变产生的输出作为行动许可。**

## 原资源准入与持久 owner

保持原 heavy-worker lease、原 wrapper/guard/三份 trainer unit 配置的 pinned 字节、manual hold、原 value-priority 和 viable-pending-evaluation 优先级。原 8 GiB host 可用内存与 full memory PSI 门在取 lease 前后各检查一次；运行中的 pump 只检查输出/时间，资源隔离由整个 owning cgroup 维持，不声称持续重复原新-worker 内存准入。

| 限额 | 固定值 |
|---|---:|
| worker RLIMIT_CPU soft/hard | 180 / 181 秒 |
| worker wall（owner pump） | 180 秒 |
| unit RuntimeMax / stop grace | 240 / 15 秒 |
| outer 等待上限 | 265 秒，另保留 5 秒 client cleanup |
| 建议原 h 外层 hard timeout | 285 秒 |
| owning unit MemoryMax / CPUQuota | 6 GiB / 150% |
| TasksMax / Nice / CPUWeight | 96 / 15 / 10 |
| 初次 GPU free gate | 3 GiB |
| GPU 进程 RLIMIT_AS | 不设；保留原 ROCm 映射与 whole-unit MemoryMax |
| worker 单文件 RLIMIT_FSIZE | 32 MiB |
| 原 whole-output / GPU cache / combined log cap | 192 MiB / 128 MiB / 1 MiB |
| capture content/control/单文件 cap | 15 MiB / 1 MiB / 1 MiB |

64 条的原与 canonical raw tensor 合计恰为 **3,873,728 字节**，再加 2,384,908 字节 head snapshot、逐行 JSON、摘要和原有 bounded cache。精确输出上限由原 Evidence 和 owner 的实际文件扫描约束；不把计划字节当实际已产生。worker CPU、controller self/reaped-children CPU、outer self/wall 和最终 cgroup/usage 各自保留，不能把 worker CPU 上限称为整个事件总 CPU 上限。

原 owner 还保留 parent-death guard、subreaper、整进程树 cleanup、原 fatal-native hold。若派发 disposition unknown，保留原事件身份和 lease/hold，不换 key 重放；本方案不启动、暂停或清理任何生产服务。

## 云资源边界和冻结步骤

已只读核验的正式 Colab public `research-3600s-128m-v1` 不扩大私有输入协议。正式 `colab_private_protocol.py` SHA `c0b0e80b5441697b507425872ba8c7ca3fc1e0751b1f682f13ffc44458a38aae` 仍固定 private CPU 60 秒、CPU 45/46、AS 1 GiB，总私 input 8 MiB；provider 对 private job 明确要求该 60 秒 profile。因此本准备使用 Pocket4 原 ROCm 路径，不把私有 state/adapter 嵌入 public source 绕过合同。

下一步先供 root 及独立审阅者核完整八源/424 输入/方法/差异，再发布固定源码、生成唯一新 request、逐字 create-only staging 和 Library 最终 prelaunch。只有另行 root release 才能启动唯一 owner。准备中的 `approval=NOT_RELEASED`、缺少 publication 和远端路径不是已完成准入；当前模型加载、NOOP、CYCLE、订单和 GPU allocation 均为零。
