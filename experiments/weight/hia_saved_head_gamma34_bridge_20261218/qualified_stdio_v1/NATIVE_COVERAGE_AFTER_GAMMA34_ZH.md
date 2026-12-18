# 当前研究消费者的实际原生边界

本页绑定已构建的 676 源 manifest `a3b00bee9fa1bfde5b32c498bcf1af36186ea3edf486ac598d15532bd6624339` 与 binary `161db069d3790b8bcfa57f46ee7550d9d23ba1ccdbe500a43101bf0b41b23496`。新的 12-call MCP 已一次通过，原结果 SHA 为 `37f7d8afac9563cebc2a98e9959f8d803d884487905db9dace84726a14f2b05e`，详细执行范围见 `STDIO_QUALIFICATION_ZH.md`。

## 可用研究入口

| 入口 | 当前用途 | 验证边界 |
| --- | --- | --- |
| `weight_cohort_patch` | 同一完整 checkpoint 的多个 tensor 编辑与原字节先验 | 既有原生 F32 patch；全文件 SHA、每个旧字、半径与 lineage |
| `weight_cohort_restore` | 通过原 inverse owner 恢复完整父 checkpoint | 不以局部 tensor 相等代替全文件身份 |
| `weight_cohort_reachability` | 固定 policy 与 caller 提供的正概率支持图 | 已资格 HIA 支持闭包；仍需外层绑定实际 policy 和图来源 |
| `weight_cohort_saved_head_trial` | 保存 H 的固定 Q147 候选策略与自动逆恢复 | 本次将稳定筛查从 host BigInt 改为已资格 Gamma34 ELF，再接已资格 head/argmax |

前三个入口的存在可在同一 server 源的工具表核对。新 trial 的请求仅含 `request_id`、父/候选 generation、profile SHA、qualified-input SHA、expected-policy SHA 和 0/18/20 原生调用预算；调用者不能选择 kernel 或 backend 路径。安装路径属于受限研究配置。

## 已资格 kernel 的职责

Gamma34 接收原 BP4 的六个有限 binary64 score、legal mask 和两份完整 Q147 F32 参数字。它以 34×64 位整数计算精确 L1/Gamma100 充分界，判断保留原 first-legal-argmax 是否安全；它不读取外部 stable mask，也不重新计算 dot oracle。严格/非严格比较遵守最小合法索引 tie 规则，±0 为相等。

未决状态才进入另一个原生 head：前三 Q 行按 48 次 binary64 乘法及顺序加法、独立 bias 形成分数，再由原生 first-legal-argmax 输出动作。固定 B 的 terminal 原字和 STOP 原字从已绑定的 BP4 replay 保留。这个数值合同和原 OpenBLAS 的求和次序不同；此前完整 71,433 状态资格逐项验证旧/新误差界，并验证动作相同，不能说整个 Actor 逐 bit 相同。

新的消费者把完整 checkpoint、H/score/mask、terminal、来源 manifest、旧 dot 资格和 generation 校验放在第一次 screen/head/argmax 前。18 批 screen 返回的实际掩码驱动 scatter；当前固定 D 有 323 未决行，处于 2,048 行 head 上限内。固定 T 有 5,970 未决行，超出当前研究入口单次 head 上限，不能因其已在独立分批实验通过就宣称此入口支持它。

## 仍需独立证据的边界

这里原生执行了参数到 score、score 到 action、参数扰动稳定性与 checkpoint patch；完整调度、文件身份、journal、MCP 和版本恢复仍由 Rust owner 组织。H 是保存的已资格 Actor 表示，未原生执行第一层、tanh、Belief 更新或状态物理迁移。改变 body/B 后必须重新建立对应来源和数值证据，不能继续套用本固定 Q147 合同。

完整策略 SHA 相等是本研究 trial 的验收条件。它不自动意味着 NDU 提升、所有 root/closure 价值改善、全新分布泛化或原规划门通过。原固定 D 的 planning=false 保持，quality_admission=false 明写在结果中。失败预算和重复 key 已由同一次 12-call 会话核验；crash/进程中断恢复目前只做过静态 owner/journal 审阅，没有新增 crash injection 实验。

这种职责划分使后续增量可具体验收：例如真正的原生 live-H 前向、Belief/物理状态绑定、另一固定候选的分批 head 调度、或已冻结质量证书的消费者。它们都不是本轮已过 kernel 的重复边界测试，也不能通过扩大一个 `passed` 字段来代替。
