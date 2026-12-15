# 固定主线的 WSP / HIA 接线审计

状态：纯源码审阅；未调用这些工具、未启动 worker、未构建或资格。主线固定为 `f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9`，研究树观察固定为 `99f842a8c8c1985e5a3ac5b4cca14af4f9fd1eef`。后续移动的分支头不由本审计覆盖。

## 已有注册，不应重复造接口

入口是 [src/mcp/server.rs](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/src/mcp/server.rs)，原 blob `ad24fac256741d0fcdeaee080e574c79b5fc3958`。该文件明确注册下列 17 个 weight 方法。它们的实现为 Rust 或受管理 worker；名称中的 native 并不表示由本次 HIA gate 生产。

| 方法 | 实际代码合同 | 与本次 F64 fit53 域的边界 |
|---|---|---|
| weight_artifact_patch / weight_artifact_restore | safetensors 单张量 F32/F16/BF16 精确词替换、私有反向记录、完整文件 SHA 恢复 | 不覆盖 JSON.gz / F64 196 词布局，且不证明收益 |
| weight_cohort_patch / weight_cohort_restore | 同一 safetensors 的 1–32 张量、总不超过 1024 词；cohort 与 inverse 一起发布 | 不是共享 NDU 接受门或服务模型采用 |
| weight_linear_forward | Rust 单层 F32 顺序累计 | 不能等同 NumPy F64 4×48 matmul，也不能等同完整 Actor |
| weight_linear_ridge_plan | F64 ridge/Cholesky，受界 QR 与共享乘子后备；产出 F32 提案 | 无梯度不等于无优化；不是全局 NDU 最优 |
| weight_bellman_plan | 六固定动作槽、有限 DAG、原分支概率/费用顺序；明确不归一化 | 与研究 Q32 的 substochastic 量化求值合同不同 |
| weight_continuation_certificate | 理想 / 宽松机器误差域的固定 147 系数分离证书 | 输入 hidden 和 teacher 来源仍需认证；不是全模型不可行 |
| weight_semantic_replay / weight_semantic_certificate | 固定 renewal endpoint 的 Rust 因果状态与有限教师；源码身份受绑定 | 描述明确不覆盖一般 First-Passage/Reset、NDU 或留出收益 |
| weight_guarded_linear_patch | F32 单层、固定 supplied rows、目标与保护门、失败 inverse/原 hash | 小样本门不等于当前四组 mixed CVaR / ES0 / 整轨迹 NDU 门 |
| weight_profiles / weight_open / weight_call / weight_status / weight_read / weight_close | 管理员 profile 与既有 durable process owner；模型在 worker 中 | coordinator index 不是生产晋升权威 |

工具说明中的这些边界来自同一固定 server 源；本报告没有把注册声明等同于新的一次真实资格结果。REA preview 也不等于 HIA 内部模型电路理解。

## HIA 已有的是程序能力，不是本任务 WSP 域

11 个 hia_* 入口将描述、导入、切片、候选、验证、发射、执行、采用、回滚交给既有 provider。固定 catalog blob `3a3d4f3100a3a4d1091f7af806da1049e5ccb18a` 的 source_scope 与主线时间可能不同，故这里只按其明确声明使用。其 proof 类型区分 Core admission、behavior equivalence 与 lowering refinement；共享 scalar 执行或 Typed 编译的选择也不自动开启任意模型执行或采用。

现有 hia_adopt 的 generation/epoch 是程序执行上下文，不能直接作为模型参数 generation、特征 pipeline、数值 profile 与 NDU 目标的共同 authority。它也不撤销已完成 I/O。新门必须分别携带这些身份，且模型缓存消费者必须检查同一个模型 writer fence；撤销索引发现性不够。

## 新代码准确增加什么

HIA source_v2（manifest `da13988d996eaf104d85fafb58bc68d6bdf7e143`）是新的可编译字节域门。它在写输出前校验旧 controller state、24 个身份、固定 Q32 四组主目标/CVaR/ES0 区间、代际与撤销，并提供受界拒绝返回。其 INSPECT 只打开已经绑定候选/计划的事务。52 例是冻结的待执行资格，不是已完成测试。

本 Rust 包新增可信运行时输出到域门返回的桥，而不从用户 JSON 接受 passed。完整 ProcessStart digest、原 job 的 opaque NativeTerminalOutput、whole state SHA 与 full-u64 return 都须相符。新效果只调用既有 execute_or_observe_with_entry 并持有全局 fence 与真正模型 entry guard；pending 必须在 durable ModelStore 中持续阻止另一 writer。公共请求不能指定 host、argv、路径或自填风险值。

## 最小可落地顺序和验收

1. source-only HIA 独立 build，再只执行冻结 52 例：拒绝之前零输出写、17 状态返回、35 拒绝、2 高位 ABI alias 返回。旧 controller/patch/DAG/模型调用均不重跑。
2. 将本包注册片段放隔离 dev 工作树；默认 handler 只返回 disabled。按 AGENTS 的 ssh dev 规则执行真实 crate 的格式/编译与 30 个外置测试；本包未执行这一步，也不声称全项目 gate 已完成。
3. 实现真实 ModelStore 与 fixed EvidenceResolver，并为现有 owner 添加一个只调用一次新 gate 的生产受限 runner。resolver须读原件/权威完成链而不是摘要 PASS；assembler须先证明 signed 范围和向外舍入，再编码 risk 区间。当前两者与 runner 都尚缺，默认不能启用。
4. 在所有 writer 共用的稳定 namespace/锁下进行实际持久化边界资格：同 key 只观察；新 key 遇 pending 拒绝；ACCEPT 返回但 host 落盘失败时从原回执重建；inverse 未知时不重播；只有完整 inverse /196词/canonical/原 gzip 恢复且 fenced 原执行闭合后，给父内容分配新 generation/epoch/revocation。
5. 上述均完成才考虑安装 research profile。生产 serving/CNS/cache 接入仍需独立合同；不能借研究局部成功声称 pocket4 ACT 实盘修复或真实 law 保护。

正常成功链已能用现有研究 controller/patch 与整数 DAG 证明有限目标；任意崩溃后自动恢复没有因此被证明。新代码通过显式 pending、reconstruction 和 quarantine 表达这项缺口，没有将它改名为“已闭合”。
