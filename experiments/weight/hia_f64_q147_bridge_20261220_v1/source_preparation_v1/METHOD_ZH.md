# 独立 F64 Q147 原生源码与有限功能门

## 已完成的准备

新增 HIA head 和 typed patch 原语已经写成独立 source，并仅生成一次 25712 B HIA 文本。原语使用现有 load64、checked integer、buffer 和两个 qualified SSE/RNE 指令。新 profile、magic、export 均与原 F32 路径分离；旧生产源和旧资格门未改。

宿主代码包含完整字节投射、精确 F64 平方步长、immutable commit plan、原 gzip 逆向恢复的责任划分。实际 native 输出才可进入计划，且输入 request/snapshot/可信 header 的哈希必须一致，不能把另一个 owner 请求的相同输出嫁接进来。

原始源码导入的 13 个 Git blob 已逐全字节核对，13 个 Python 源仅作 AST 语法读取。一次准备检查命令本身曾在 Python 解析时失败（ee2383，源模块执行 0）；随后只读检查 902ac6 通过。未把该准备失败抹去。

本阶段没有调用 functional_cases、exact_reference、exact budget、transaction fixture 或任何模型；仅 source emitter 被执行一次。编译器、ELF、native、argmax、Actor、DP、optimizer、训练计数均为 0。

## 固定功能矩阵

`functional_cases.py` 明确写死 13 head + 14 patch = 27 个目标调用，全部使用源中固定的整数词和有限尺寸；没有随机搜索、新种子、候选挑选或失败换例。

Head 的 4 个正例覆盖非 F32 可表示参数及 bias、顺序消去、gradual underflow/halfway-to-even、2^500 参数边界；共 6 saved rows。另 9 个拒绝例覆盖旧 magic、输入截断、owner、generation、非有限参数、后续 H/bias/mask、刚超上界。每个拒绝例要求完整 output sentinel 和两侧 canary 不变。

Patch 的 2 个正例是完全固定的 forward/inverse，含非 F32 词、subnormal、signed-zero、固定 Belief 后缀。12 个拒绝例覆盖晚到 before 不匹配、重复位置、owner、非连续 generation、offset、nonfinite、边界、Belief index、截断、schema、F32 width、generation overflow。

成功期望由 4 次独立 exact-head reference 和 2 次字节 patch reference 提供。head reference 复用已保全的 exact-integer IEEE oracle，并直接调用其 F64 add/mul；不使用旧 F32 widen head helper。

另有 4 个精确预算例：闭边界通过、比 1 略小的有理预算拒绝、signed-zero 零范数、nonfinite 拒绝。两个事务 prepare 各做一次精确预算，因此完整有限门的 exact-Q-step helper 上限为 6 次。

事务 core 的 8 项检查复用 p01/p02 的真实 native 输出，不新增 native：forward 工件、完整 gzip inverse、错误 owner、陈旧 generation、另一 request 同输出拒绝、输出不符冻结候选拒绝、旧 F32 backend 拒绝、一个 publication mock 抛 ConnectionError 后不重试。mock 不属于真实 owner 存储或 crash recovery 资格。

## 数值合同与证明边界

F64 参数的 2^500 界和 H 的单位界，在调用浮点原语之前均检查。对97个单步操作，可以先作粗界归纳证明所有中间量远低于 binary64 overflow，再使用原已审的 gamma100 加 additive underflow 的误差界。这里无新计算证明实例，也不声称匹配原 NumPy/BLAS 的每个输出位。

三个 Q head 的变化不会重算 body 或 Belief。固定 STOP/Call/Put 从绑定输入原词复制。所有合法 action 的 tie-aware margin 或实测全动作身份是后续价值转移门；旧 LP comparison slack 不能代替这一门。

实际 checkpoint 的 head 投射、完整 H 来源、实际 13452 native Q/action 映射、原 DP 值继承都没有在本准备中执行。原 positives 的完整 F64 gzip 身份被锁定；F32 rounding 是另一个候选，不是本迁移的兼容路径。

## 执行与失败合同

本文件及 SOURCE_ONLY_PROTOCOL 是源码准备，不是执行许可。完成完整 worker、launcher、当前 host/compiler pins、source/preparation Library 保全后，必须把实际 argv 和预算再次提交 root 审阅。

拟复用 common24 已资格的 52 个 compiler 文件（695781 B），不是再次运行旧24、旧59或旧684 build。若获准，构建仅一个包含两个新 export 的 ELF：1 compile wrapper、wrapper 内/外总计2次 emitter、1 link、1 linker identity query；不得修改该编译闭包、SSE 编码或 host profile 来凑通过。

未来功能门拟用和已完成 common24 同量级的硬界：总 child tree CPU≤30s、worker wall≤45s、outer≤55s、AS≤512MiB、CPU8/nice15；完整方案以最终 reviewed driver 为准。跨 session linker 需沿 PPID 与(pid,start_ticks)追踪，不能用 worker process-group 消失推断其子进程已经终止。完整 wait4/self+reaped CPU 与 live descendant 采样分开报告。

新调用之前 durable 写入 ordinal 意图；未知时最后一条意图只能解释成“可能已调用”。任何 failure/unknown 都保留原 key、原工件和成本，不自动重试或换 key。不能把 source-only 成功、功能门通过、真实动作身份、价值收益、生产准入合并成一个状态。

## 当前真正的后续工作

1. 完成并审阅新的 27-call functional driver/launcher，执行一次后保全实际 ELF 和完整证据。
2. 追溯原 R3 8202 center 与13452原状态的 H/成员/编码身份；不使用另一个2288模型的 H。
3. 在同 F64 候选、原 H 和原 fixed score 上建立完整动作身份；依据定理复用原 finite-DAG 值时仍核对所有 law/payoff/index。
4. 将已资格的 F64 primitive 和此 typed transaction core 接入现有 owner/MCP，完成真实 publication、inverse、同请求 reconcile；此包不伪装该集成已完成。
5. 端到端质量/OOS/NDU及生产门仍由主研究协议决定。
