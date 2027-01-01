# HIA 有理 HMM 阈值 planner 草案

状态：源码完成，尚未 parse/compile/native qualification/执行。没有改变 root 正在准备的 10 事务或 4 资格任务；本包不包含派发器、不修改 profile、不移动 Git ref。

## 组成

| 文件 | 用途 |
|---|---|
| threshold_core.hepta | 真实 Core v8 单函数，原生判定 h≥p(1−p)，所有中间乘积<2^48 |
| planner_gate.py | 服务端目标/语义/原生观察绑定；公开默认无 issuer，返回 NOT_COVERED |
| PLANNER_CONTRACT.json | 关闭的输入、目标、可信语义 profile 与执行边界 |
| NATIVE_WORKLOAD.json | 原 HIA workload.v1 格式的 12 个固定标量样例，warmup0/repetitions1 |
| FIXED_CASES.json | 写定代数答案和 10 个 host 信任边界 case 合同，不是已跑结果 |
| TRUST_AND_ARITHMETIC_PROOF_ZH.md | 精确整数证明、受限 NDU 推论使用条件与剩余信任义务 |
| SOURCE_BINDINGS.json | 10 份真实 HIA/Core/Runtime 来源及使用 opcode 的精确身份 |
| SOURCE_MANIFEST.json | 本包原字 SHA/bytes/不可变 Git blob 清单 |

## 能做什么

将公开精确参数和目标引用交给 PlannerService。只有服务端另行资格的 Authority 和 NativeProvider、固定实际 Core/image/env/receipt 以及同一完整任务语义都成立时，原生返回2才能升级为：

BOUND_BAYES_NO_STRICT_POPULATION_NDU_IMPROVEMENT

该结论只表示已绑定 current-observation policy 在受限定点误判 NDU 问题上已达总体上界。它不拒绝 Brier/NLL/概率校准，不覆盖累计收益、费用、停止/Reset，不授权任何模型修改或采用。

公开请求不接收 trusted=true、no_cost=true、native_result 或证书正文。调用者只能传语义对象引用，不能通过 JSON 安装 authority/provider。host 构造器是管理者信任边界；不声称抵抗已能执行任意同进程 Python 的主体。

## 目前没有什么

- 没有新的 compiled Core、object、image、machine proof 或 actual native receipt。
- 没有已登记的任务 law/奖励语义 issuer。HIA context 本身也不提供这些保证。
- 没有正向生产/研究 task registry 条目；default_plan 对合法请求仍明确返回 NOT_COVERED。
- FIXTURE_ONLY 只用于隔离 case 合同。正向 fixture 逻辑不能填补真实任务 issuer，也不得以 mock/Python 计算代替 native 资格。
- 没有将 12 个 workload cases 冒称为完整 HIA 生命周期仅12次 native 调用；真实 owner 必须按所选执行路径计账。
- 没有改写任何现有 frozen source、已有实际运行、模型或标签。

## 后续准入

root 应先完成该源的独立静审，再以实际 discovery 返回的引用选择已资格的 Hepta329f 服务/后端。源形状符合所读文档边界，但仍需真实 Core admission、最终 object/image 身份、适用 machine refinement、固定 workload 的 actual terminal，以及 host gate case 资格。无证据/unknown/超时保持 NOT_COVERED，不添加回退执行。

HIA 的 objective.metric 仍只使用原 catalog 的 latency_ns/artifact_bytes；本 NDU goal 属于外层 WSP 语义接口，不扩充 HIA tool schema。整个新组件应有自己的唯一 owner、预算和不可重放身份，不能复用现有10事务/4资格的身份或把本包插入它们。

书面数学依据来自本研究结果后两份证明：全历史阈值 SHA3facf729…465f33、单终点 NDU SHA6b1a95dc…74d2e。它们不是新样本结果，也没有提出普遍 NDU 或文献新颖性主张。
