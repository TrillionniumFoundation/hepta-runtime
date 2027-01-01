# HIA 阈值 planner：整数正确性与语义信任边界

## 当前交付状态

本包是未执行的源码与合同，不是 native 资格报告。没有解析/编译本新 Core，没有新 native、模型、随机或数值作业；没有修改现有 10 个事务或 4 个资格作业。根节点统一持有后续派发权。固定源码属于独立研究 SDK Hepta@329f2fa161091262ae6f24bff91256a66047e4f5，不冒称 current installed/main 已部署。

原生模块 threshold_core.hepta 使用 Core v8、单个显式 export、四个 u64 输入、一个 u64 返回、一个 block、39 条操作、空 effects；无内存、无循环、无调用。公开返回值含义仅为：

| 值 | 原生整数核含义 |
|---:|---|
| 0 | 分子分母或概率域不合格 |
| 1 | 合格参数，但 h < p(1-p) |
| 2 | 合格参数，且 h ≥ p(1-p) |

返回 2 **不是任务语义证明，也不是模型/交易采用许可**。

## 1. 使用实际支持的 Core 指令

已只读核对 Hepta329f 的 HIA_AGENT_ASSEMBLY.md、HIA_PROGRAM.md、HIA_LANGUAGE_REGISTRY.json 以及 HIA_SAFE_CORE_MACHINE_VALIDATION.md。所用 const、compare.le/gt/lt/ge、bool.and、select、int.mul.wrap、int.sub.wrap 在注册表中均从 Core v1 起存在，整数宽度为 64；没有引入新的 opcode 或高层语言前端。

原 Runtime@9869ecf1361c42d997e8cad50432c2345b08cdc7 的 transition.hepta 展示了 Core v8 的 u64 标量 ABI、比较与 select；f32_page.hepta 展示了原有整数/守卫结构。此处不复制 F32 页事务，也不修改它的容量或资格。

所选形状在文档声明的单函数 unsigned Safe Core 范围内：四个标量参数小于六个 ABI word 上限，39 操作小于 64。文档支持不等于本新对象已完成 admission、machine refinement、load 或执行。真正后端仍须读取目标服务实际 discovery；禁止拿旧 image 或其他 profile 代替新对象。

## 2. 精确有理域

令 \(p=a/b,\ h=c/d\)。参数是精确整数，\(0\le a,b,c,d\le65535\)，且 \(b,d>0\)；另外必须满足
\[
2a>b,\qquad a<b,\qquad 2c\le d.
\]
因此 \(p\in(1/2,1)\)，\(h\in[0,1/2]\)。h=0 合法；“正有理数”不能误排除该定理端点。不要求最简分数，因为结论只依赖有理值。

所有分母严格为正，可以保持不等号方向：
\[
\frac cd\ge\frac ab\left(1-\frac ab\right)
\iff
cb^2\ge da(b-a).
\]
原生核恰好比较这两个整数，不计算浮点概率、平方根、后验或 NDU。

## 3. 为什么 wrapping 运算仍给出精确整数值

第一层先检查四个原 u64 word 上界和两个分母正值。未通过时，把参数选成 (0,1,0,1)，再计算两倍分子检查概率域。因此所有两倍值最多 131070，严格小于 \(2^{17}\)，不会先溢出再通过守卫。

第二层在完整概率域判定之后再次 select：只有 domain_valid 为真才保留输入，否则又选择 (0,1,0,1)。后续减法和乘法只使用这些第二层值：

- 有效时 \(0<a<b\)，故 \(b-a\) 非负且小于 \(2^{16}\)；无效时差值为 1。
- \(b^2\le65535^2<2^{32}\)。
- \(cb^2\le65535^3<2^{48}\)。
- \(da(b-a)\le65535^3<2^{48}\)。

这些范围对原 ABI 的任意 64-bit 输入模式都成立，不只对调用者承诺的合法参数成立。所有中间量严格小于 \(2^{64}\)，减法不下溢，所以 int.mul.wrap/int.sub.wrap 在这里与普通自然数运算完全相同。最后 domain_valid 为假时始终返回 0；即使安全替代参数比较结果为相等，也不能泄漏成有效参数返回 2。

固定 case 的预期值来自上述书面整数等式，不由另一个 Python 实现计算。最大合法 word case 以 \(a=65534,b=d=65535,c=32767\) 给出：左右两侧正公因子约去后只需比较 \(65535>2\)，无需遍历所有 16-bit 参数或计算浮点数。


## 4. 算术证据与任务语义证据不能合并

HIA context 证明的是被绑定的源、ABI、workload、预算和执行链；它没有证明真实世界的 p/h、奖励、信息集或当前 policy。当前没有可消费的任务 law issuer。因此 planner_gate.py 的公开默认实例不安装任何正向 authority、registry 或 native binding；它只能返回 NOT_COVERED。

公开请求只有精确参数、目标、固定终点及语义对象的引用。它没有 trusted=true、uniform=true、no_cost=true、native_result 或证书正文入口。多余字段直接拒绝，bool 和 float 不会被当作 int；JSON 传输层必须在 gate 之前保留原数值类型，不能先把 1.0 或 true 强制变为 1。

服务内部 Authority.resolve 是将来独立资格的可信边界，不是调用者可选回调。它必须从服务端已登记且受保护的任务记录中解析 context_id，独立确认以下同一组身份：

1. 完整初始 law、已知且固定的对称 p/h、条件独立结构；无参数 redraw。
2. 所有比较策略相同的信息核：过去及当前观察、观察后固定终点，没有未来真值、隐藏状态、种子反解信息；私有随机化独立。
3. 二元动作不改变状态、观察、奖励或成本 law。
4. 已绑定并已实现的参考 policy 确实返回当前观察符号，包含实际 implementation/consumer 与执行证据。
5. 唯一收益是 \(-C\) 乘以单个终点误判，\(C>0\)；没有其他奖励、费用、累计损失、停止或 Reset。
6. 目标是总体真实矩的 NDU，固定 \(\beta\ge0,\Delta>0\)；不是经验 NLL、样本均值或尚未资格的有限精度 NDU evaluator。
7. 两份定理、独立语义审查、law/information/reward/objective/policy 和终点完全匹配。

当前 adapter 对可信记录内 C、beta、Delta 的有理元数据也采用 16-bit 分子分母上界，C/Delta 严格正、beta 可零。超出这个实现子域返回 NOT_COVERED；不意味着定理本身不适用。

BoundTask 是服务内部对象，不能由公开 JSON 直接构造。其 digest 格式检查仅避免缺项/错绑，**不自行证明语义**。真正授信来自另行资格的 Authority 实现及保护的登记流程。没有 issuer 或 issuer 资格未完成时，不能以手写一份哈希齐全的 JSON 解除阻断。威胁模型是服务请求边界，不声称能抵抗已经可在同一 Python 进程执行任意代码的攻击者。

NativeProvider 同样是服务内部受约束接口，必须消费实际 HIA/Core/native/owner 证据并返回绑定的观察；不能读一个调用者给出的数值冒充 native。gate 再逐项核对 source/Core/image/environment/lowering receipt、四个精确实参和返回状态。不匹配或 unknown 均返回 NOT_COVERED，不重试，也不调用 Python 阈值 fallback。

## 5. 允许返回的唯一正向结论

只有完整可信语义 context、真实 native 绑定与返回 2 同时成立，才返回：

BOUND_BAYES_NO_STRICT_POPULATION_NDU_IMPROVEMENT

这表示在该固定总体问题和完整信息集内，已绑定的 current-observation policy 已为 Bayes；依据单终点误判 NDU 定理，不存在严格更好的总体 NDU 分类策略。它不表示模型所有能力不可改善，不授权生成/编辑参数，不改变任何质量/部署门。

Brier、NLL、概率校准、未来概率预测、累计收益、费用、停止/Reset、非对称支付或动作改 law，都返回 NOT_COVERED。低于阈值也返回 NOT_COVERED；只能说这个剪枝规则不覆盖，不能未经额外时域论证就保证当前任务能提高。

返回值始终保留 execution_authorized=false、production_adoption=false。固定 case 的隔离 Authority 使用 FIXTURE_ONLY 域；即使 host 逻辑 case 得到正向 decision，也不成为实际任务 issuer 或采用资格。

## 6. 与实际 HIA 工具合同的关系

HIA 已有 objective schema 只广告 latency_ns/artifact_bytes；本任务的 NDU 是 WSP 上层语义目标，不能塞进 hia_context 的 objective.metric 伪装成已支持枚举。现有 hia_describe/artifact/context/candidate/verify/emit/evaluate 的参数和实际返回引用应按原 catalog 使用。

NATIVE_WORKLOAD.json 采用已读的 hepta.hia.agent.workload.v1 合同：12 个固定标量 case、warmup=0、repetitions=1。这是新的独立 qualification 候选，不加入正在准备的 10 事务/4 资格。12 个 case 也不等于完整 HIA 生命周期恰好调用 native 12 次；编译、验证、解释器/机器检查、基准和 owner 产生的真实调用/成本必须按最终选定路线单独计账。

后续必须由 root 在真实 source/环境 freeze 和独审后唯一派发；缺后端、SMT unknown、失败、超时或缺证据均保存原失败，不退回未资格后端。当前交付没有任何新程序的运行结果。

## 证明绑定

- 全历史阈值主文 SHA256：3facf729955d934fd11694aa1ecdfcc18a7ef3d595222a8093d78b9da1465f33。
- 单终点 NDU/高 hazard 后验证明 SHA256：6b1a95dc33a6e4e8c01ddd32ceb48b37622763a5360a51fef088f3e1d4274d2e。
- native source SHA256：65cce60dc1662f2a29ecaf3d43b35b652fd11a8601c70abe7615b463c340beed。
- 当前 HIA 源、注册表、文档和原例的精确 blob/SHA 见 SOURCE_BINDINGS.json。它们是只读设计依据，不是此新组件的 actual qualification。
