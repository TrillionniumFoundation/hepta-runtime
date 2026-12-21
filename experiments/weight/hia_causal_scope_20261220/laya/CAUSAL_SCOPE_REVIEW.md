# Causal Scope 独立数学审查：原生闭包与真实 Laya 绑定

审查日期：2026-12-20（America/New_York）。本次只读审查 HIA 核、构建校验脚本、宿主适配器及已固定的 Laya 源码证据；没有重跑 29,292 例验证，没有调用模型 forward，没有编辑模型参数、核实现或设备服务。

## 1. 结论与固定证据

核正确实现 8 节点有向图的自包含可达闭包。8 轮足够，环和自环不例外；合法输入的第 8 轮已是稳态轮。有效结果只占低 16 位，无效掩码返回第 63 位标志。

实际 Laya 绑定在固定输入、标签、状态法则、校准参数和数值执行规则的范围内是保守依赖图。它能排除 ACT-only 编辑改善原始 PRICE Brier 及其固定样本预测效用的主张；可达性本身不能证明 PRICE 编辑有效或端到端收益提升。Reset、Belief 和 Continuation Q 没有被当前六个注册张量覆盖，必须单独绑定实际运行图。

初审发现宿主直接 ABI 调用缺少整数范围检查，已通知实现者并独立读回修正，见第 4 节。没有发现 HIA 闭包逻辑错误。真实行为上下文仍缺少五类完整身份，本审查不表示真实模型编辑已经准入。

| 审查对象 | SHA-256 |
|---|---|
| wsp_scope8.hia | b443a9c73707ae1c53c39c0dfec1065bda59637a7ad764bda6639e19bde36766 |
| build_and_verify.py | 8cea05144ca4d16ff79d2e5e7dcf77e0efb1a16d4b0c4c4f09868b48f907ce4e |
| behavior_context.py，初审 | 7e8398a75eb86907960cdf0b6a25636d82fdfe4fbdf80587100ec9cd4b382688 |
| behavior_context.py，边界修正后读回 | c0635f3747a2b49c76805d6d0c2dcf98c853840a571e00878a1b6ed6221ba6f9 |
| dependency_binding.json | e9344f8e367da3c4adf66369bb897e364d26ecc0a1b9b6d2adad663feb275a6b |
| provenance.json | ab69e6b568ccbdcb2e2daa4b56dc751ecd09e98878564b508309dc9c76aeba0d |
| behavior_context_partial.json | 37344eb137d66b0b1cc7d190f11a9d8a8e142411d62ef85e9900752d94ced5ff |

Laya common.py 的现场 SHA-256 为 09367ede4c900fba2116e3dfdfe857dce63aa717e773b63f91051a1bc1191e7f，Git blob 为 45b5e2a43d437cb50e4ac41320c4c18181749cda，代码提交为 a4a8921afebfd852bba0000475cfb6ab737a124c。前向、校准、训练指标与效用源码的其余完整身份列于 provenance.json。本说明不包含账户、凭据、订单或设备私有目录。

## 2. 核的精确定义

节点编号为 0 到 7，边方向为“来源 → 依赖它的结果”。图整数的第 \(8i+j\) 位表示 \(i\to j\)。来源节点的一行恰好占一个字节：

\[
A_i=(G\gg8i)\mathbin{\&}255.
\]

合法域为 \(0\le G<2^{64}\)、\(1\le changed\le255\)、\(1\le claimed\le255\)。空图、完全图、自环和任意环都合法。少于 8 个声明节点时，由宿主额外拒绝未声明节点的边。

以 changed 为 \(R_0\)。每一轮使用轮初的 reach 位选择所有邻接行，再合并结果：

\[
R_{k+1}=R_k\cup\bigcup_{i\in R_k}A_i.
\]

HIA 的一轮中，各 rkn 条件都读取同一个 reachk；只有下一轮才读取新集合，因此是同步迭代。输出为：

\[
M=claimed\setminus R_8,\qquad result=R_8\;|\;(M\ll8).
\]

低 8 位为闭包，接下来 8 位为不可达主张。missing 为零只表示主张节点均可能受影响。合法 changed 非空，所以合法闭包也非空；result 等于零不是一般的成功条件。

changed 或 claimed 为零，或其任一使用第 8 位及更高位时，核返回：

\[
INVALID=2^{63}=9223372036854775808.
\]

合法结果不超过 65535，故与此标志不冲突。最终 select 前的闭包运算仍可安全执行：邻接行已掩成 8 位，右移量固定为 8、16、…、56，输出左移固定为 8；非法掩码不会产生越界移位或被悄悄当作有效低字节结果。

## 3. 8 轮正确性的证明

**不变量：** \(R_k\) 恰好包含从任一起点沿不超过 \(k\) 条边可达的节点。初始 \(R_0\) 对应长度为零的路径。若结论对 \(k\) 成立，一条长度不超过 \(k+1\) 的路径要么已经不超过 \(k\)，要么是前述路径再接一条出边，恰好对应更新式；每个新增节点也确有这种路径，故归纳成立。

任意可达路径都可删去环，变为无重复节点的简单路径。在 8 节点图中，它最多 7 条边。起点已包含在 \(R_0\)，无需通过自环重新到达。因此 \(R_7\) 已是完整闭包，\(R_8=R_7\)。第 8 轮是冗余稳态轮，不会遗漏长度为 7 的链，也不因长度为 8 的环需要更多轮。

不变量同时证明最小性：每个输出节点都确有来自 changed 的路径。宿主检查“包含 changed 且对出边闭合”本身只能证明闭合超集，不能证明最小性；例如全体节点总是闭合超集。最小性依靠这里的更新式及其身份绑定的实际原生产物。

build_and_verify.py 的参考实现独立使用集合与队列遍历，没有复用 HIA 的位运算展开。其静态案例数为：

| 组别 | 静态案例数 |
|---|---:|
| 全部 3 节点图与非空 changed/claimed | \(512\times7\times7=25088\) |
| 固定种子的 8 节点图 | 4096 |
| 六类边界图与合法掩码 | 54 |
| 六类图与非法掩码 | 54 |
| 总计 | 29292 |

本次未重跑这些案例，也没有将它们称为对全部 \(2^{64}\) 张图的穷举。通用轮数结论来自数学证明；编译器与机器码是否实现该语义，还需要独立的构建和执行记录。

## 4. uint64 wire 与已修正的宿主边界

实际图使用位 1、2、10、12、13、28、55，精确值为：

\[
G=36028797287412742=\text{0x80000010003406}.
\]

wire 使用 graph_u64_decimal 十进制字符串。此值超过 JavaScript Number 的安全整数范围；先变为 Number 会得到 36028797287412744，改变图中的边。损坏后再转字符串无法恢复原值。

实际 DependencyBinding 严格要求 str、规范十进制文本、无前导零，再由 Python int 精确解析并检查不超过 \(2^{64}-1\)。负号、小数、指数、空白、布尔值及 JSON number 均不接受。宿主检查未声明节点的边；C ABI 的三参数和返回类型均为 ctypes.c_uint64，不经过浮点。

初审版本的 NativeScope8.__call__ 直接调用 ctypes。正常 prepare_evaluation 路径由已检查的 binding 和节点索引构造参数，数学上处于合法整数域；但直接调用这个包装器时，负数或越界整数会在 ctypes 转换中被截断，HIA 无法识别截断前的输入。这一遗漏已即时通知实现者。

独立读回 SHA 为 c0635f3747a2b49c76805d6d0c2dcf98c853840a571e00878a1b6ed6221ba6f9 的修正版本，确认 graph、changed、claimed 均在 ctypes 前要求 type(value) is int 且 \(0\le value\le2^{64}-1\)，因此 bool 也被拒绝。域内的零掩码和高节点位仍交给 HIA 返回 INVALID，保持核协议不变。实现者报告的补充执行记录不在本次重复运行范围内；此处确认的是实际修正源码。

canonical JSON 同样属于图身份。当前实际 binding 的键和值均为 ASCII，排序键、紧凑分隔符、无尾换行的序列化与既有文件一致；SHA-256 为 e9344f8e367da3c4adf66369bb897e364d26ecc0a1b9b6d2adad663feb275a6b。只核对节点名字而忽略精确边、张量映射或主张映射不足以固定图。

## 5. 不可达修改保持固定目标不变

设评估外部条件 \(c\) 固定：样本与顺序、标签、时间锚点、表示和掩码、观察法则、状态初值与 Reset 法则、目标与折现、固定校准值及数值执行规则。参数从 \(\theta\) 变为 \(\theta'\)，只改动实际读回确认的张量集合 \(T\)，其所属节点集合为 \(S\)。

**命题：** 若依赖图包含这些张量到目标 \(J\) 的全部真实依赖，且目标节点不在 \(\operatorname{Reach}(S)\) 中，则：

\[
J(\theta';c)=J(\theta;c).
\]

全部依赖包含数据、控制流、状态、缓存选择、随机数选择和共享可变存储，不只是梯度图。张量名字不能代替完整修改集合的读回，图必须与 loader、布局、源码和行为上下文对应。

**证明：** 将一次有因果顺序的评估写为：

\[
z_v=f_v((z_u)_{u\in Pa(v)},\theta_v,c).
\]

对不在闭包 \(R\) 中的节点 \(v\)，自己的参数没变，否则它本就在 \(S\)。它的实际前驱也不在 \(R\)，否则沿这条边可到达 \(v\)，与假设矛盾。按因果顺序归纳，外部输入相同、前驱值相同、函数与参数相同，所以 \(z'_v=z_v\)。目标不可达，故目标值相同。

聚合节点只要保留全部跨组依赖，仍满足证明；额外边至多造成多重算，不会错误复用真实受影响的缓存。状态系统应按时间展开后归纳，不能把任意有环图无条件当作唯一解的联立方程。固定状态初值、转移和 Reset 法则，并包含全部状态依赖时，逐时归纳同样成立。

有随机性时，逐次相等要求相同外生随机实现及随机数分配规则；仅固定分布可推出相同目标分布，不能保证两次独立采样数值相等。浮点的逐位复用还依赖兼容的数值配置与确定性执行；未冻结这些条件的微小波动不应归因于权重改进。

不可达能排除固定上下文中的因果改进。可达只说明有依赖路径，零输入、饱和、参数抵消、掩码或同一聚合节点中独立的子量，都可能使输出不变；输出改变也可能让目标变差。闭包核没有选择最优修改、验证泛化或证明训练可被完全替代。

## 6. 真实 Laya 绑定的保守性

仅注册以下六个精确张量；其他参数、buffer 或结构编辑不能自动映射：

| 张量 | 节点 |
|---|---|
| model.scorer.1.A、model.scorer.1.B | 1：raw_PRICE |
| model.scorer.3.A、model.scorer.3.B | 1：raw_PRICE |
| model.act_head.2.A、model.act_head.2.B | 2：ACT |

八节点的真实依赖如下，源码身份见 provenance.json：

| 来源 | 下游 | 依据 |
|---|---|---|
| encoder（0） | raw_PRICE（1）、ACT（2） | common.py 的共享表示进入 scorer 与 ACT |
| raw_PRICE（1） | ACT（2） | 原始 PRICE softmax 产生 ACT 置信度特征 |
| raw_PRICE（1） | served_PRICE（4） | resident_predict.py 应用外置 PRICE 校准 |
| raw_PRICE（1） | raw_Brier_utility（5） | 原始 PRICE 产生 Brier，再进入预测效用 |
| PRICE_calibrator（3） | served_PRICE（4） | 固定校准值参与发布概率 |
| native_neuron（6） | bootstrap_comparator（7） | 解析激活进入独立冻结的 bootstrap MLP |

PRICE 到 ACT 的 detach 只切断反向求导，不切断前向数值依赖；PRICE 编辑必须使 ACT 缓存失效。PRICE 校准在模型已返回两类原始 logits 后才执行，所以固定 PRICE 校准值不会回流到该次 ACT logits。外置 native neuron 在独立路径生成 bootstrap 输入，没有进入这份实际前向的 Laya PRICE 或 ACT；不能把此局部事实推广到其他 Hepta Neuron 运行图。

聚合导致有意的保守失效：scorer3_pre_input 归于整个 raw_PRICE 节点，即使仅改 scorer.3 时其输入在细图上可能保持不变，当前绑定也要求重算。ACT 节点包含原始 logits 与外置温度处理后的概率，并不意味着每种 ACT 相关修改都会改变两者。温度不在当前允许编辑的六张量中。

model.temperature 是值为 [1,1,1] 的 buffer，在所审查 DecisionModel.forward 中没有消费者；当前 ACT inference 使用外置温度 2688.9150390625。二者不能混用，其数值来源记录在 numerical_identity.json。

### ACT-only 的具体不变性

固定样本 \(i\) 的原始 PRICE 概率 \(p_i\) 仅依赖 encoder 与 scorer。ACT-only 编辑无边返回这两个模块，所以：

\[
p'_i=p_i,\quad B'_i=B_i,\quad CE'_i=CE_i,
\]
\[
B_i=\sum_c(p_{ic}-1[y_i=c])^2,\qquad CE_i=-\log p_{i,y_i}.
\]

native.py 把原始 Brier 损失和固定时间信息送入预测效用函数；事件 instant 为 \(-B_i/n\)，折现由样本锚点差确定。损失向量与时间信息不变，其输出也不变，无需假设该效用等于平均 Brier。

这里的 CE 是 PRICE CE。历史摘要中写为 ACT CE 的表述已由 metric_label_correction.json 更正。调用 native NDU 函数不会自动把一个固定 PRICE 损失函数变为全局交易目标；裸 ndu、global_ndu、pnl、end_to_end_profit 均不是当前图的主张别名。

| 编辑节点 | changed | 闭包 | 可能影响范围 |
|---|---:|---:|---|
| ACT | 4 | 4 | ACT |
| raw_PRICE | 2 | 54 | raw_PRICE、ACT、served_PRICE、raw_Brier_utility |
| PRICE_calibrator | 8 | 24 | PRICE_calibrator、served_PRICE |
| native_neuron | 64 | 192 | native_neuron、bootstrap_comparator |

后两行说明图语义，不代表当前六张量适配器已经支持这两类编辑。

## 7. PRICE 编辑的缓存与闭环重算

固定样本前向中，PRICE 编辑至少要求重算受影响样本的原始 logits/softmax、PRICE 派生置信度特征、ACT logits 及其温度/支持度/OOD 处理结果、校准 PRICE 概率、PRICE Brier/CE 和依赖这些损失的完整预测效用。ACT 权重没变不意味着 ACT 输出缓存仍有效。

| 项目 | 固定上下文下的处理 |
|---|---|
| tokenizer、输入掩码、encoder/decision-head 输出、scorer1_pre_input | 来源、样本和数值身份完全相同时可复用 |
| scorer3_pre_input | 当前粗图保守失效；细分复用需新绑定 |
| 原始 PRICE logits/probabilities 和派生 ACT 特征 | 重算 |
| ACT logits、概率及相关决策字段 | 重算 |
| served_PRICE 和校准指标 | 以有效绑定的固定校准值重新应用 |
| Brier/CE、预测效用事件序列 | 重算，保持样本顺序、时间与折现 |
| 独立 native neuron 激活与 bootstrap | 仅在自身输入、状态法则、权重与样本身份不变时可复用 |

当前图只描述固定校准值的推理。若重拟合 PRICE 校准，它读取新的 raw_PRICE 训练概率，需新增 raw_PRICE → PRICE_calibrator 边并发布新的图/行为上下文身份。不能沿用旧的固定校准证明；训练与评估数据也不能在重拟合时混淆。

实际预测程序检查校准配置绑定的 adapter SHA。新 adapter 即使保留同样的校准数值，也需真实有效的新候选与配置绑定；不能复用不匹配的旧 metadata 或伪造来源。

闭环交易价值需要更大的图：PRICE/ACT 编辑可能改变动作、持仓、约束、后续状态、可用动作和终止时间。应从最早可能受影响决策前的有效公共状态，重跑后续动作、成本、回报、Continuation Q 与目标。固定外生市场路径可作为共同输入；编辑前的内生状态和回报不能继续充当新策略的结果。没有适用的反事实环境或对应动作的数据覆盖时，重放原策略日志不足以确认新策略端到端价值。

## 8. Reset / First-Passage 编辑需要新的身份与轨迹

本 Laya 绑定没有 Reset 张量，不能把 Reset 编辑冒充已注册 scorer 或 ACT 编辑。真实状态程序可以写成：

\[
a_t=\pi_\theta(s_t),\qquad
s_{t+1}=F_{\rho,\theta}(s_t,o_{t+1},a_t,\xi_{t+1}),
\]

其中 \(\rho\) 包含 Reset、First-Passage 和状态终止法则。编辑 \(\rho\) 改变了第 5 节要求固定的外部条件，即使 PRICE 参数未变，也不能沿用该固定上下文不变性结论。需按真实源码为这类结构/参数编辑建立依赖绑定与新的行为上下文。

当前宿主要求源与目标各项语义身份相同，目的就是拒绝将法则变化冒充同一语义内的局部权重编辑。若希望评估法则变化，应显式设计相应的比较入口和版本化图，不应把不同 reset_law 的上下文强行设成相同 SHA。

失效范围应沿实际因果边确定。一般须重新生成最早受影响事件之后的：

- 首次通过时刻、障碍命中顺序、终止/重启事件、删失掩码、重置状态与 episode 分段；
- 从事件历史导出的状态表示、Call/Put 双通道状态、Belief 后验与归一化；
- 动作以及动作所影响的观测、持仓、奖励、成本和后续状态；
- Continuation Q、终止价值、折现时长与最终 NDU 目标序列；
- 由这些事件定义的标签、有效样本集合、采样权重和评估分母。

只有实际依赖审计证明完全独立的项目才可复用。固定原始市场路径通常可作为共同外生输入，但按旧 Reset 切好的片段、旧首次通过标签或旧 Belief 状态不能自动复用。若无法证明某个中间状态仍是合法公共前缀，应从完整 episode 初始条件重跑。

该重算是验证结构改变所必需的因果计算，并不要求重新训练全部权重。可复用有效公共前缀、编辑无关的上游表示及相同外生随机实现来减少算力；不能通过保留错误的下游缓存制造收益或节省计算。

## 9. 准入与信任边界

behavior_context_partial.json 明确不是完整准入对象。representation、reset_law、observation_law、numeric_profile、data_manifest 五类完整身份尚未闭合。本审查没有为它们填入测试占位 SHA。

owner 必须来自实际读回的完整修改集合，cache record 必须对应实际负载读回，native callable 必须与合格的原生产物身份绑定；构造同名 Python 对象不能替代这些事实。宿主允许测试 callable，且其闭合性检查不会重建最小闭包。真实规划入口应绑定已经检查 SHA 的 NativeScope8 实例，不能只看 scope_admitted 就把测试替身视为原生成功。

本子系统回答哪些主张可能受影响、哪些缓存需要失效。直接编辑的选择、独立数据上的编辑与传统训练对照、闭环价值、可靠回滚和候选采用，都还需要各自证据。可达图能排除无效方向并节省不必要的重算，不能替代模型质量验证。

## 审查方法记录

本次直接读取固定文件全部内容，逐轮核对 HIA 更新依赖、移位、掩码、返回位域，检查独立参考遍历和静态测试枚举范围，复核实际 binding 的来源与固定上下文限制，并在发现 ABI 入站范围遗漏后独立读取修正源码。仅进行了图整数和案例数的直接算术核对，没有执行任何模型、训练或整套核测试。该说明不含交易账户、订单、凭据或私有源代码全文。
