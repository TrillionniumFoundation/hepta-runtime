# CB85 独立 Belief 投影与T6解析评价

这组源组件实现一个固定机制：复制原Belief头，副本W1的20列设为+0，输入对应20槽也设为+0，保留原Q路径，策略仅在T6使用新Belief。它实现了一个不需要梯度的精确参数约束投影；是否提升实际价值仍待唯一主候选的真实试验。

## 可直接审核的模块

| 文件 | 作用 |
|---|---|
| projection.py | 固定父本身份、原头与投影副本、真实改动词计数、四模式head计算、原A逐词控制 |
| cb_audit.py | 原CB key和membership、全数据输入/identity控制屏障、候选同CB原词不变及跨CB不同输出计数 |
| route_t6.py | 原Q/STOP/前缀原词保持，原终端算术及first-index tie |
| terminal_substitution.py | 原占用下T6奖励替换、原A根分布重建、新根混合、两种CVaR公式与roundoff修正 |
| calibration.py | 实际p的soft-target error与expected Bernoulli Brier，raw/routed分别报告 |
| symmetry.py | 严格阈值原子下的反射恒等式、两law不可识别解析诊断；不接入策略 |
| objective.py | 唯一主候选的独立已冻结发展门 |
| qualify.py | 15项确定性scalar/byte/formula资格源码，尚未执行 |

THEOREMS.zh-CN.md 给出11节推导；ABLATION_DESIGN.zh-CN.md 定义分阶段执行、代价、复用边界、失败保留和训练比较。FROZEN_MECHANISM.json 与 EVALUATION_CONTRACT.json 分别固定机制和质量目标，避免用实现细节偷偷改收益合同。

所有模块 import 时不读取文件、不导入NumPy、不运行模型、不开进程。真正的NumPy对象由后续绑定 numerical profile 的runner显式传入。主源码保留85×48和4×48运算维数。

## 当前实际状态

只有源阅读、数学推导、JavaScript文本/身份检查及immutable Git保存。没有Python AST或资格执行，没有新forward/训练/DP，没有读取新X85内容，没有H任务、上传或ref更新。root告知原X85捕获已完成；该原件必须由后续runner独立完整绑定，不能把本包视为已执行的分支实验。

本包没有H请求，没有完整持久owner，没有伪造的新数据manifest，不能直接派发。REQUIRED_INPUT_BINDINGS.json明确列出真实准入所需对象；root在审查和独立资格后，须另行冻结有限CPU/内存/墙钟/输出额度的owner与唯一请求。

## 建议的固定执行顺序

1. 整件核验旧parent、原32世界及其H49、真实X85 capture完成链和所有新源。
2. 构造原头/投影副本，记录全父本未改变及真实改动词数。
3. 遍历全部原输入：CB投影字门与FORK_IDENTITY的858,762词门；完成前零候选。
4. 用CBWordGate.seal闭合完整原组和控制屏障。
5. 固定INPUT_ONLY、WEIGHTS_ONLY、PROJECTED_BELIEF各15,066个head；完整保留输出。调用CBWordGate.finish检查主分支词不变性。
6. 每模式按route_t6生成动作。原A/同动作向量复用须有完整逐项比较记录。
7. 纯终端替换计算全部两law64根，独立重建原A风险分布，检查费用与奖励roundoff关系。
8. 仅将PROJECTED_BELIEF送入固定objective gate；消融不能替代它。失败与通过同样保留。

qualify.py只包含15项已写好的有限合成资格检查。未来执行时，成功打印真实资格记录；本README不宣称其当前已通过。资格用例覆盖STOP/tie、方向翻转、费用、非零F64 reward roundoff、CVaR边界原子、零点反射质量和Brier/soft-target区别，不导入NumPy或实际数据。

## 关键结论的准确范围

- W1·Pi是20列零约束下唯一最小Frobenius改动；不是NDU最大化证明。
- 新隐藏表示改变以后，旧H49上full-rank仿射读出限制不能直接套用。
- 新独立Belief可以全状态CB不变；routed belief仅T6替换，早期仍A。
- 终端1−2p/2p−1反对称不等于完整模型的反射等变。严格 >0 目标遇到零点质量时必须保留原子修正。
- 两law同信息不同后验时，不可能让单一确定p同时精确校准；不能把evaluator posterior用于修复策略。
- 本分支增加结构和推理工作，不能与旧B49或三bias训练称为同mask比较。

GRAPH_EDIT_CONTRACT.json 给出未来HeptaRuntime类型化图/参数事务需要绑定的对象。它是设计接口，不是已编译或注册的HIA原生实现。
