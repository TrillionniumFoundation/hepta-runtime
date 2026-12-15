# 两项 Weight-Space Programming 编辑工作的代码可复现性审计

状态：仅原始论文、作者公开仓库与源文件静态审阅。模型调用、训练、求解器、原生执行、主机调用、科学复算均为 0；未更新任何 Git ref。本文不是完成复现的声明。

## 1. 能实际取得什么

| 工作 | 本次固定身份 | 真实可取得的材料 | 不能据此宣称 |
|---|---|---|---|
| Vision repair | [arXiv:2611.28781v2](https://arxiv.org/html/2611.28781v2)，2026-12-06 修订 | 完整论文、实验限制、故障与修复规则、提示词；论文 CC BY 4.0 | 本次在论文链接及题名/编号限定检索中未找到作者完整代码、损坏 checkpoint、逐例 split/日志下载包。公开基础架构不等于原实验包；不能说已独立复现，也不能把“未找到”说成不存在 |
| WeightLoop | [arXiv:2611.07319v2](https://arxiv.org/html/2611.07319v2)，2026-11-14；作者仓库 commit cbd76b57e6ecfc0be0fda3c797146cb06e82f7be | [作者仓库](https://github.com/limengran98/WeightLoop/tree/cbd76b57e6ecfc0be0fda3c797146cb06e82f7be)可实际读取：完整 tree 101 项、81 个 blob；本次取得并哈希 22 个源/协议文件。代码 MIT；发布清单与本次读取的三个对应结果文件 SHA 一致 | NOTICE 明说不包含第三方原始数据或模型权重。四任务的 native adapters、原数组、完整 checkpoint 不在所见发布包内。表格重放不是模型数值重跑。依赖是版本范围，尚无本次锁定环境或实际测试 |
| Weight-reading audit | [arXiv:2611.08070v1](https://arxiv.org/html/2611.08070v1)，2026-11-05 | 论文与方法描述 | 作者将代码、checkpoint、日志、提示词列为按请求提供；本次未取得完整实验材料，未联系作者。只能采用其控制思路，不能声称复现其会话 |

WeightLoop 的仓库 commit 日期为 2026-11-19；tree 为 0e6f6603f5e7c72a20ef99901475893199301f83。检索时 releases API 返回空列表；tags API 未获支持，因此没有“无 tag”的结论。MIT 只覆盖该仓库软件，不能据此重新许可外部 GEARS、PhaseNet、ClimaX、FNO 或其数据。论文许可证也不是缺失代码的许可证。

## 2. 源码中真正执行的更新

### 2.1 四个科学任务：参数池选择与数值求解是两件事

[docs/LLM_ROLE.md](https://github.com/limengran98/WeightLoop/blob/cbd76b57e6ecfc0be0fda3c797146cb06e82f7be/docs/LLM_ROLE.md) 明确：DeepSeek 为四个任务选择可编辑参数池；实际求解由固定程序执行。该部分不是逐案例独立生成数值更新程序，更不是逐个 float 由 GPT 直接猜出。

[programs/static_reference.py](https://github.com/limengran98/WeightLoop/blob/cbd76b57e6ecfc0be0fda3c797146cb06e82f7be/programs/static_reference.py) 的 fit 接收 baseline 预测、响应/Jacobian 数组、初始参数、参数尺度、监督目标与 preservation 参考数组。以归一化增量 z、响应 A、权重 q 和参考响应 R 表示，MSE 分支解

    (Aᵀ diag(q) A + μ RᵀR/nR + β I) z = Aᵀ diag(q) (y − p0)。

β 按完整参数池响应尺度生成；与最后选出的子支持分开。这个分支确实没有迭代反向传播，但仍然是用标签求解的正则化回归，成本包括特征/响应构造、矩阵乘法与线性求解。

其他分支不能合并称“无梯度”：

- smooth_mae、Huber、BCE、Brier 的非 Adam 路径调用 scipy.optimize.minimize(method='L-BFGS-B', jac=True)，显式返回目标梯度。
- Adam 对相同归一化坐标使用固定 lr=0.03、β1=0.9、β2=0.999、ε=1e−8；默认 max_iterations=80，保留最佳已访问目标点。
- smooth_mae 的逐残差损失是 sqrt(e²+0.01²)−0.01。
- 实际写回前强制 float32，再回到 float64 做报告。该步骤是算法/模型数值语义的一部分，不能悄悄跳过再称精确原法。
- fit 本身不调用同文件的 validate_spec；外层必须调用并绑定 scope 到实际 indices。程序字典里声明了 scope，不能替代对实际写入坐标的检查。

原始论文说明非线性模型的响应只是局部模型；对线性头可以精确，对非线性头须通过真实原生预测验收。这个边界同样适用于 Hepta。

### 2.2 演示与原始 DeepSeek 编辑器是两套规则

[weightloop/functional.py](https://github.com/limengran98/WeightLoop/blob/cbd76b57e6ecfc0be0fda3c797146cb06e82f7be/weightloop/functional.py) 的演示接口使用：

- output / multilayer 两种支持；
- 三个 λ 与两个 radius，共 12 个配方；
- multilayer 中用 32 个随机正交方向、中心差分构造隐藏偏置响应，再作 ridge；输出头随后另作 ridge。

[programs/official_functional.py](https://github.com/limengran98/WeightLoop/blob/cbd76b57e6ecfc0be0fda3c797146cb06e82f7be/programs/official_functional.py) 则使用三 λ × 两 bias_budget × 两 weighting，共 12 配方：先作加权 ridge，随后估计并截断一个共享隐藏偏置标量位移。其 design JSON 明确验证/选择由研究者 harness 提供。

这不是指控作者混淆：作者 LLM_ROLE 文档已区分“提供规则的示例”和“独立生成的 DeepSeek 程序”。但复现者必须保留区别。18 项测试中的 packaged-code parity 实际比对 programs/hepg2/fixed_rules.py，不比对 official_functional.py。演示通过只证明演示那条路径。

examples/feedback_demo.py 的信号是人为埋入的两个非零读出坐标，起点读出为零；75 个 feedback、150 个 query、seed17。它明确标为 synthetic-mechanics-only，没有运行 LLM。仅静态计数：3 folds × 12 配方为 36 次 CV proposal，最后至多一次 refit；相应 ridge 求解上界为 54+2=56 次，不含单独测试套件。不能把“0 backpropagation_steps”解释为零拟合成本。

### 2.3 原始结果的选择范围与身份缺口

[case_protocols.json](https://github.com/limengran98/WeightLoop/blob/cbd76b57e6ecfc0be0fda3c797146cb06e82f7be/results/static_cases/case_protocols.json) 主动披露：四任务为 outcome-informed selection 的历史案例；每例一个 execution seed17，不代表重复训练。浅水案例还披露 checkpoint 训练 ID 未知及等价初态重叠。因此它们不支持“随机抽取模型普遍获益”的结论。

[feedback_parity.json](https://github.com/limengran98/WeightLoop/blob/cbd76b57e6ecfc0be0fda3c797146cb06e82f7be/results/static_cases/feedback_parity.json) 含反馈/目标 hash 与请求 hash。BIO03、MET02 各记录 Adam12；SEIS03、PHY05 各记录 Adam11；fixed 路径按 shared_anchor4 + HypoLoop8 记录。缺少原请求内容与异常日志时，不能自行把两个 11 补成 12，亦不能仅凭差一个记录认定比较失效。下一次复现须显式保留所有申请、执行、失败和接收数。

另外，STATIC_REFERENCE.json 的 source_sha256 是 6cd0ad9823b68a09c5310b329dfb2eb26736d3106efba891db16cc6208b8cfe7，而当前 10,850 B static_reference.py 的实际 SHA256 是 3511d6783444f44f603fa722329f8be6d6d6ac59a663a30d30e1235161c91630。元数据将该文件称为去掉动态提案函数的静态导出，因此该 hash 可能指原历史源；所见材料没有给出可验证的对应源字节。结论是“历史绑定语义未闭合”，不是“现有源不可执行”或“历史结果已被推翻”。应冻结当前实际字节开展新实验，不能修改上游声明 hash 来制造匹配。

## 3. Vision repair 给出的迁移边界

Vision repair 的主要能力是识别并逆转部署变换、局部异常或输出约定；脚本已知故障类型或持有原权重时有强基线。论文规则允许缓存数组上的最小二乘等闭式计算，因此这也不是“没有任何数值拟合”的保证。完整 checkpoint 的原始副本属于单独 oracle 对照，不应进入盲修复臂。

v2 的输入退化负对照尤其相关：完好的权重也会在评分下降后被编辑，且常损害原分布。把新市场/输入分布下降诊断成权重损坏没有充分依据。正确的 Hepta 对应问题是：当前收益不足来自可识别的实现故障、表示的信息不足、校准偏差，还是新分布/目标失配？四类应分别验证。

## 4. 可移植到 Hepta 的具体机制

| 部分 | 可以移植 | 必须保留的门槛 |
|---|---|---|
| 固定 H 的 147 个 Continuation Q 词 | 三个 49 维仿射读出、冻结参数池、总增量锚定母本、ridge/同目标 Adam、反馈内选参 | 训练目标和 validation 信息完全相同；Q score 不是环境 reward；binary64 写回和全部非 Q 词逐字审计；真实完整 forward 与全状态/根价值验收 |
| Belief 的 49 个词 | 明确 sigmoid 前 logit 的局部响应或有界 logit 回归；no-op 候选；有限设置 | sigmoid 后 Brier 分支不是一般闭式解，公共实现使用梯度；改变置信度会改变 submit/continue 比较，符号正确与收益保护无等价关系。跨 law 同表示冲突不能靠共享 head 或 oracle law ID 掩盖 |
| Call/Put、Reset、First-Passage 的部署约定 | 有源级证据的置换、单位/坐标变换及其逆变换；已知解析不变量作诊断 | 故障定位与修复增益分开计分；只用可观测 history，latent reset 不可伪装成输入；变更 mass/时钟/边界会使旧 H/图失效 |
| 物理参数/状态表示内部 | 解析结构限定候选支持、证明约束域、拒绝不合法参数 | 一般不是固定线性响应。不能复用旧 H 当完整 forward；目标域、输入量化、参数精度、law 误差与 NDU 价值证书须独立绑定 |
| HIA 子系统 | Agent 产出带类型的 EditSpec；经确定性求解器、物理写入/回读、真实验收和事务回滚 | LLM 是候选/程序提出者；实际数值与验收由可重放内核执行。仓库演示不等于已完成 HeptaRuntime 原生接线 |

最短可靠路径是先把固定 Q147 当作一个明确线性读出问题，用共同目标的数值对照隔离“解得更准”的作用；再以原真实策略价值检查这个目标是否有用。不能把 ridge/LP 的最优性升级成 NDU 最优性，也不能把已有曝光日程重新命名成 fresh holdout。

## 5. 下一步决定

建议按 NEXT_REPRODUCTION_PLAN.json 分三层推进：先作者源软件资格，再冻结 Hepta 线性头适配，最后才做盲故障/输入退化的机制试验。公开包足以开始第一层；原四任务的历史端到端复现仍缺原生适配器/完整身份链；Vision 与 weight-reading audit 的原始全包尚未取得。

本次只形成执行前方案。没有新模型质量、泛化收益、速度优势或“GPT 理解全电路”的实证结论。
