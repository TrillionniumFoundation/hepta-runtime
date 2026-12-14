# 下一阶段：bank7 隐单元编译与 B/Q 联合权重编辑（仅方案，未执行）

本文件在首轮结果完成后提出。它不修改 `PROTOCOL_FROZEN.json`，不把新方案计入首轮实验，不宣称候选已存在或已提升收益。若实施，应先另立协议、冻结支持集合与新数据，再运行。

## 1. 与已有成果的区别

当前主干 `qualification/wsp_analytic_belief_program_20261201/native_belief.rs` 用 supplied-law 区间后验决定是否交换两条 terminal score，保留原置信度。这是运行时结构干预，不是重写 `85→48→4` 的神经元。

`qualification/wsp_homogeneous_belief_circuit_20261201/src/lib.rs` 明确限定两个隐状态、一至两 tick、budget≤1 的有理数 affine/ReLU 原型；它没有读取真实 checkpoint，也不是当前 Hepta runtime profile。

历史 `wsp_fit53_q147_compiler_20261204` 固定 hidden features 后修改 Belief 输出层和 Q 输出层。已找到的证据不足以证明曾完成下面这项“把解析 bank7 显式接入若干现有 tanh 隐单元，再联合求解输出层”的实验。因此应把它列为候选新阶段，而不是宣称历史工作完全未覆盖联合 B/Q。

## 2. 参数位置与有限支持

fit53 的输入为 `public43 + current_mass33 + forecast_bank9`，零基 `bank7` 位于输入索引 `43+33+7=83`。它是 checkpoint 自身转移表和 confusion 下的 deadline endpoint 正号概率，不是未知真实环境 posterior。端点、first-hit、ever-hit 三种事件不能互换。

预先固定少量隐藏槽位集合 \(J\)，例如最多 4 个。每个被选槽位只进行以下解析替换：

\[
W^{(1)}_{j,:}=a_j e_{83}^{\mathsf T},\quad b^{(1)}_j=-a_j c_j,
\quad h_j(p)=\tanh(a_j(p-c_j)).
\]

这里 \(a_j,c_j\) 在任何新质量评估前固定。其它输入层行、physical raw、生成元、转移表、confusion 保持原值。后续仅拟合 4 个 affine 输出行（196 个参数，包括 bias），并记录输入层真实改动词数。最多 4×86+196=540 个可改标量的上界必须明确；它不再是 147 参数编辑。

不能只凭某个神经元“权重小”就断言其可删除。选择槽位若依赖数据，必须只用冻结 TRAIN，记录每个输出通道 \(|W^{(2)}_{kj} h_j|\) 的上界以及消融损失。若没有低影响槽位，方案应显式失败或换成另一个预注册分支，不能偷偷扩大网络。

## 3. 为什么不能声称精确解析 Belief

现有第四输出为 \(\sigma(z)\)。有限 affine/tanh 权重无法在整个 \([0,1]\) 上精确表示 \(z=\operatorname{logit}(p)\)，因为 logit 在端点发散。即使只在 \([\epsilon,1-\epsilon]\) 上做确定性逼近，也必须报告最大概率误差，并把端点处理和裁剪写入协议。

可以预先选定 \(\epsilon\) 与有限 tanh 基，在一维区间上做 minimax affine 拟合，然后把系数直接写入 Belief 输出行。固定基后的求解是线性/凸问题；它不是 GPT 凭语义猜几组浮点数。也不能用同一批后验样本既选基又宣称独立误差证书。

对原 Belief 行，若保留了其它 hidden 输入，它们会引入与 bank7 无关的项。必须决定将这些项全部置零，或把它们作为残差拟合并用区间界核验；不能仅添加四个新基就称“解析回路”。

## 4. 联合 Q 保留条件

替换隐藏槽位会改变每一个旧 Q 输出。必须在新特征 \(\widetilde H\) 上重新求解 Q，不能先改 Belief 再假定其余行为不变。

冻结保留集合 \(R\) 后，精确保留分数需要解

\[
\widetilde H_R\Theta_Q^{\mathsf T}=Q_{\rm old}(R).
\]

该线性系统未必可行；残差不能被忽略。更实际的约束是对保留动作 \(a_s\) 要求

\[
q_{a_s}(s)-q_a(s)\ge \gamma_s\quad(a\ne a_s),
\]

并对允许编辑的状态先由有证明的局部策略改进器给出目标动作。Belief 决定的 terminal scores 若在本阶段已经固定，Q 三行的动作约束仍可写成线性不等式。LP/QP 可最小化 \(L_1\)、\(L_2\) 或输出扰动，求解失败就保留旧 checkpoint。

浮点落盘后必须重新执行原生 decoder、tanh、sigmoid、点积及 tie-break，再核验实际动作；实数线性可行性不等于机器浮点动作可行性。

## 5. law mismatch 必须进入接受条件

首轮实证表明：own-law DP 在自身 law 上 7,773 个状态都不退化，但在独立环境 law 中有 IID 104、OOD 57 个状态退化。故目标动作不能只来自“更准确地解自己的模型”。

可以对一个预先冻结的 law 集合或有来源的转移/观测区间，要求每个候选在各 law 下都满足 baseline-policy advantage 下界非负，再由有限 DAG 反向递推核验完整策略价值。若 law 集合只包含两个已知模型，这个保证也只涵盖这两个模型；不得称对所有真实市场鲁棒。

如果无法给出有覆盖来源的 law 不确定性集合，阶段目标应降低为“定位 B/Q 耦合及保留性代价”，而非宣称泛化修复已闭合。

## 6. 必须冻结的对照与退出条件

对照应包括训练 A、只改 Q、只改 B 输出行、只改隐藏 bank7 回路、联合隐藏/B/Q、同支持梯度训练，以及独立的结构解析 B/DP 参考。所有新权重方法必须使用相同新 TRAIN 信息；结构解析参考须单独标识。一个选定 checkpoint 的重复 schedule 不等于多独立 fit。

建议主要目标为独立冻结 law/schedule 上、相对训练 A 的完整策略价值与保留性；Belief MSE、Q MSE、回路逼近误差是机制指标。先锁定非退化阈值、最多候选数、参数支持和计算预算，再运行。达到预算仍未满足门槛应报告失败，保留原模型并记录失败候选；不可根据测试结果扩大支持或重选基。

这一阶段尚未执行，也未形成可部署候选。
