# 最新 Sim-to-Real WSP 的可复现范围与 Hepta 坐标编辑推导

## 结论

已核对 2026-12-11 提交的 [Sim-to-Real Policy Repair using Weight-Space Programming, arXiv:2612.17806v1](https://arxiv.org/abs/2612.17806)。该研究用离线部署记录指导语言模型改写既有策略权重，并比较后续表现。它支持“具有结构含义的权重修改值得验证”，不能保证任意权重缺陷可被 GPT 定位、直接编辑总能改善收益，或完整流程无需曾经训练。

本目录推进一个可证明的子问题：**当输入、输出和时钟的坐标关系已经明确，如何直接编译出配套权重修改，并识别单边修改的错误**。这是机制复核和自己的推导。这里没有执行该论文的机器人基准，也没有用合成数值宣称 Hepta 模型质量提升。

## 1. 原始材料与复现缺口

已实际读取：

- [论文 v1 HTML](https://arxiv.org/html/2612.17806v1)。
- [官方项目页](https://sim2realwsp.pages.dev/)；[Code 链接](https://sim2realwsp.pages.dev/coming_soon?what=code) 在查阅时仍为 Coming soon。
- [官方日志仓](https://github.com/MinahilRaza/sim2realwsp_logs)，完整树固定为 7623497dde94632a123a68e380f855a2993fb17f。该树共有 9,284 条目、9,178 文件；除 README/.gitignore 外都是对话 input/reply，未见 .pt/.pth/.onnx/.safetensors/.npz/.pkl/.zip 权重或实验输入归档。
- README blob c795eb9cf4f1a7d1d0cbdf99a2fe3744d58c392e 明确只公开各配置的首次对话，不能视为所有重复实验。

实际读取的三段最终答复：

| 相对路径 | 文件 SHA256 |
|---|---|
| real_robot/box_pushing/opus-5.5/t060_reply.md | 14ffb377832c45f405135b24d23ef5df4653585864a1fd10836db0b59d6fbd10 |
| real_robot/box_pushing_laps/opus-5.5/t055_reply.md | 4f75ebf9fb34af2ddac1e159fb2f838212be352fc0285690842131e23d55dfa1 |
| real_robot/pose_tracking/opus-5.5/t063_reply.md | 53c5d00ee59f76218a6dd2a0eca945a781be83bbb3ce6be712dca78c44f34e9d |

日志编辑涉及输出层缩放、历史动作输入列的反向缩放、速度/误差通道调整。答复中的离线预期不等于我们的实机测量。本目录不复制完整对话或第三方模型/数据。

现在能复核的是明确坐标假设下的代数、反馈配套、clipping 顺序和物理单位一致性。原论文 checkpoint 逐参数差异、完整原始数据、同样的策略评估和训练基线，仍受原始材料缺失限制；不能写成已全量复现。

## 2. 输入坐标编辑的充分条件

设第一层
\[
h=\sigma(Wx+b),\qquad x'=Ax+c,
\]
A 为已知可逆矩阵。直接编辑
\[
W'=WA^{-1},\quad b'=b-WA^{-1}c
\]
便有
\[
W'x'+b'=Wx+b.
\]

后续层输入逐点相同，无须激活线性，也无须微分。前提是**真实坐标关系已被验证**；该式没有从权重识别 A、c，也没有证明两个物理环境只相差坐标变换。

本目录程序只实现对角 A：输入列除以对应非零尺度，bias 减去对应平移项。一般稠密 A 的公式成立，但不属于实现的已检验范围。没有 bias 时，非零平移通常不能仅靠 W 表达。

对 Hepta 的 85 维输入，必须先固定每列定义、单位、时间索引与来源。原始价格单位变化经过 First-Passage、belief、归一化和解析算子后，可能变成非线性特征关系；此时不能硬套第一层列缩放。应修正真正发生错配的编码或算子，再检查真实输入。

若两个 law 在相同可见输入处要求相反终止动作，一个没有 law 信息的确定性读出无法同时满足两种严格标签。这是信息限制。“未找到冲突的重复隐藏状态”只能描述已观察集合，不能证明表示充分。

## 3. 输出和历史动作输入的共同变换

策略为
\[
f(x,u)=V\sigma(W_xx+W_uu+b)+c.
\]
u 是上一步输出，希望新坐标满足 \(u'=su+k,\ s>0\)。配套参数为
\[
W'_x=W_x,\quad W'_u=W_u/s,\quad b'=b-W_uk/s,
\quad V'=sV,\quad c'=sc+k.
\]
因此
\[
f'(x,u')=s f\!\left(x,\frac{u'-k}{s}\right)+k.
\]

若初始历史动作也满足对应关系、两条轨迹接收同一外部观测序列，则逐步归纳得到 \(u'_t=su_t+k\)。隐藏 preactivation 完全相同，无须 ReLU/tanh 具有正齐次性。

只改输出层会让新历史动作再次进入旧尺度输入列，改变内部反馈。冻结反例取
\[
f(x,u)=2\operatorname{ReLU}(x+u)
-\operatorname{ReLU}(-x+u)+\tfrac14.
\]
在 \(s=1/2,k=1/8,x=0,u=1\) 时，配套修改要求输出 \(3/4\)；只改输出层并喂回新历史坐标 \(5/8\)，得到 \(9/16\)。差异 \(3/16\) 与浮点或优化器无关。

这不是“物理环境轨迹等价”的证明。若动作改变环境，外部观测序列也会改变，必须另外验证执行器与环境的对应关系。当前 fit53 的 B 读出不反馈隐藏表示，所以不能把上述耦合强行套在它的 49 词替换上。

## 4. clipping 合同

对 \(s>0\)，
\[
\operatorname{clip}_{[sL+k,sH+k]}(sy+k)
=s\operatorname{clip}_{[L,H]}(y)+k.
\]
必须共同变换上下界并固定顺序。旧上限、额外 tanh、独立分量限幅都不能自动满足这个等价。

例如 \(v=(3/10,1/10)\)，每分量上限 \(3/20\) 的 clipping 结果为 \((3/20,1/10)\)，与原向量叉积为 \(3/200\)，方向已变。统一乘 \(1/2\) 后为 \((3/20,1/20)\)，叉积为零。

这些代数关系不能证明缩放必然改善机器人或交易收益。真实延迟、摩擦、接触、成交和手续费变化，必须进入任务评估。

## 5. First-Passage/Reset 的时钟一致性

令新时钟 \(s=at,\ a>0\)。如果
\[
dX_t=\mu\,dt+\sigma\,dW_t,
\]
定义 \(Y_s=X_{s/a}\)、\(B_s=\sqrt a\,W_{s/a}\)，则
\[
dY_s=\frac{\mu}{a}\,ds+\frac{\sigma}{\sqrt a}\,dB_s.
\]
对时间齐次的连续时间生成元，需 \(Q'=Q/a\)，于是同一物理时刻
\[
e^{Q's}=e^{Qt}.
\]
对时变生成元，正确关系是 \(Q'(s)=Q(s/a)/a\)，不能一般写成常系数的 \(e^{Qt}\)。reset hazard 需 \(\lambda'=\lambda/a\)。首次到达、reset 时刻和事件顺序整体按 a 变换；代价率、连续折扣率除以 a，剩余期限和观测间隔乘 a。

只改变 drift 而保留 diffusion/reset/期限，会定义不同过程。读出 bias 可能遮住一些误差，却不能恢复 First-Passage/Reset 语义。

此处是时间**单位**变换。实际动力学改变不能自动解释为单位改变；停止边界、观察触发、reset 规则、成本来源和控制信息也须对应。

## 6. NDU driver 与 Z 的时钟变换

对已有良定义解
\[
dU_t=-f(t,U_t,Z_t)\,dt+Z_t\,dW_t,
\]
定义 \(\widetilde U_s=U_{s/a}\)、\(\widetilde Z_s=Z_{s/a}/\sqrt a\)，得到
\[
d\widetilde U_s
=-a^{-1}f(s/a,\widetilde U_s,\sqrt a\,\widetilde Z_s)\,ds
+\widetilde Z_s\,dB_s.
\]
所以
\[
\widetilde f(s,u,z)=a^{-1}f(s/a,u,\sqrt a\,z).
\]

Z 是鞅表示的扩散系数，不能当作模型参数梯度。若 \(f(u,z)=\alpha u+\beta z^2\)，则
\[
\widetilde f(u,z)=\frac{\alpha}{a}u+\beta z^2.
\]
若参数路径 \(d\theta_t=v_tdt\)，新速度为 \(\widetilde v_s=v_{s/a}/a\)。速度/能量代价也需按变换重新表达，不能保留旧系数就声称目标不变。

该推导只给出坐标关系，不证明任意 NDU/FBSDE 存在唯一性，也不提供一般全局最优权重求解器。

## 7. 进入 Weight-Space Programming 的方式

可审查的坐标编辑计划至少绑定：

1. 模型、feature schema、参数位置、前向顺序与反馈边。
2. 有观测依据的坐标关系、全部单位、偏置、尺度、clipping 和 mask。
3. 明确参数公式，以及该参数域表达不了的缺陷。
4. 原参数逐字备份、候选 artifact 与逆修改，先验证恢复，再评价收益。
5. 原始 forward 与真实目标验收。纯坐标等价的理论收益增量为零；修复真实接口错配后，才可能优于错配基线。

GPT 可提出解释和定位列/行，计划必须受 schema、代数与实际前向约束。未知坐标关系仍是假说。

可证明的坐标错配适合直接编译；特征遗漏需要信息修复；动作约束不一致需要合同修复；不同 law 的冲突需要先定义全局目标。不能把这些全部归为几个权重数值错误。

## 8. 固定机制检查

affine_clock_program.py 仅用标准库 Fraction：

- 9 点 preactivation 与配套输出等价；
- 输出层单独修改的反例；
- 5 步固定外部观测的闭环归纳；
- 7 点变换 clipping 恒等式；
- clipping 改变方向的反例；
- 同一时钟下生成元、drift、variance、reset、cost、参数速度与 BSDE 合同。

源码/协议在执行前封存，预算一次、3 秒 CPU、10 秒 wall、128 MiB；实际结果以 RESULT.json 或保留失败为准。没有真实模型、solver、梯度、LLM 或环境调用。通过只支持明确假设下的精确机制，不代表论文基准或 Hepta 质量结果。
