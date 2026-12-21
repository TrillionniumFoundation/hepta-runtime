# NDU 条件敏感度的直接求解与 Weight-Space Programming 接口

本附录把 2026-12-21 读取的产品源码与本轮真实检查点实验接起来。源码固定为 `TrillionniumFoundation/hepta-private-ci@7e6060e2290d126527565933ba74a50836990ed0`。本次是源码审阅和数学推导，没有启动模型、生成新样本、重跑已曝光测试集，或修改 Pocket4 的选中权重。

## 1. 已存在的计算入口

产品包含从条件样本到线性噪声敏感度，再到 Q24 系数的计算链：

| 文件 | 本次核对的实际行为 | Git blob |
| --- | --- | --- |
| `conditional_moments.rs` | 中心化在线总体矩；同一条件分层与时长；除数为 n | `b0ab72d328508013f07aa915e7ab258924d43d7e` |
| `covariance.rs` | 缩放 Cholesky、三角求解、条件数与残差诊断 | `985df3333fc8b7664ac867c53a9f7111e6dd999f` |
| `covariance_profile.rs` | 1–32 个 driver、1–8 个 utility，以及量纲和数值范围 | `4c288a14e6f1763515a325d9d7bf21deb7a0c12a` |
| `z_conversion.rs` | 原坐标或已声明白化坐标转换；Q24 最近偶数舍入 | `23e9ef7089e59b5e7fdeafd1a8a8d26751deebc6` |
| `coefficient_profile.rs` | 绑定模型、归一化、runtime、单位、协方差和转换版本 | `6643f52aee0c689142323d967f976b76395c7c8b` |

输入为 2–512 个样本，时长须相同且位于 1,000–3,600,000,000 微秒。条件分层 digest 相同是接口一致性检查；这些字节本身不能证明条件变量没有未来信息，也不能证明有限分层等于完整条件期望。

令增量为 m、后续效用为 u，先中心化：

\[
m_c=m-\mathbb E[m\mid\mathcal F],\qquad
u_c=u-\mathbb E[u\mid\mathcal F],
\]
\[
\Sigma=\mathbb E[m_cm_c^\top\mid\mathcal F],\qquad
B=\mathbb E[u_cm_c^\top\mid\mathcal F].
\]

实现解的是 `Z Σ = B`。只有 `Σ = dt I` 时才可简化为 `Z = B/dt`。若存储每秒协方差 `Q=Σ/dt`，实现将右端也除以 dt，求 `Z Q=B/dt`，保持相同的原增量坐标语义。它没有显式形成逆矩阵。

经验矩采用除数 n；源码没有把 n−1 的估计混入另一个使用 n 的交叉矩。实际经验矩可能奇异；当前 profile 拒绝非正定、过度病态或系数越界情形，没有悄悄加 ridge、截断奇异值或采用伪逆。

## 2. 免梯度求解能够严格保证什么

以下推导既适用于满足假设的真实条件矩，也适用于固定有限样本的经验矩；两种对象必须分别命名。假设 Σ 对称正定，定义固定条件分层的平方预测损失

\[
\mathcal L(Z)=\mathbb E[\|u_c-Zm_c\|_2^2\mid\mathcal F].
\]

展开得

\[
\mathcal L(Z)=\mathbb E[\|u_c\|_2^2\mid\mathcal F]
-2\operatorname{tr}(ZB^\top)+\operatorname{tr}(Z\Sigma Z^\top).
\]

令 `Z* Σ=B`。对任意 E=Z−Z*，交叉项因正规方程抵消，因此

\[
\boxed{\mathcal L(Z)-\mathcal L(Z_*)
=\operatorname{tr}(E\Sigma E^\top)\ge0.}
\]

正定性还给出唯一性。一次稳定线性系统求解可以得到这个固定问题的最优线性敏感度，无需反向传播。计算条件矩、求解、转换、验证和取得原始标签都仍有成本。

### 2.1 数值残差对应的损失界

候选 Z_hat 对同一精确矩的残差为 `R=Z_hat Σ−B`，则 `Z_hat−Z*=R Σ^{-1}`，从而

\[
\mathcal L(\widehat Z)-\mathcal L(Z_*)
=\operatorname{tr}(R\Sigma^{-1}R^\top)
\le \frac{\|R\|_F^2}{\lambda},
\quad 0<\lambda\le\lambda_{\min}(\Sigma).
\]

实际使用需要有效的残差上界和特征值下界。Rust 程序报告的是 binary64 数值诊断，字段名也明确写 `estimate`；不能把一次浮点估计直接解释为严格机器误差界。

### 2.2 Q24 写入的附加误差

假设已处于原增量坐标，每个系数精确按 Q24 最近偶数规则转换，没有溢出或投影。写入矩阵 `Z_q=Z_hat+Q_e`，utility 维数 r、driver 维数 d，则

\[
\|Q_e\|_F\le 2^{-25}\sqrt{rd}.
\]

当前维度上限给出 `rd≤256`，故理想量化界至多 `2^{-21}`。写入后的残差为 `R+Q_e Σ`，所以

\[
\mathcal L(Z_q)-\mathcal L(Z_*)
\le\frac{\bigl(\|R\|_F+2^{-25}\sqrt{rd}\,\|\Sigma\|_2\bigr)^2}{\lambda}.
\]

源码把允许转换的绝对系数上限限制在 `2^29`，使乘以 `2^24` 后仍位于 binary64 精确整数范围。该定理说明正确转换应控制什么；本附录没有对全部 binary64 输入证明机器指令语义，也没有把现有浮点误差容差重新解释为精确有理数界。

若源头是白化坐标，先解 `Z_m L=Z_xi`。三角求解误差属于坐标转换误差，须先计入 Z_hat；不能用量化的半 ULP 界覆盖整个白化求解。

### 2.3 经验矩与真实环境的差距

设真实矩为 Σ、B，经验矩为 Σ_hat、B_hat，并另有可靠界

\[
\|\Sigma-\widehat\Sigma\|_2\le\epsilon_\Sigma,
\quad \|B-\widehat B\|_F\le\epsilon_B,
\quad \lambda_{\min}(\widehat\Sigma)\ge\widehat\lambda>\epsilon_\Sigma.
\]

记经验残差 `R_hat=Z_hat Σ_hat−B_hat`。由恒等式

\[
\widehat Z\Sigma-B
=\widehat R+\widehat Z(\Sigma-\widehat\Sigma)+(\widehat B-B)
\]

及 Weyl 下界，得到

\[
\|\widehat Z-Z_*\|_F
\le\frac{\|\widehat R\|_F+\|\widehat Z\|_F\epsilon_\Sigma+\epsilon_B}
{\widehat\lambda-\epsilon_\Sigma}.
\]

它把求解、协方差估计和交叉矩估计的误差分开。当前 Pocket4 资料没有给出这里需要的时序外条件矩误差界，本附录也没有构造它们。重复观察同一条旧报价或同一已暴露轨迹，不能把这些误差缩成零。

## 3. 怎样进入真实权重编辑

`ZEstimateV1` 和 Q24 投影已经是有类型的候选系数，但不意味着已修改神经网络 ConditionalZHead。本轮 Pocket4 检查点主要是 Laya/mmBERT 主体和 scorer/ACT 小型适配器。实际编辑还需要四个连接：

1. 标明哪组真实参数产生 Z，以及条件特征、偏置、坐标和单位。
2. 线性头可在固定表示后写入已求系数；非线性头通常不能由若干 Z 值唯一反推内部权重。
3. 候选进入未来兼容快照；缓存、归一化、状态按版本兼容规则更新。
4. 分别验证数值一致性、预测误差、外部未来结果和全局递归效用。

本轮 HCSN 的实际结果表明：固定表示上的直接 OLS 头达到了平方损失目标，却没有超过原模型的分类准确率。正规方程不能代替端到端验证。Z 是噪声敏感度，也不是 `dU/dθ`。

## 4. 六类机制的接入条件

| 机制 | 可直接求解或编辑的部分 | 另需验证的条件 |
| --- | --- | --- |
| 状态表示 | 固定语义坐标下的读出、对齐、校准 | 压缩状态是否足够预测下一步；历史信息是否仍有增量价值 |
| First-Passage/Reset | 声明停止和重置边界后的系数与阈值 | 右删失、到达时刻、reset 状态、实际持续时间 |
| Call/Put 双通道 | 一致坐标下的共同小矩阵编辑 | 对称性、符号、共同 Belief 和参数互作 |
| Belief | 固定因果条件分层上的概率或 logit 校准 | 支持、归一化、未来信息泄漏、时序外分布 |
| Continuation Q | 固定状态和 law 下的读出、解析边界 | 合法动作、时长、终止、策略引起的分布变化 |
| NDU 价值控制 | 条件 Z、Q32 递归、共享输入收益差 | discount、舍入、饱和；局部增益到根效用的传递 |

该表不是六项已在 Pocket4 全部实现的声明。研究模型角色、产品接口和真实 tensor 必须通过实际计算图对应，不能仅按名称拼接。

## 5. HeptaRuntime / HIA 的具体边界

已有 HIA Q32 单步与独立矩形区间原语可以复用。共享输入 gain 原首次正式事件为 `budget_exceeded`，须以实际后续资格结果为准。已有 26-limb 投影属于特定 F32 有理投影原语，不等于实现了 32 维协方差 Cholesky、条件矩估计或完整 NDU 优化器。

接入顺序为：冻结样本和语义；GPT 选择参数组与验证计划；直接线性求解产生有界候选；数值原语检查范围和转换；真实验证任务比较结果与成本；最后保留原权重或提交兼容候选，失败修改逐字回滚。不支持的 profile 返回不可用。

通用矩阵求解和消费接口仍是工程缺口。本附录没有新增生产选择权、修改评价目标，或宣称 GPT 已理解完整大模型电路。

## 6. 固定来源

- [条件矩实现](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/codex-rs/hepta-ndu/src/conditional_moments.rs)
- [协方差求解](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/codex-rs/hepta-ndu/src/covariance.rs)
- [协方差 profile](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/codex-rs/hepta-ndu/src/covariance_profile.rs)
- [Z 坐标与 Q24 转换](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/codex-rs/hepta-ndu/src/z_conversion.rs)
- [系数绑定与投影](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/codex-rs/hepta-ndu/src/coefficient_profile.rs)
- [NDU FBSDE 与参数控制](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/docs/learning/NDU_FBSDE_SPEC.md)
- [Neuron 执行与快照](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/7e6060e2290d126527565933ba74a50836990ed0/docs/readiness/NEURON_RUNTIME_EXECUTION.md)

本次新增模型 forward、训练、数据划分和显著性检验均为零。本文不替代原研究报告的完整失败和成本记录。
