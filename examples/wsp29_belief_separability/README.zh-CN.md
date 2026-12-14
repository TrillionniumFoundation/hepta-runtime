# WSP29：固定表示上的 Belief49 严格可分性诊断

本研究回答一个有限、可证伪的问题：**保留 fit53 母本 A 的 hidden48，用同一行 49 个仿射参数（48 个系数和一个 bias），能否在已经暴露的 1004 个状态上，严格区分声明 law 下两个提交动作的期望价值方向？**

它不安装新的 Belief，不训练模型，不重跑 WSP26 的 LP，也不以分类方向代替 NDU 完整策略价值。它把“现有读出没有学好”和“这个固定表示上的任何 affine 读出都不能满足目标”分开。后一种结论必须有精确证书；数值求解器的状态不够。

## 当前交付状态

源码、协议生成器与合成资格已完成。第一次资格包含 **27 项手算/边界核对和一个 4 行 XOR 的微型 LP**，全部通过。实际 checkpoint 读取、实际模型 forward、实际状态的 LP 调用均为 **0**。[资格回执](QUALIFICATION.json) 记录每项检查与执行源身份。实际三问题的结果由独立执行回执产生，本文不预写“可分”“不可分”或“修复成功”。

六个科学源为：

| 文件 | 责任 |
|---|---|
| [certificate.py](certificate.py) | Fraction 精确正/负证书、alias、对偶支持函数上界、一次固定支持 RREF |
| [diagnose.py](diagnose.py) | 每个非空目标集一次 LP，与证书提取的固定顺序 |
| [run_diagnostic.py](run_diagnostic.py) | 原源/H/图身份、标签与时间/mask 元数据、三问题编排、公开/私有输出 |
| [qualify.py](qualify.py) | 手算合成资格；不读取模型 |
| [freeze_protocol.py](freeze_protocol.py) | 将源、资格、旧集身份与方法选择封存 |
| [fetch_source_bundle.py](fetch_source_bundle.py) | 逐字节复用 WSP26 的不可变公开源下载器 |

[冻结协议](PROTOCOL_FROZEN.json) 是实际执行的约束；[数学说明](MATH_NOTES.md) 给出证书证明与失败边界。旧理论依据是 [Belief49 可达性推导](../wsp19_checkpoint_research/neuron/belief_linear_diagnostic/THEORY.zh-CN.md)。本轮把该推导变成可执行诊断，没有把之前“未执行”的建议改写成已经获得的真实结果。

## 数据与三个独立问题

只使用母本 A，以及 WSP26 已绑定的两个旧 world，共 459 + 545 = 1004 状态。母本 canonical SHA、原 hidden 特征 SHA、每个 world 的 learned/independent 两个 point graph SHA，来自 [WSP26 的公开回执](../wsp26_fixed_policy_margin/evidence/cloud/run/RESULTS.json)。运行时重新构造并逐项核对，不能换 checkpoint、状态顺序或 law。

三个问题预先固定，执行顺序也固定：

1. **learned**：一个 B 同时服务两个 world，在 learned point law 下区分提交方向。
2. **independent**：一个 B 同时服务两个 world，在 independent point law 下区分提交方向。
3. **joint**：一个 B 同时满足上述两组方向标签。law 仍只是证据元数据，不能悄悄成为新输入。

每个单 law 问题最多 1004 行，joint 最多 2008 行。使用旧集的目的是检查结构可达性；没有新 holdout，也没有利用新的 32 个 world。三问题不互相挑选或修正标签，不在看到某一结果后改变后续问题。

下载器没有新增私有 checkpoint 上传，但其历史公开 source bundle **本身包含母本 synthetic checkpoint**。这与“完全没有模型作为输入”不同。生成的 H、B 与完整证书向量放在私有输出中，公开目录不复制它们。

## 标签必须先于读出优化

对每个状态和每个声明 law，只在 submit0 与 submit1 都合法时，取冻结 point graph 中的两个期望 terminal reward：

\[
d_i = U_L(s_i,{\rm submit1})-U_L(s_i,{\rm submit0}).
\]

实现把各个已存储的有限 binary64 reward 直接转为 Fraction，再做精确减法；不先做浮点差再把差包装成“精确值”。若 \(d_i>0\)，标签为 \(+1\)；若 \(d_i<0\)，标签为 \(-1\)。若 \(d_i=0\)，单列 tie，不任意制造正负标签。若两个提交不同时合法，单列 excluded。

这里的精确性针对**已冻结的点 law 期望数值**，不声称 CTMC 矩阵指数的未舍入真值已经被精确求出，更不声称未知真实 law 已知。原 law_graph 的数值来源、完整 graph hash 与 Fraction 解释一并绑定。

私有证据保留所有状态，包括零 gap 与 excluded 状态，并保留完整 public/state、mask、最优 terminal/submit 动作集合、gap、时间与 H 的身份。时间字段包括 current tick、target tick、deadline、已过时间、剩余声明 duration、pending 的 source/due tick、history 的 observation tick。原任务提交的是固定 deadline 的符号；READ 在完成时取观测。REPAIR 的原含义是 decoder 恢复，本轮没有为它发明物理 reset 或 first-passage 历史。

这些标签只说明 terminal 两方向的相对价值。它们不要求状态立即停止；continuation 仍可能更好。精确期望标签也不是某条随机轨迹最后实现的 0/1 类别。

## 有界归一化为何能诊断无界严格可分性

令 \(x_i=(h_i,1)\in\mathbb R^{49}\)，\(G_i=y_i x_i^\top\)。运行一次：

\[
\max t,\quad G\beta\ge t\mathbf1,\quad
-1\le\beta_j\le1,\quad -1\le t\le1.
\]

\(|\beta_j|\le1\) 是齐次归一化，**不是原 B 的编辑预算**。有限非空行集若存在任意实数 \(\beta\) 严格分开，除以一个足够大的正数后仍严格分开且进入单位盒；反向显然成立。最优值严格大于零，与无界 affine 族的严格可分性等价。上限 \(t\le1\) 只截断可报告 margin，不把无上限 margin 宣称成 1。

每个非空问题固定调用一次 SciPy bundled HiGHS，30 秒上限、presolve 开启，其余数值设置沿用所锁版本的默认值。即使先发现 alias，仍保留这一次预声明的数值诊断。空目标集直接报告 vacuous、归一化最优值 1，不调用 LP，不因此宣称能力改善。执行前写独立 BEFORE_SOLVE 回执，异常不重试。

## 三种结果如何产生

### 精确正证书

求解器返回的每个有限 binary64 \(\beta_j\) 按存储实数值转成 Fraction，逐行验证 \(G_i\beta>0\)。原母本 B 也按同一规则做描述性检查；如果它本来就严格分开，它本身是现成正证书，无需额外优化。

若严格成立，记录实际 margin，并用精确的正比例归一化构造单位盒的下界。若候选存在零/负 margin，绝不称该候选通过；报告的通用下界 0 来自另一条明确事实：\(\beta=0,t=0\) 总是可行。

正证书只证明这个固定数据集在理想 affine 族中可达。它不保证编辑幅度、原机器 sigmoid/clip/argmax、完整模型动作，更不保证未知数据或交易收益。

### 精确负证书

需要一个完整、独立验真的向量：

\[
\lambda\ge0,\quad \mathbf1^\top\lambda=1,\quad G^\top\lambda=0.
\]

若存在严格分离 \(\beta\)，左式会给 \(\lambda^\top G\beta>0\)，而精确 stationarity 又使其等于 0，矛盾。与这个证书等价的凸包条件见数学说明。

先检查数学值完全相同的特征是否被赋予相反标签。+0 与 −0 在实数比较中相同，但原字节 hash 保留。两行冲突直接给 \((1/2,1/2)\) 证书。没有 alias 不意味着可分：两类凸包仍可能相交。

其次，把 numerical inequality marginals 的负数部分按实际 binary64 值转 Fraction、截到非负并精确归一化；不设后验 support 阈值。若它已满足精确 stationarity，直接验真。否则仅在尚无正/负证书时，做一次预声明的 exact RREF：固定原 support 顺序、首个非零行 pivot，自由变量保留初始归一 dual 的精确值。不给失败后的另一组 support 或自由值第二次机会。

不一致、负重构权重、资源上限或仍未精确 stationarity 都保留 unresolved。RREF 的 30 秒检查在行/消元边界执行，并非操作系统级硬中止；其分数位长、方程数与支持数另有固定上限。

### unresolved 与有效的有限上界

任意精确归一、非负 \(\lambda\)，即使 \(G^\top\lambda\ne0\)，仍给单位盒问题的有效上界：

\[
U=\min(1,\|G^\top\lambda\|_1).
\]

但 **\(U>0\) 无论多小都不是无界不可分证据**。无界 \(\beta\) 可以放大残差。若 numerical dual 缺失、非有限或全零，只使用 \(U=1\) 的 cap；没有其它证书就 unresolved。数值 infeasible、success、t≈0、极小残差均不替代上述判断。

## 哪一种缺口能被定位

| 观察 | 能支持的判断 | 不能据此声称 |
|---|---|---|
| 精确正 \(\beta\) | 冻结 H 上 affine 方向有实现空间 | 已安装修复；全策略价值增加 |
| 无 alias 但有精确负 \(\lambda\) | 单个 affine B 不足 | 任意非线性读出也不足 |
| 同 H、相反严格标签 | 仅依赖这个 H 的确定性输出不能同时满足这些标签 | 未核对时间/可见信息就认定 encoder 有 bug |
| 同状态、跨 law 相反标签 | 同一 law-blind B 不能逐状态复制两个不同 oracle | WSP25/WSP27 的共同价值/retention 任务无解 |
| 无精确证书 | 当前有限证书提取未完成判定 | 数学不可能或可以靠继续训练解决 |
| 零 terminal gap | 动作集合 tie；可能是行为约定问题 | 必须把某个 argmax 代表当唯一正确动作 |

joint 的负证书尤其需要谨慎。两个 law 的独立逐状态最优方向可能互相矛盾，但原价值规划要求的是共同策略的价值/保留条件，并未要求复制各 law 所有 oracle 动作。增加部署时未知的 law ID 也不是合法的“权重修复”。

此外，原 terminal 映射 \((0,1-2p,2p-1)\) 不能靠 B 产生严格的 STOP band；改变收益合同才能表达共同正费用下的该需求。正确 submit 方向还必须胜过 continuation Q，才改变完整 argmax。修改 B 后的策略又改变后续价值，因此本轮没有越过完整 forward/Bellman/NDU 验证这一步。原源码和推导见 [冻结任务 vendor 的文件身份](../wsp26_fixed_policy_margin/PROTOCOL_FROZEN.json) 与 [既有理论第 7、8 节](../wsp19_checkpoint_research/neuron/belief_linear_diagnostic/THEORY.zh-CN.md)。

## 重放与输出

先从固定公开 commit 下载已锁定源：

~~~bash
python fetch_source_bundle.py \
  --protocol PROTOCOL_FROZEN.json \
  --runtime-commit FULL_IMMUTABLE_COMMIT \
  --destination /private_task/source \
  --receipt /private_task/source_receipt.json
~~~

在绑定的 Python 3.12 / NumPy 2.3.5 / SciPy 1.17.0、单 CPU affinity 环境中执行一次：

~~~bash
python run_diagnostic.py \
  --research-root /private_task/source \
  --output /private_task/public_run \
  --private-output /private_task/private_run
~~~

两个输出目录必须全新且互不包含，私有目录不能位于科学源目录内。公开输出包含 RUN_STARTED、POPULATION、每个非空问题的 BEFORE_SOLVE、每个问题的 RESULT、综合 RESULTS、MANIFEST、COMPLETE；失败写 FAILURE 并终止，不修补结果。

私有 allowlist 恰为：

- DATASET.json.gz
- WITNESS_learned.json.gz
- WITNESS_independent.json.gz
- WITNESS_joint.json.gz

公开结果只有元数据身份、聚合计数、求解器状态、标量精确界、witness hash；没有 H/B/dual 向量。私有 DATASET 完整保存 H 与标签，使证书可独立回放；witness 保存实际返回的 binary64 beta 和完整 Fraction lambda。原 checkpoint 在结束时再次逐字节核对，没有写回模型或线上部署。

数值 API 的官方说明见 [SciPy linprog HiGHS 文档](https://docs.scipy.org/doc/scipy/reference/optimize.linprog-highs.html)；本轮使用的具体版本、实际 bundled core 字节 SHA 与 HiGHS 版本由冻结协议和资格回执约束，不能只凭网页所述的当前版本替代执行身份。

