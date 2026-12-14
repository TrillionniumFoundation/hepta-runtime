# 将 fixed guard 策略编译回真实 fit53 权重：已完成

## 结果

已得到一份真实 checkpoint：只修改训练 A 的 **98 个 Q 参数**，保留 Belief、hidden、physical、tables、confusion 等全部其它参数；经过 JSON 序列化、重新加载，再执行原始完整 `NumpyPolicy.predict(public,state)`，在 **1,004 个已暴露状态上完全复现 fixed learned-only guard 策略**。

IID/0 的 13 个 READ 修改全部实现；其余 **991 个未接受状态的原动作全部保留**。在两种 law 中重放完整策略，所有状态价值 hash 都与上一阶段 gate 完全一致。该 checkpoint 通过本阶段声明范围内的编译保持性验收，未部署。

同时保留了一个失败候选：minimum-L∞ LP 虽报告最优、约束残差仅 5.55e−17，实际 forward 仍有两个动作错误，因此被拒绝。之后的 minimum-Frobenius QP 是协议预先规定的另一个目标，不是看到失败后临时调 margin、半径或参数支持。

这是 **IID/0、OOD/0 已暴露 development/mechanism diagnostic**，没有新的泛化或独立收益结论。

## 协议、身份与参数支持

任何本阶段 forward 前冻结 `PROTOCOL_FROZEN.json`：

`31c60f7e6704601193e8ee8bdff2c409222c36fc5b98bfda3eadd831ad69d72f`

运行源码 SHA256：

`4ea9947c64cb7d395fa712d998c9294a4dddc3764524e6627a76a2949d215082`

训练 A 原始解压身份仍为 `608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937`。允许编辑输出层三个 continuation 行（3×49=147 标量），Belief49、输入层、物理参数和所有其余字段固定。实际两个候选均只改前两个 Q 行，各49词：WAIT/READ 共98，REPAIR 和 Belief 都未改变。

预设 Frobenius cap 为 **1.006604115**，没有根据结果更改。验收用序列化后真实 binary64 参数相对 A 的差，通过精确 Fraction 平方和核对 cap。

| 候选 | 实际ΔF | 实际Δ∞ | 改动词数 | 全部状态动作错误 | 验收 |
|---|---:|---:|---:|---:|---|
| Minimum-L∞ LP | .0970029139761 | .00996503051619 | 98 | 2 | 拒绝 |
| Minimum-Frobenius QP | **.0788099010560** | .0206895079911 | 98 | **0** | 本声明范围内通过 |

通过候选的序列化 JSON SHA256：

`c0f827f62727157bb990552e0f8c7edc856c360047b2286c208f6b81736d34bb`

通过候选 gzip SHA256：

`83258fc4dc7fb193f87091b843efd3ceaf172bc723065d5b111e4dcec8c940f8`

失败 LP 候选 JSON SHA256：

`1afa97c0ac1a82073b7fbe5d765bfe20083bfbbe3c14a780f4ccdd7256f5baf3`

完整权重、特征/约束矩阵与诊断中间件仅保存于 `private/`，已排除 Git。对外发布源码、协议、摘要和 hash 即可。

## 动作约束与执行语义

从上一阶段 certificate 恢复 topological state/action 映射，并检查 Direct 与 Own-DP 的 fixed gate policy 完全相同。使用原 six-action mask 与 `np.argmax` 最小索引胜出规则。

若目标动作是 a，对合法竞争动作 b：

- b<a 时必须严格胜出，本次固定要求分差至少 2^-24。
- b>a 时允许等分，要求分差非负。
- 两者都是固定 terminal score 时，直接核查固定比较是否成立，不把无自由参数的比较误计为可优化约束。

因此得到 **1,500 条 Q 可编辑不等式**：723 条严格竞争约束、777 条允许等分约束；另核查 **1,284 条固定 terminal 比较**。数据与约束 hash 保存在 `RESULTS.json`。

本阶段加载原 `joint_deploy.py` 的 `NumpyPolicy` 定义，**没有应用前期 checked-matmul AST 重写**。用原始 `w2 @ hidden` 再加 bias 的路径，对序列化重载后的完整模型逐状态执行 represent、tanh、head、sigmoid 和 mask/argmax。原 A 在两种历史算术路径下，所有1004状态动作都一致，最大 score 差4.44e−16。

## 为什么 LP success 没有被批准

LP 数值上满足固定约束，并最小化 L∞ 增量至 .0099650305162；但弱不等式允许数学等分，真实 binary64 路径在两个保留状态翻转了动作：

| 状态 | 应保留 | 实际动作 | 目标分数减实际胜者分数 |
|---|---|---|---:|
| IID/0，topological index60 | WAIT | READ | −5.551115123125783e−17 |
| OOD/0，topological index208 | WAIT | SUBMIT_0 | −2.7755575615628914e−17 |

两处 WAIT 都本应具有等分优先级，实际却不再等分。具体 score 的 binary64 hex 证据在 `FAILED_LP_FORWARD_WITNESSES.json`。没有给该失败候选补 epsilon、重跑 margin 或偷偷修改权重。

预先安排的 QP 以 LP 可行解为起点最小化 .5||Δ||²，SLSQP 两次迭代结束。独立数值 KKT 复核得到：stationarity∞=1.02e−16，complementarity最大9.63e−18，数值 primal-dual gap −8.67e−19（舍入量级）。这是数值凸规划最优性支持，不声称精确形式化 minimum-norm 证书。**实际模型验收依据仍是 serialization 后全部动作完全匹配及参数 cap，而不是优化器 success。**

## 两 law 完整重放

QP 候选的1004状态动作与目标逐 hash 相同。由真实 actor 决策构造策略，分别重放原 floating DAG 与上一阶段 exact-normalized rational DAG。四组完整状态价值 hash 与 gate 记录相同。

| World | Law | Root utility（rational DAG） | 相对训练 A root Δ | 最小状态Δ | 退化状态数 |
|---|---|---:|---:|---:|---:|
| IID/0 | learned | .1992449667276 | +.2478874280875 | 0 | 0 |
| IID/0 | independent | .1985821551775 | +.2555097609129 | 0 | 0 |
| OOD/0 | learned | .0514136383456 | 0 | 0 | 0 |
| OOD/0 | independent | .0846976247091 | 0 | 0 | 0 |

这些是上一阶段 guard 的收益**由实际参数模型复现**，不是新增独立效能证据。OOD 是完整保留 A，并非 OOD 提升。首轮在其余 schedule 上的失败结果没有因此失效，也未用本候选重新选择或声称全部16 worlds已过关。

## 成本、复核和重放

全过程 **4.137806 CPU秒 / 4.365783 wall秒**；其中 LP .138228 CPU秒、QP .072520 CPU秒。Python3.12.16、NumPy2.3.5、SciPy1.17.0；环境与源码身份见 `RUN_STARTED.json`。未使用大训练、GPU、Colab/Kaggle或 native HIA运行。

`MECHANICAL_REVIEW.json` 为 PASS：两候选的 private checkpoint hash、仅指定参数变化、Belief保持、cap精确平方和、成功候选动作/价值hash，以及QP数值KKT都已核对。因为原问题可行，预先安排的 infeasible/Farkas 分支没有运行，不宣称该分支产出了不可行证书。

输出 create-only。复制本目录到新同级目录，保留协议和前两阶段依赖，在没有旧 RUN_STARTED/RESULTS/private 输出的目录运行：

```bash
env OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 python -u run_compile.py
env OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 python review_compile.py
```

该结果闭合了一个具体环节：**固定不确定性集合下通过 gate 的有限策略，可以在当前真实 fit53 的冻结 hidden/Belief 中，以小范围 Q 参数修改实现，并经实际 forward 保持原证书行为。**

仍未闭合：新 law/schedule 泛化、全部原任务分布保留、未知 law 的区间覆盖、HIA native 算术稳定性、最优权重规划、NDU风险目标和部署。尤其 LP 的弱等分失败表明，迁移到另一 BLAS、native reduction或不同数值profile前必须重新执行完整动作验收，不能只复用这份NumPy验收结果。
