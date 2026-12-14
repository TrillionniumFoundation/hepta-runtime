# fit53：直接编辑、同支持梯度训练与 law mismatch 的冻结实验

## 结论

已恢复真实历史训练末 checkpoint A 以及历史 Q 输出层编辑 C/M，并完成事先固定协议的小规模实验。**把 continuation 拟合目标更精确地求到最优，并没有带来端到端策略提升；同支持梯度下降充分收敛后与直接解产生相同动作和价值。** 解析 Belief 的结构替换能改善部分 OOD 均值，但仍不能保证全部状态不退化。自身模型下的最优 DP，也不能把不退化保证直接迁移到另一个环境 law。

本轮没有接受或部署任何新 checkpoint。结果在 `RESULTS.json`、`FITTING.json`、16 个 `worlds/*.json` 及两份 REVIEW JSON 中；所有数字来自本轮实际执行。历史原型和后续计划不计入本轮新成果。

## 1. Checkpoint 与源码身份

来源是 `hepta-private-ci` 历史提交 `5669aa349fde9eb0b6692dbfaa55a1b9897f6e69` 的 Git 对象，路径前缀 `tools/hcsn/wsp_native_value_20261105/value_edit/`。恢复只读对象，没有 reset 或覆盖原工作树。

| 模型 | 角色 | 原始解压字节 | 原始解压 SHA256 |
|---|---|---:|---|
| A | 训练完成模型，主对照 | 384440 | `608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937` |
| C | 历史 continuation 编辑 | 641543 | `56f1440b6ac62ed8c35edbeabfff7503e8aab4c5d739f9dc1487f6845890e437` |
| M | 历史 MSE-Q 编辑 | 641544 | `58e796abe4c9185f1731666f1329b89b87682f15f5993d06b82dda9357c6101d` |

这些是原始文件字节身份。JSON 序列化不同可能对应相同参数，不能与历史 `d64fe...` 等其它文件身份混写。

A 为 `joint-policy-v1`、fit53、renewal，85/48/4 网络，总参数记录为 4,332。输入是 public43、current mass33、forecast bank9；48 个 tanh 隐单元产生 3 个 continuation 输出和 1 个 sigmoid Belief 输出。terminal scores 为 `1−2p` 与 `2p−1`。

本轮核验 C/M 除输出层前 3 行及 bias 外，所有其它 JSON 参数完全相同，Belief 行的 binary64 词不变。C/M 各改 147 词，ΔF 分别为 0.2214354430、0.7112603440。因此 C/M 没有直接修复 Belief、hidden representation、physical raw 或 reset 模型；不能据此断言某个未改参数必然“损坏”。

这不是 pocket4 当前训练任务的实时快照，也不是新抓取的 HeptaTrader 市场 checkpoint。

## 2. 冻结协议与数据

在任何 policy forward 前创建 `PROTOCOL_FROZEN.json`：2026-12-14 01:26:47 UTC，即 America/New_York 的 2026-12-13 20:26:47。SHA256：

`1e334647cc75cd88e9d59fe760c140dd006b4087149ffd16c0468b14df23469f`

这是本地 create-only 顺序记录，不是外部时间戳注册。`RUN_STARTED.json` 固定了运行源码与环境身份。

- TRAIN 固定取原 64 个 world 的前 8 个，`train_fit53_0000` 至 `0007`，完整枚举 3,632 个合法状态，没有按结果挑选。
- 先冻结种子、字段顺序和域，再生成 8 IID + 8 OOD 新 public schedules，分别 4,047 / 3,726 状态，共 7,773 状态。检查未与原 TRAIN、已保存历史 schedule 完全重复。
- 这是**已公开 law 内的新随机 schedule**，不是未知生成 law、新市场数据或新独立训练 seed。结论仅为单 fit 条件性诊断。
- 状态保留 tick、budget、pending、broken、history 和 charges，没有合并费用不同的状态。

两种评估 law 为：checkpoint 存储 transition tables + TRAIN-fitted decoder confusion（learned）；原冻结独立 33-state CTMC tables + 同一 confusion（independent）。Independent law 只进入 evaluator，不进入新候选拟合。它仍不是未知真实 decoder、连续市场或真实交易 law。未读取 packet 或调用市场/Owner I/O。

## 3. 编辑与梯度对照

在 TRAIN 上评估训练 A 的完整 learned-law 策略，生成 continuation policy-evaluation 目标，并按原 `anchored_targets` 与 A 的 terminal 标度对齐。权重固定为 0.5 baseline occupancy / 全状态均匀混合。令带 bias 的 frozen hidden 为 H，原 Q 为 θ，各行求解：

\[
\min_\delta\;\tfrac12\sum_i w_i[H_i(\theta+\delta)-y_i]^2
+\tfrac{10^{-3}}2\|\delta\|_2^2.
\]

直接法解 3 个 49×49 系统。GD 从零增量独立开始，步长是各系统最大特征值倒数，每行固定 2,000 或 20,000 步。没有 direct warm start、测试选择、裁剪或结果后调参。三份新候选恰好各改 147 词，Belief、hidden、physical、tables、confusion 均不变。

这是同支持、同目标、同数据的梯度训练对照；并非全模型重训或 wall-spend 严格匹配。C/M 仅是历史描述性对照。

| 方法 | 目标值 | 梯度残差∞范数 | ΔF | 拟合 CPU 秒 |
|---|---:|---:|---:|---:|
| A | .0130606502655 | .03486775346 | 0 | 历史 |
| C | .0131418054693 | .04617648181 | .2214354430 | 历史 |
| M | .00899794208129 | .01736162534 | .7112603440 | 历史 |
| Direct ridge | .00626590025516 | 2.60e−17 | 1.0066041150 | .000937 |
| GD 2,000 | .00628268907985 | 7.04e−5 | .9326819565 | .031409 |
| GD 20,000 | .00626590026149 | 4.81e−8 | 1.0065773766 | .330751 |

TRAIN H 数值秩为 49。直接解达到该凸目标的数值最优；GD20,000 虽系数最多还差 4.69e−5，但在全部 7,773 状态、两种 Belief 设置上，动作及完整价值与 direct 的 64 组 hash 全相同。因此没有直接编辑质量优于充分优化的同支持训练的证据。

TRAIN 准备 4.622553 CPU 秒，系统准备 .014633 秒，全轮 21.686153 CPU / 25.869910 wall 秒。不到 1 毫秒的 solve 不能代表全流程加速，也不是 Colab/Kaggle GPU 训练替代结论。

## 4. 端到端结果

数字是固定有限 law 下从初始状态出发的精确枚举期望线性 utility，非交易收益。表内为相对 A/learned 的均值变化；A 的绝对均值分别为 learned IID .190971368、OOD .179028755，independent IID .198119714、OOD .195396058。

| 策略 | Learned IID Δ | Learned OOD Δ | Independent IID Δ | Independent OOD Δ |
|---|---:|---:|---:|---:|
| C / learned | −.065236 | −.062399 | −.063537 | −.058986 |
| M / learned | −.062141 | −.022399 | −.050873 | −.018986 |
| Direct / learned | −.046489 | −.034913 | −.045836 | −.032781 |
| GD20,000 / learned | −.046489 | −.034913 | −.045836 | −.032781 |
| A / analytic bank7 | +.003334 | +.065522 | +.004902 | +.076328 |
| C / analytic bank7 | −.056191 | +.067040 | −.052446 | +.077862 |
| M / analytic bank7 | −.066163 | +.044487 | −.057632 | +.058989 |
| Direct / analytic bank7 | −.048681 | +.044554 | −.048132 | +.052179 |
| Own-law exact DP | +.084632 | +.156637 | +.084619 | +.169612 |

`analytic bank7` 是运行时替换 terminal score 的**结构干预**，不能算成 weight-only 成果。Own-law DP 也只是结构参考。Independent-law DP 的参考最优 root utility 为 IID .2861311742、OOD .3650084154；own-law DP 的 OOD 初始状态值恰好等于该参考值，并不意味着所有状态都最优。

## 5. 保留性与机制解释

全部合法状态比较完整策略价值，退化阈值固定为 −1e−10。这是 binary64 数值核验，不是有理数形式证书。

| 策略 | Learned IID/OOD 退化状态 | Independent IID/OOD 退化状态 |
|---|---:|---:|
| C / learned | 139 / 15 | 139 / 13 |
| M / learned | 172 / 35 | 180 / 30 |
| Direct / learned | 230 / 93 | 239 / 89 |
| A / analytic bank7 | 194 / 101 | 302 / 161 |
| Direct / analytic bank7 | 273 / 66 | 374 / 122 |
| Own-law exact DP | 0 / 0 | 104 / 57 |

Direct 在 independent law 最差状态 Δ 为 IID −.454842786、OOD −.609353296。A 的解析 Belief 替换虽改善 OOD 均值，最差状态仍 −.13。**所有新权重候选及 B/Q 组合均未通过全状态非退化门槛。**

Own-law DP 在自身 law 全状态通过，但 independent law 最差 Δ 为 IID −.089035961、OOD −.030882800。这实际证明模型内保留证据不能自动迁移到不同环境 law；均值上涨或初始状态最优不能替代这种保证。

Independent OOD 的全状态 Belief MSE 从 learned 的 .006971008 降为 bank7 的 .000547417，策略仍有状态退化。原因之一是 terminal score 改变后，与旧 Q 的尺度、继续/停止边界和信息成本未同步。一般反例：真实终止价值 .1、继续价值 .05，而旧 Q 把继续估成 .15；原过高终止置信度可能恰好选择较好的终止，单独修正 Belief 后却转向较差的继续。概率校准不单独决定控制收益。

TRAIN 上未受 affine head 容量约束的理想 anchored 策略均值为 .322800742，A 为 .250675161；说明已知 TRAIN 有策略机会。但统一 49 维 affine 加权回归不保留各状态动作 margin，更不保证新 schedule 行为。要归因到具体表示/权重缺陷，仍需单独冻结的新实验，不能把此线索当成已证明的唯一原因。

本任务 terminal 通道是固定 deadline 的 endpoint sign 互补分类，不是 ever-hit 的独立上下通道；不能为 First-Passage/Reset 记忆验收。也未识别真实错误的 NDU Z head，utility 为线性，因此没有 NDU 风险目标已修复的结论。后续 bank7 hidden/B/Q 编译方案见 `NEXT_BANK7_PLAN_REVIEW_ONLY.md`，尚未执行。

## 6. 复核与重放

机械复核 PASS：协议/源码 hash、16 worlds、7,773 状态、候选只改147词、Belief不变、JSON binary64 round trip、direct/GD20,000 的64组动作与价值hash及汇总一致。补充 input review 核对原 TRAIN gzip hash 和实际前八个 ID。

每个 world 的 A root value 与原独立递归执行器逐数值相等；own-law DP 回放在声明容差内匹配。历史 checked NumPy arithmetic 核验224,876次乘法，BLAS与显式 reduction最大差1.33e−15，非有限数为零。

沿用的是历史 NumPy profile，不是当前 HIA native 的乘加/tanh/sigmoid/bias 顺序认证；没有重新修复已闭合的 FMA 问题。

脚本 create-only，不能在原目录覆盖证据。完整重放应把 `PROTOCOL_FROZEN.json`、`run_audit.py`、`materialize_sources.py`、`review_results.py` 复制到新同级目录，从有权限的对象库恢复依赖后运行：

```bash
python materialize_sources.py /path/to/hepta-private-ci
env OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 python -u run_audit.py
env OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 python review_results.py
```

Python 3.12.16；实际 NumPy版本以 `RUN_STARTED.json` 为准。CPU单线程环境，无Torch。保留原协议文件，重放相同 schedule/参数定义；新计时可不同。

三份候选存于 `private/`，已排除Git。可发布通用代码、协议、汇总和hash；不要把权重数组加入公共repo。本轮未推GitHub，由根任务统一整合。

未闭合：实时pocket4身份、未知law/真实packet或市场验证、多独立fit、原生Runtime验收、联合hidden/B/Q weight-only修复、NDU目标、完整自动回滚与全模型等预算对照。未将这些项目记为通过。
