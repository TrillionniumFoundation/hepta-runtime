# WSP31：真实 QVI Checkpoint 的受约束权重修复

**本提交完成冻结源、资格与独立静态审阅；实际 WSP31 模型前向和求解仍为 0。** 它针对旧十臂实验中“readout MSE 下降但准确率、CE、Brier 全部退步”的结果，预先定义不同的质量约束。旧实验与其负结果完整保留，不能把本实验当作旧实验的重新评分。

## 固定问题

两个母本依次为 `trained_raw` 与 `trained_anchored_folded`，各 1,526 bytes / 166 个 binary64 参数。仅允许最后 90 个物理 readout 词变化，前 806 bytes 逐字保持。输入是已公开原文件的 14 个不可变 URL，按字节数与 SHA-256 核验；原私有 feature cache、per-sample archive 不作为科学输入，也不上传云端。

每个母本先在原 fit 5,999 与 development 1,495 行做完整前向。R 是这个母本本次实际预测正确的全部行；E 是错误 fit 行中原始行号最小者。E 不因失败更换；development 已被用于约束，不能声称独立验证。已暴露的 official test 不加载、不评分。

保持原始物理特征 x=[8 features;1]，不标准化、不换 gauge。令 d 是 90 词增量，C_R 包含每个保护样本的九个正确类间隔。先解一次有符号 margin LP：

\[
\max_{d,t}t,\qquad C_Rd\ge0,\quad m_E+A_Ed\ge t,\quad\|d\|_\infty\le1.
\]

d=0、t=min(m_E) 始终给出实数可行点；数值求解器报 infeasible 不构成数学不可达证明。只有精确对偶上界 U<τ 才能证明该固定约束域不能达到 τ=2^-20。这个保护锥比“只保标签或 CE 不增”更强，结论不能外推到其它编辑域。

若实际返回点通过原问题的精确 τ 可达性检查，再解一次最小物理范数 QP：

\[
\min_d\tfrac12\|d\|_2^2,\qquad C_Rd\ge0,\quad m_E+A_Ed\ge\tau,\quad\|d\|_\infty\le1.
\]

这不是对 LP 最优 margin 的二次词典序优化。只有这个固定 τ 的最小范数候选，不生成额外候选。

## 精确证书与完整验收

候选写入文件、重新加载后，实际增量按两个存储词分别转换 Fraction 再相减。QP primal、dual、gap 全部使用原未舍入 RHS；solver 的向上取整 RHS 不替代原问题。gap 必须在 [0,2^-30]，非零 gap 只给 suboptimality 上界，零 gap 才能称精确最优。

通过该门才进行完整 candidate forward，要求：

- 所有物理特征词与本母本的完整 baseline 逐位相同；
- R 的标签全部保留；
- 每个 R 的实际 CE 不增加，epsilon 固定为 0；
- 固定 E 在实际完整前向中纠正。

通过意味着 fit 正确数至少增加 1、development 正确数不减少；它不保证所有原错例的 loss 降低。因此仍分别报告全部 fit/dev accuracy、CE、Brier 和错例转移。它不证明未见数据表现、交易收益或全局 NDU 最优。失败保留不可变母本及失败证据，没有生产参数采用，也不把“保留母本”称作生产回滚。

## 预算与可复核文件

| 项目 | 冻结上限 |
|---|---:|
| 原完整 baseline | 2 |
| 条件完整 candidate | 2 |
| 原 oracle batch calls | 472 |
| 完整前向 example evaluations | 29,976 |
| 实际 HiGHS run | 2 LP + 2 QP |
| 每次 solver | 30 秒 |
| 内层科学 deadline | 1,800 秒 |
| CPU / 请求 RAM | 1 / 4 GiB |
| backward / official test | 0 / 0 |

Colab 路由单任务上限为 600 秒。按原两个母本完整 fit+dev 前向时间外推，四次完整前向约 448.47 秒，加最大 solver 120 秒已接近该上限，尚不含准备与精确证书。UTC 13:53 的只读 Kaggle 评价已报告固定原账号可用，拟采用合法 2,400 秒 CPU 请求；具体运输协议、实际分配和运行证据另行记录。本提交没有提交 compute 任务，也不更改原 WSP27 的未知提交状态。

Python 3.12、NumPy 2.3.5、SciPy 1.17.0、HiGHS 1.8.0 和 solver binary SHA 仍按原资格强制绑定。冻结协议、科学候选与验收门不会为迁就路由而放宽。

[冻结协议](PROTOCOL_FROZEN.json) 的 SHA-256 为 `f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57`。15 个源、17 个资格证据的 hash 链已逐项核对，45 文件原出版包逐字保留。v1/v2 tiny solver 资格未重跑，另一次纯控制资格完成 8/8，0 模型/数据/oracle/solver；它标明使用不同的 Python 3.14.4 控制环境，没有冒充实际 solver 平台。

- [完整执行合同](FULL_FORWARD_EXECUTION.md)
- [原数学约束合同](EXECUTION_CONTRACT.md)
- [独立 runner 审阅](evidence/INDEPENDENT_REVIEW_RUNNER_V1.md)
- [根代理静态审阅](STATIC_REVIEW_ROOT.json)
- [45 文件出版身份](PUBLICATION_MANIFEST.json)
- [旧十臂负结果](../wsp19_checkpoint_research/neuron/qvi_readout_results/README.zh-CN.md)

`FIXED_CASES_OBSERVED` 与退出码 0 只表示两个固定 case 有观察报告。是否接受，必须读取每个 case 的 `status` 与 `accepted`。

## 已冻结的云端运行程序

单次 Kaggle CPU 运行程序单独冻结在 [cloud_transport](cloud_transport/CLOUD_TRANSPORT_README.md)。准备阶段须在 400 秒内完成，科学子进程硬上限为 1880 秒，原科学协议仍为 1800 秒，路由总预算为 2400 秒。提交前须核对最终源文件和三件输出 artifact 的计划绑定。本次发布只记录准备、资格检查与静态复核，尚不构成实际科学调用完成或候选修复通过的证据。
