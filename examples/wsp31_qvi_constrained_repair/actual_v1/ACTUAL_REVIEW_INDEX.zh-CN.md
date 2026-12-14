# WSP31：独立证书复算与下一域的边界

本次 Kaggle 原请求已正式 COLLECTED。固定版本的 37 个 payload 加 execution manifest，共 38 个文件、16,355,215 bytes，均按原 manifest 校验。最初两次 collection 错误、恢复过程与 provider 目录/大小警告保留在 collection 中；未重复科学执行。

## 已完成的独立验证

原 producer 的 checks 字典有 19 项，all_checks_passed 为汇总。后续独立 reviewer 对 20 份实际文本完成 26 项元数据比较。root 再以独立 stdlib/Fraction 程序核对全部 11 个私有 ZIP 成员、10 个 payload 和 32 个 NPY 数组，从原 1,526-byte 母本的 90 个 F64 head words 与保存特征重建两个上界；14,988 个已保存 logits 的 first-argmax、R/E 身份与所有乘子正规化一致。

root 原任务 1a2754919e9-10ced-19efa 为 succeeded / exit 0；算术 wall 0.264752531 秒。没有重跑物理模型或求解器，也没有读取 official test。独立 reviewer 随后静审该脚本与结果，没有重复执行它。

入口：

- [原科学结果](public_evidence/run/RESULTS.json)与[完成回执](public_evidence/run/COMPLETE.json)。
- [root 独立程序](root_exact_audit.py)、[算术结果](ROOT_EXACT_AUDIT.json)、[原执行状态](ROOT_EXACT_AUDIT_EXECUTION.json)。
- [独立实际审阅](INDEPENDENT_ACTUAL_REVIEW_V1.md)及[逐项核查](INDEPENDENT_ACTUAL_REVIEW_V1.json)。
- [同一对偶的敏感性程序](same_dual_sensitivity.mjs)、[计算结果](SAME_DUAL_SENSITIVITY.json)、[独立公式审阅](INDEPENDENT_DUAL_SENSITIVITY_REVIEW_V1.md)。

原 README 和 ACTUAL_RESULT_SEALED 文件在第一次收集封存时写有 independent review pending。保留其原始字节与 hash；本页记录此后的实际审阅完成状态。

## 强保持域确实不可达

对每个母本，θ 是原 90 维 head，δ 是编辑，A 为固定错误 E 的九个目标比较，C 为原本正确的 fit/development 行 R 的全部 true-versus-competitor 比较，m=Aθ。实际冻结问题为：

\[
C\delta\ge0,\quad m+A\delta\ge t\mathbf1,\quad
\|\delta\|_\infty\le1,\qquad \tau=2^{-20}.
\]

这里 signed LP 总有零编辑、负 t 的实数可行点；结论是不能达到目标正间隔，不是 LP 自身没有可行点。

取 \(\lambda,\nu\ge0,\ \mathbf1^\top\lambda=1\)，令 \(q=A^\top\lambda+C^\top\nu\)，则 \(t\le\lambda^\top m+\|q\|_1\)。

| 母本 | R 行数 | 非零保护乘子 | 原域精确上界的近似值 |
|---|---:|---:|---:|
| raw | 5,629 | 34 | −0.8546720298683418 |
| anchored folded | 6,792 | 58 | −0.1032944022994836 |

每个证书只有一个非零目标乘子。所有分数在 ROOT_EXACT_AUDIT.json 中保留；结论使用严格分数比较，没有数值 epsilon 或求解状态代替证明。实际科学成本为 236 个完整基线 batch、14,988 个例子、2 次 LP；QP、候选编码、候选 forward、接受、BP 与 official test 均为零。

## 同一对偶还能排除哪些域

不新增 LP，也可把保护域参数化为：

\[
C\delta\ge-\alpha C\theta,\qquad \|\delta\|_\infty\le\rho,
\quad 0\le\alpha\le1.
\]

由同一非负乘子得到：

\[
t\le \lambda^\top m+
\alpha\bigl(q^\top\theta-\lambda^\top m\bigr)+\rho\|q\|_1.
\]

这不是重新优化的最佳上界。它只是已有证书的严格后验推论。

| 母本 | α=0 时必要 ρ 下界 | ρ=1 时必要 α 下界 | α=1、ρ=1 的同证书上界 |
|---|---:|---:|---:|
| raw | 153.22217355082904 | 0.9628478224665422 | 0.03297912704369147 |
| anchored folded | 12.393954931583236 | 0.07342378566413121 | 1.3035433824793197 |

“必要”意味着小于这个界不能达到原 τ；达到这个界不保证可行，也不保证 CE、Brier 或策略价值改善。α 是统一允许原正确 pairwise margin 下降的比例，不是观测到每一条 margin 都下降了该比例。

α=1 时只要求最终 margin 非负。这包含 first-argmax 保标签集合的闭包；若真实标签索引大于并列竞争者索引，仍须严格正 margin 才保住标签。两个放宽上界均高于 τ，所以旧证书不能排除较弱标签保持域。下一轮应单独冻结该域，使用精确 tie 与存储词检查，再检验实际 CE/Brier；不得把这张证书改写成“所有 head 编辑失败”。

## 对训练比较与原生实现的含义

这个结果帮助拒绝在同一强保护域反复求解，未提供新的训练对照或质量收益。历史十臂 QVI 实验仍显示同目标 direct/GD 的预测相同且质量下降；WSP31 没有通过修改报告覆盖那些负结果。

实际科学阶段由原 NumPy 物理 oracle 与 HiGHS 运行。root 算术是 stdlib，敏感性结果由一次 BigInt 纯函数计算；这些都不称为 HIA 全模型 forward。HIA 已执行的原生求解、word patch、inverse 与区间检查在各自报告中保留独立边界。

development 已参与优化和保护，不是新泛化集。原 checkpoint 字节一直保留，没有生产采用或 live rollback。本结果不证明全 166 参数不可修复、状态表示缺陷、Belief 全模块不可达、全局 NDU 最优或交易收益变化。
