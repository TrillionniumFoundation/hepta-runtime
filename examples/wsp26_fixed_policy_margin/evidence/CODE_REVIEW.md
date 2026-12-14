# WSP26 固定 oldguard margin：五文件源码独立审阅

审阅者只读 `certificate.py`、`run_margin.py`、`freeze_protocol.py`、`test_certificate.py`、`fetch_source_bundle.py`，并核对复用的 `guard_weight_compile` 行构造与 exact_rhs。没有执行 LP、synthetic qualification、模型 forward 或训练，没有修改实现者源码。审阅发生在首次真实搜索之前；具体文件哈希见 `READ_ONLY_REVIEW.json`。

## 结论

所读版本已落实数学审阅要求，未发现阻塞错误。此结论限所记录源码身份；最终冻结协议应绑定同一版本及实现者的 synthetic qualification 回执，真实运行仍须产生自己的候选、Fraction 证书与原完整 forward 验收结果。

## 1. Exact certificate 的语义正确

实现把 `F*=max_box min(1,min_i(b_i−A_iδ))` 定义为可为负的 capped max-min 量。若 F*≥0，原 t∈[0,1] LP 可行且最优值为 F*；若 F*<0，非负 t 类为空。盒紧且目标连续，因此最大值存在。

盒内实际 δ 的 signed margin 是 F* 的有效下界，但只有非负时才给 `primal_valid=true`、`primal_lower_exact` 和 `exact_primal_dual_gap`。负值仍可有单独命名的 `exact_maxmin_gap`，这与非负-t LP 的可行 primal gap 严格分开，不是把负值 clamp 为0。

Simplex y 的上界使用精确 Fraction 的 y·b+R0||Aᵀy||₁，并与1取 min；检查 y 非负、长度正确、和精确为1。下界大于上界直接报错。U<m 用严格小于证明固定策略达不到给定 m；U=m 保持未决。U<0 单列非负-t 类不可行。无效、缺失或全零 marginal 只给 cap upper=1；空 editable 系统解析得1。

## 2. 行、RHS 与参数身份

每条行绑定 world/state/target/competitor，检查目标来自固定 oldguard，竞争动作合法，term 中的动作、strict flag、H 字节和 fixed-score 数值一致。另用目标 head 的 −H、竞争 head 的 +H 重建整行并逐字节比对，因此 margin 符号与147坐标支持明确。

调用 `exact_rhs(term,theta,0)`：editable Q 是精确 Σ Fraction(H)·Fraction(theta)，fixed terminal 是缓存分数的 Fraction。证书不用 float RHS；LP 数值 RHS 仅是其 nearest binary64 近似，协议明确记录。t 系数对每条 editable 比较均为1，不给固定 terminal 对添加 t；这是预先选择的共同正间隔类。

固定 terminal 对先按原 lowest-index argmax tie 规则检查；失败不运行 LP。旧1004数据、两个 world、两种已知 law、初始 root、旧状态/动作顺序、baseline 算术一致性和旧 guard 的精确价值身份都有前置绑定。没有选择新策略或用新32世界。

## 3. 单次搜索与真实存储参数

有 editable 行时只有一次 `linprog`，求解变量是147增量加t，t∈[0,1]，盒为 Rwork。无行时解析得到 t=1，不伪记一次 LP。没有重试、clipping 或结果驱动的修复。有限 incumbent 即使 solver 未报告 success 也仅进入独立验收，solver status 不是证书。

R0 是 WSP25 的原 search box `1/16−2^-32`；Rwork 再减2^-32。没有误用旧物理验收盒1/16。候选完整序列化后重读，逐字验证参数词、未改字段及 Belief 行。实际 δ 是新旧存储值各自转 Fraction 后相减，避免将 solver 浮点 increment 当作实际编辑。证书在 R0 上验证，超盒不给可行 lower。

## 4. 完整 forward 与价值门独立存在

候选使用原完整 NumpyPolicy 重新计算旧1004状态。验收包括目标动作、原 tie 规则、固定 terminal 字逐位不变、editable 实际 margin≥2^-17，以及 learned/independent 两种 point law 的全状态 Fraction 非退化。若所有目标动作匹配，还核对其精确价值哈希等于原 oldguard。

最终 all_requested_gates_pass 同时要求 exact affine 目标 margin≥2^-16、实际存储范数限制和上述执行门。因而没有用 exact affine 证书替代机器 forward，也没有用机器 m/2 结果冒充理想 m 类证书。它仍只回答已暴露有限状态、固定策略和两种已知 point law，不能推广为未知 law 的保留或全局 NDU 最优。

## 5. 可复验与执行范围

冻结器把五个源码、synthetic qualification 和继承的原始研究/历史源哈希写入协议；runner 在读取原模型前核验这些身份及版本。完整候选和 exact delta/y witness 写到独立 private 输出，公共结果为标量、哈希和聚合验证。

手算资格源码覆盖正/负/空/无witness边界、box残差修正、上限、阈值相等、超盒、归一化和真实序列化舍入。但本审阅者没有执行它，也不以源码中 assertions 代替实现者的实际资格回执。

真正运行后的候选质量与可实现性结果仍待执行证据。本审阅不预告 LP 是否成功、间隔是否达到目标或是否能安装原 oldguard。
