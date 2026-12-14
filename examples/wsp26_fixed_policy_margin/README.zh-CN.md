# WSP26：固定 oldguard 的盒内最大 margin

本例回答一个新的有限问题：**已固定的 oldguard 动作表，能否只修改原 147 个 Q 参数，在 R0=1/16−2^-32 盒内达到全部 editable 比较的 2^-16 margin？**

它使用原先已经暴露的 1004 状态，不读取后来 32 个 world。目标动作从旧证书加载，求解过程不选择另一套策略。这不是 [WSP25](../wsp25_known_law_weight_planner/README.zh-CN.md) 的第二次全策略 MILP，也不从 WSP25 没有 incumbent 推导不可行性。

科学源已经封存，完成合成资格和独立只读审阅；本地准备阶段没有执行真实 LP 或真实 checkpoint forward。真实数据结果由根任务统一执行和单独收集，冻结源不会随其结果改变。

**实际云端结果已收集：固定策略的最大间隔位于约 `[0.004464738737867492, 0.004464738747467774]`，精确上下界相差约 `9.60e-12`，超过要求约292.6倍。** 序列化后147词编辑通过全部1,004状态的原完整前向、原tie和两law价值保留门。[完整结果说明](RESULTS_REPORT.zh-CN.md)、[原始精确证书](evidence/cloud/run/EXACT_CERTIFICATE.json)。这是原固定策略的更大间隔实现，没有新增策略收益或全局NDU最优声明。

## 固定问题与证据

| 项目 | 固定值或规则 |
|---|---|
| 目标策略 | 旧 1004 状态的同一个 oldguard |
| 参数支持 | 3×49=147 Q words；Belief 和其他参数固定 |
| 目标盒 R0 | 268435455/4294967296 |
| 数值搜索盒 Rwork | 134217727/2147483648 |
| 理想 affine margin m | 1/65536 |
| 实际完整前向 margin gate | 1/131072 |
| 优化变量 | 147 维 δ 和 t∈[0,1] |
| 唯一数值求解 | HiGHS linprog，30 秒，不重试、不修补 |
| 价值复核 | 两个已知点 law、全部状态相对原 baseline 不降低 |

R0 是 WSP25 的原搜索盒，不是其较大的 1/16 序列化验收盒。Rwork 额外减去 2^-32，为参数相加预留空间；实际参数差仍精确检查 R0，预留不代替验收。

[PROTOCOL_FROZEN.json](PROTOCOL_FROZEN.json) SHA：

164375bf13a39099c4537bd67db6ef8bc1c057cdd38357c5f64d6ac9d0000d31

[CERTIFICATE_QUALIFICATION.json](CERTIFICATE_QUALIFICATION.json) SHA：

bd1c4bb714eb7c2a704add3ca4bd4b74d70c90da080f017649f9f756879ca149

## 源文件

| 文件 | 责任 |
|---|---|
| [certificate.py](certificate.py) | Fraction 下界、simplex 乘子上界、负 margin 与 primal 可行性分开 |
| [run_margin.py](run_margin.py) | 旧状态加载、唯一 LP、序列化、原完整 forward、两个已知 law |
| [freeze_protocol.py](freeze_protocol.py) | 从旧身份绑定生成独立协议，核对资格和五个源哈希 |
| [test_certificate.py](test_certificate.py) | 小手算 oracle、边界和合成序列化检查，不调用 LP |
| [fetch_source_bundle.py](fetch_source_bundle.py) | 原 WSP25 SHA 固定 allowlist fetcher，字节未改 |
| [MATH_NOTES.md](MATH_NOTES.md) | 证书证明、判断规则和执行范围 |
| [代码审阅](evidence/CODE_REVIEW.md)、[数学审阅](evidence/MATH_REVIEW.md) | 不执行模型的独立审查 |
| [审阅回执](evidence/READ_ONLY_REVIEW.json) | 被审阅的五个科学源身份 |

旧研究的 prepare_world、constraints、exact_rhs、原 NumpyPolicy 和 exact value 函数按固定 SHA 加载。数据依赖沿用 WSP25 的明确 commit 和文件 allowlist，不替换缺失来源，不下载未固定的 latest。

## 结果如何解释

对固定存储 H，editable Q 分数用 Fraction 精确点积表示；terminal 使用缓存分数。所有 editable 比较构造 Aδ+t≤b，b 由 exact_rhs(term,theta,0) 生成。固定 terminal 比较不加 t，先检查原最低索引 argmax 的平局规则。

候选先相加、序列化、重载，再以两个存储字分别转 Fraction 后相减，得到 actual δ。盒合法时：

\[
L_{\rm signed}=\min(1,\min_i(b_i-A_i\delta_{\rm actual})).
\]

对任意精确 y≥0、Σy=1：

\[
U=\min(1,y^\top b+R_0\|A^\top y\|_1).
\]

y 来自截断的负 ineqlin marginals，再精确归一；即使不是最优乘子，上界仍成立。乘子缺失、无效或全零时只给 U=1。没有 editable 行则 t=1 是解析结果，跳过无意义的 LP。

L_signed≥m 证明声明的 ideal affine margin 可实现；U<m 才证明这个固定策略在盒中达不到 m。U=m 不排除达到 m。负 L_signed 不截断为 0，不视为可行 primal lower；负 U 可证明 closed t≥0 类不可行。其余情况保留为未决。数值 solver 的 success 从来不代替这些判断。

即使理想证书通过，仍须完整原模型在全部状态选择旧动作，实际 editable margin≥2^-17，并保持两个已知 law 的全状态值。报告分别保留 affine 证书与实际 forward 门，避免将浮点 reduction 和理想点积混为一谈。

若 U<m，不能据此排除别的策略或整个 WSP25 问题。若全部门通过，也没有证明未知 law、全局 NDU 最优、泛化或盈利。本例使用宿主 Fraction/SciPy，没有新增 HIA 原生 LP 声明。

## 本地资格结果

12 个手算、边界和合成序列化检查通过，另有 3 个明确拒绝测试通过。覆盖非零对偶残差修正、负 signed margin、U=m、空乘子、空比较、越界、平局规则，以及 1+2^-54 舍入回 1 时 actual delta 必须为 0。

资格中的 LP 调用、真实 checkpoint 读取、模型 forward 均为 0。独立审阅也未运行 solver 或模型。该资格仅针对这些小 oracle 和当前实现，不是实际 1004 状态结果。

## 复现与公共/私有输出

科学执行使用 Python 3.12、NumPy 2.3.5、SciPy 1.17.0。先按 source_binding 准备来源，再运行一次：

~~~sh
python -B run_margin.py \
  --research-root "$WSP26_RESEARCH_ROOT" \
  --output "$WSP26_PUBLIC_RUN" \
  --private-output "$WSP26_PRIVATE_RUN"
~~~

三个变量由调用者指向实际目录；两个输出目录必须不存在且互相分离，private 目录必须位于公共代码仓库外。云端传输由根任务管理，代码、协议、资格 JSON 的哈希在执行入口再次核对。所有失败均保留阶段、调用次数和回执，不自动重试。

公共输出仅含来源哈希、问题身份、solver 状态、精确标量证书和聚合的完整 forward/价值检验。完整候选 CANDIDATE.json.gz 和 actual delta/y 的 EXACT_WITNESS.json 写到独立私有目录；公共摘要绑定其 SHA。私有证据须在云端临时目录清理前单独保全，不进入公共 Git。

[SCIENCE_MANIFEST.json](SCIENCE_MANIFEST.json) 绑定本例的科学源、资格、审阅和文档；根任务维护的云传输文件不计入这个科学 manifest。传输源码和实际执行收据应由其单独的来源绑定审核。

