# 三条固定 H 的 Q-bias 轴：有限精确搜索

## 固定的问题

父模型 A、已捕获 H49、32 个已暴露世界、两条归一化固定 law 均不变。每次只改变 network.b2[0]、b2[1]、b2[2] 中一个 binary64 词，精确词差半径 R=1/16。T={tick=5} 外必须保持原 A；T 内必须选原 all-state Safe，并要求同一 source-consumed C 的全部成员采用同一动作。C 包含 tick。

原 T5 证书的3997类、4529个T状态、15066总状态已经独立核验。本程序复用完整类成员、safe mask、所有动作的 G_C 和64根分解；不重新求原无权重标签上界，不读旧target.i64/LP解/对偶，不指定iid_00/245必须改动。

## 精确参考与实际 Actor

本程序的Q分数为 q_ref(s,a)=Σ H_sj W_A[a−1,j]+b[a−1]，a=1,2,3；每个存储词都先转为精确有理数。固定动作0、4、5使用原完整A执行保留的终端词。H49最后一列须精确为1。

q_A_stored+t 是另一个“A-score anchored”参考，不能替代 H·θ。原 NumPy Actor 又是四行MatMult后加bias，并重新生成上游H/Belief的舍入程序。捕获A词一致不等于整个参数盒的执行路径/舍入已被证明一致。代码没有anchored替代分支。

先核全部15066状态 π_ref(θ_A)=π_A_retained。如果任一不一致，记录完整计数并返回 REFERENCE_BASELINE_ACTION_MISMATCH；不放容差、不改截距、不换输入。真实A不改动仍然可行，但本参考问题尚未取得这个基准。下面各定理以前述门通过为前提。

## 参数线的有限性

对θ(t)=θ_A+t d，每个合法分数为 c_sa+t v_sa。不同斜率每对只有一个有理交点；平行不同截距永不相交；相同直线永久tie。排序盒内交点和端点，分别检查所有开区间及单点，即覆盖全部策略。单点采用最小合法动作索引。策略、Safe/C/outside-T合同及标签目标在每个区域内不变，故完整枚举给出该线内精确最优，不是所有方向的全局最优。

一般方向逐词舍入会离开这条线，线内上界不能覆盖偏离后的编码参数。本版只实施三个单bias方向。

## 每状态只有一个阈值

设移动动作j∈{1,2,3}的bias为b，原值b_A。j不合法时策略不变；否则k_s是除j外的first-index最大合法动作，o_s=q_ref(s,j)−b_A，β_s=q_ref(s,k_s)−o_s。

b<β_s选k_s，b>β_s选j，等号选min(j,k_s)。这完整实现“对更早索引必须严格胜过，对更晚索引允许相等”，无uniform τ或浮点容差。

T外保护化为一个区间：A=j时，要求b≥β（j<k）或b>β（j>k）；A=k时，要求b≤β（k<j）或b<β（k>j）。与bias盒相交后，程序保留上下端点、闭合标志及决定边界的原状态。零占用状态也必须保护。区间过窄或仅剩原词是有效结论，不扩宽合同。

每轴至多15066个阈值，三轴最多45198个；每轴最多2N+3个开区间/单点，合计90405。重复阈值整组处理：交点只切换j<k的行，右开区间再切换其余行。不能只测区间中点，因为可能仅交点同时满足各状态的不同first-index约束。

扫描显式维护每行许可、每C动作计数；不假定同C的捕获H逐词相同。C不统一时不可行。不可行区域中用类首成员更新的目标只作记账，绝不被当作可行值。

## 目标和零增益基准

固定64个world-law根权重各1/64。原证书保存
G_C(a)=(1/64)Σ_lΣ_{s∈C} d_A,l(s) Adv_A,l(s,a)。

T为原有限DAG反链，且T外π=A。在首次到达T前两策略完全相同，之后也没有第二次候选干预，故 J(π)−J(A)=Σ_C G_C(a_C)。该式针对原归一化固定law的reward−fees加性期望，不是一般NDU的全部定义。

原Safe是每成员、每law优势非负的交集。因此全态价值不降，A属于Safe且G_C(A)=0。参考对齐门通过后，原bias词是可行零增益基准。全态保护是本次选择的充分合同，不是一般NDU改善的必要条件。

本程序只逐区域搜索权重导致的动作，不再次优化无权重标签上界。每轴选定词后独立逐状态重算标签，再重组64根原贡献并核与扫描目标一致。没有新DP、图构造或优势计算。

## 存储词与最优

令B为有限binary64网格。在每个精确区域中，若B有词，只需选择离b_A最近的词，因区域内策略与目标相同；无词的区域不能产生编码建议。binary64_grid.py用整数计算floor/ceil/nextUp/nextDown。开端点在恰好可表示时取相邻词；非可表示孤立点排除；原signed-zero词保留。

所以完整区域枚举给出整条存储词参考轴最优，而非采样最优。连续参考最优另列，可辨识不可编码孤立最优点。并列规则为最大精确增益、最小绝对词差、动作轴1/2/3；增益为零保留A，不输出编辑建议。每个建议只变一个bias，δ就是新词精确值减旧词精确值，不存在147维舍入离线问题。

## 后续实际候选门，本次未执行

严格正的参考建议才可另行冻结最多一个候选。原gzip完整备份，修改唯一b2词，核其他全部参数/canonical不变和真实词差盒约束。重新gzip不等于原artifact字节身份。

随后必须原完整Actor在全部15066已暴露状态执行：核non-Q源/词、实际H/终端、mask/first-tie、T外A、T内Safe、同C一致。若要移交本次参考最优值，所有实际标签须等于固定建议标签；不匹配不能以参考值冒充实际改善。该门失败不自适应换词。执行/序列化/回滚预算单列，本版0候选编码/0forward。

若标签和图/费用语义全部匹配，原反链恒等式允许不重跑DP而核实际有限世界均值。风险仍须单列：mean Safe不自动保证LPM、CVaR、variance、Pr<0或Brier。reward−fees与旧posterior−charges的风险对象也不能混同。32世界已暴露，不是新holdout；不是部署、GPT自主发现或全局NDU最优。

## 实现、身份与边界

prepare_reference.py只读取137个精确身份角色，按world依次构造固定H参考：原32 INPUTS、FORWARD、world summary及32 H49，加9个全局父模型/证据角色。只解析原raw图JSON，不遍历边或求DP。旧H档的target.i64不读取。

原 T5 CLASS_MAXIMA.jsonl.gz为514116B，SHA c5baa507d5495840819d3fdbb39530668df4584bb70df15c97ff729c47c0b825；ROOT_DECOMPOSITION.json为43509B，SHA2f12ce938cc878f27ee48397dd84d20b5033760f1b08d9b4fac6b51edb170b5b。其all-state安全、flow/Bellman和类增益依据继承原冻结执行与根独审，不冒称本次重新独立算出。

读取精确解包成员并逐文件核SHA；不实现新的ZIP全解包层，不重新验证旧whole-archive传输。完整原档保全由既有恢复链负责。输入路径、实际executor/CPU/Python ELF须在执行前物化，不能把local冒称Colab。source包不调用H/provider。

私有区域证书及参数词不进入公共RESULTS；异常和部分文件保留。早期setup/磁盘故障可能无法写FAILURE，外层必须保留stderr/原身份。210s是科学观察验收时点；COMPLETE持久化另用225s进程alarm与240s外层exit/reap界，不冒称fsync硬截止210s。

### 固定来源

- T5源：https://github.com/TrillionniumFoundation/hepta-runtime/tree/70cd914f2f8a53cc13be4f7408f1ab237dcd1feb/examples/wsp_observable_head_realization_v1/targetfree_tick5_envelope_v1/source_v1
- T5实际及根复核：https://github.com/TrillionniumFoundation/hepta-runtime/tree/13101c9d378cbe796893bd640be55a020884933e/examples/wsp_observable_head_realization_v1/targetfree_tick5_envelope_v1
- 风险合同：https://github.com/TrillionniumFoundation/hepta-runtime/blob/55772e30ebd66d47bc713371b34cafec266bc70d/examples/wsp_observable_head_realization_v1/antichain_risk_contract_v1/THEOREM.zh-CN.md
- 原NumpyPolicy：private-ci blob2932f1207d7a4a70e5eaddc976f23d088daa0de6，保留MatMult与bias语义，不改为HIA执行。

audit_view.py和audit_common.py为已发布原文，只调用其纯视图/解析函数。INPUT_IDENTITIES.json给全部来源。当前source冻结与小型纯Fraction资格不构成任何Hepta三轴结果；真实收益/可达性要等唯一新代数扫描完成。
