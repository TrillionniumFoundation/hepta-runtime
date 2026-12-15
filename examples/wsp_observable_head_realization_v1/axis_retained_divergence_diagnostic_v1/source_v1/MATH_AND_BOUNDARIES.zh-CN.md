# 两个既有 READ 端点的保留证据诊断

## 对象和证据

本方案只解释已经完成的两点：index 0 = bf83adbf316f892d，index 1 = bf8480383956717e。它们都已经按原 Actor 与原五门验收；这次不移动参数、不选邻点、不重判原接受结果。原完整结果报告每点仅一处实际/参考动作差异；已只读过的 32 份原公共 world 报告将两处都定位到 iid_09（918 个状态）。本程序在这一个世界逐项比较两组完整 918 动作，不能据结果转到另一世界。

使用已经保留的精确参考 score、原物理 binary64 score、完整 selected actions、原 INPUTS、原实际 V 向量及原选择根值。参考得分来自既有 local H 的精确仿射头和原固定 terminal 得分。程序不读取 H、不重算点积、不调用 Actor、NumPy 或生产者科学模块。

## first-index 与误差记账

以原合法 mask 依次遍历动作，只有严格更大时替换赢家；相等保留较小动作索引。把保存的有限 binary64 得分当作精确 dyadic 数，只为解释已记录机器选择，不把输出改成新高精前向。

记原实际分数为 qA、参考原分数为 rA，原 READ 偏置真实词差为 delta。参考候选 r=rA+delta eREAD，实际候选保存值为 q。逐列有严格恒等式：

q-r = (qA-rA) + ((q-qA)-delta eREAD)。

第一项是原实际输出与既有参考基准的差；第二项是记录的编辑增量相对理想偏置增量的差。分别打印两项、实际与参考两赢家间的有理 margin、实际词和原 event threshold。这是加法记账，不能仅凭最终输出把误差全部归因于 BLAS 舍入、hidden provenance 或 bias 加法。原模型源码确实是 4×48 matvec 后加四维 bias，不能用未经证明的 49 项 dot 界替代。

其他三十一个世界的根差从原已完成结果逐项核为零；本程序不会读取这些世界的新模型或轨迹。

## 唯一不同状态的局部恒等式

固定一条 law，策略 pi（实际）与 sigma（参考）只在状态 s 采取不同动作。原图是 tick 严格递增、每个 child index 严格较大的有限 DAG，因此不会重访 s。s 之后两策略完全一致，故已有实际 V_pi(t) 也等于所有后继 t 的参考 V_sigma(t)。在 s 只需要代入两条已保存动作行：

Q(a)=r(s,a)（terminal），或 Q(a)=sum_t P(t|s,a)[V_pi(t)-fee(s,a,t)]。

P 使用原存储概率的精确 dyadic 解释后按原行和正规化；在这两条局部行逐项和原 prepared normalized triples 对照。四个“候选×law”块共至多八条动作行、512 个新 Fraction edge products。确实新增这部分算术；没有任何从终点回推整张图的 value DP，也没有占用流递推。

令 ΔQ=Q(pi(s))-Q(sigma(s))。到达 s 之前策略相同，故从根出发的到达概率 d(s) 相同，且

V_pi(root)-V_sigma(root)=d(s)ΔQ。

若 ΔQ != 0，可从两个保留根值的差商得到由该恒等式蕴含的 d，并核 0<=d<=1。此值只称 PDI-implied reach mass；未独立重建 occupancy。若 ΔQ=0 且根差=0，只能说该分叉价值中性；不能断言 s 不可达、d=0 或两个策略风险完全相同。若 ΔQ=0 而根差非零，程序失败并保留证据，不换状态。

图的所有 iid_09 边只作 child/index/tick/有限非负概率/fee 的结构检查，不生成新边或计算价值。原 whole-byte SHA 与原 COMPLETE 链承担历史数值来源；新局部代入将实际 Q 核回保存的 V(s)。参考 risk 未在原轴选择中计算，不能用这次期望恒等式伪造参考风险比较。

## 未来端点选择的可验证准则（本轮不应用）

1. 在未来独立预注册中，可在相同参考目标值的整个策略区间里优先选离 first-index 事件阈值更远、最小合法赢家 margin 更大的词；这需要明确的 tie-break 和查询预算，不可现在改两词。
2. 若已证明物理 score 区间 [L_a,U_a]，要保证 first-index 赢家 a，对较小索引 j 必须 L_a>U_j，对较大索引 j 只需 L_a>=U_j。直接比较差分区间可保留相关性，通常更紧。未经证明的任意 epsilon 不是证书。
3. 精确参考 margin 只能证明参考仿射策略。在没有原 4×48 matvec、bias 加法、hidden/terminal constancy 的机器外包络时，不能把该 margin 称为全部物理权重域上的稳健性。
4. 一个可单独冻结的后续测量是原 A 前向时保存实际 pre-bias 4 词，并通过原完整输出词门；只有在相应截距词对受限 bias 改动不变的前提已证明或另验证时，才可按实际 binary64 加法与 first-index 直接构造机器端点。原候选完整 Actor 和原 value/risk 门仍需独立执行。
5. 本批为已暴露 development 世界；这次诊断不能计作新 holdout，也不给当前点的可部署跨平台保证。
