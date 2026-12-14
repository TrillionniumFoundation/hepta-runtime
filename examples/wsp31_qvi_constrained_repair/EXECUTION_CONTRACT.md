# WSP31：两个固定 QVI 局部修复 case

状态：实际 QVI 加载、forward、优化均为 0。原合成资格已封存；本科学选择提案须与实际输入、forward 验收入口和执行 source 一并封存后才能执行。旧 ridge/GD 负结果及冻结文件不变。

## 数据和坐标

原 raw / anchored 各一个 case，不择优。物理 Θ 是 9×10：80 readout 词后接 10 bias 词，前 806 B 精确不动。x=[原 8 个 F64 features;1]，不标准化或中心化，不改 gauge。原 5999 fit 和 1495 dev 顺序固定；R 为实际母本正确的全部 fit+dev 行。dev 标签成为约束数据，不作独立验证。

E 是 fit 错误行中原 7494 数组 row-id 最小者；按原 split 还原身份。无错为 NO_TARGET；不因求解失败换点。域逐词 max|d|≤1（||d||F≤√90），这是新绝对物理参数域，不是旧 ridge 预算或生产合理半径。τ=2^-20。3498 official test 已暴露，本最小执行不再评分它。

## 固定问题与预算

对每个 i∈R,k≠y，C_(i,k)d=x_iᵀ(d_y−d_k)≥0。E 的九个比较为 m+A d，m 使用源 F64 特征和母本词的 exact Fraction 乘加。

每 case 一次 LP（30 s）：最大化 signed-free t，约束 C d≥0、m+A d≥t、box；实现为 91 变量最小化 −t。只有返回 d 通过逐 Fraction primal，证实 C d≥0、m+A d≥τ、box 后，才能调用一次 QP（30 s）。QP 为 90 变量 min ½||d||²，Hessian I90，零线性项，同样保护且 m+A d≥τ。不得重求、扩 box、改 τ、换 E 或换 solver。

传 solver 的目标 RHS 只做向上定向舍入。这是保守数值子问题；所有原问题证书必须使用未舍入 exact_qp_lower，不能把更紧子问题的下界称作原问题下界。LP success/infeasible 都不是数学证书。

Python 3.12 / NumPy 2.3.5 / SciPy 1.17.0 / HiGHS 1.8.0 git222cce7。_core SHA7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e。固定 threads=1, parallel=off, seed=0, presolve=on, primal/dual tolerance=1e-9, small_matrix_value=1e-12；LP simplex，QP choose。所有选项、cost/sense/offset、CSC、bounds、Hessian 必须实际回读一致。非零系数≤1e-12 在调用前拒绝。30 s 只限每次 run；输入、Fraction 与 full forward 成本另报，总部署预算另行封存。

## 精确证书

LP：λ≥0,Σλ=1，ν≥0 给 U=λᵀm+||Aᵀλ+Cᵀν||₁。固定读回规则为对偶负部截零，以目标 λ 的正部和共同归一 λ、ν；和为零则无证书。源系数 exact Fraction 下 U<τ 才能证指定 box+R+E 不可达；无此证书、无 exact primal 则 UNKNOWN。

QP：原始保护、目标、box 写成 Dd≥q。任意 μ≥0 给 g=μᵀq−½||Dᵀμ||²。lower-row 对偶取非负部；列 reduced cost 的正/负部分别给 lower/upper box。使用原 exact q。序列化实际 d_enc 可行时，½||d_enc||²−g 是 suboptimality 上界；预声明资格 gap∈[0,2^-30]，仅称误差内最小范数，gap=0 才称精确最优。强凸性给距离上界 √(2 gap)。

后续机器验收、理论与公平比较见同目录补充；任何失败保留母本与失败证据，不增加 epsilon 或新候选。
