# 全 90 维必要割与双证书：独立静态数学审阅

审阅日期：2026-12-14（UTC）。审阅任务：/root/research_review。

## 结论与范围

四个数学/通用模块的静态推导通过。已审控制器的单次执行、证书角色分离和异常降级路径一致；发现一处输入装载失败的记账语义需作最小修正，详见第六节。本审阅没有导入 Python 科学源，没有读取私有数组，没有执行模型、求解器、原生函数或新的数值例。

这套程序试图证明固定特征、固定原始 R/E、固定半径盒中的理想实数必要条件不可满足。它不寻找或安装候选，不把浮点 LP 状态当作不可达证明，不把联合 CE/Brier 证书改写为 CE-only 证书，也不证明机器 binary64、全模型或一般 NDU 的不可达性。

## 一、冻结源身份

仓库：TrillionniumFoundation/hepta-runtime。以下均按 immutable Git blob 读取，并对读回文本逐字计算 SHA-256。

| 文件 | Git blob | 字节 | SHA-256 |
|---|---|---:|---|
| exact_intervals.py | 0e5fe46e5295690ef9b80e9b1caafc0714004095 | 6030 | 56b1d97cdf002caf68da9663362851822313e237ca85e4e9e24a0b95ec8065ec |
| exact_duals.py | 37e61f5a6f19eae719b367ebd70a8153f0617636 | 6418 | d1c83dbc56362870030e3b7dafa77d5a9671f23152855791616c3e25d837e274 |
| common.py | 8782f17d1783ebe06d7fb1eabc7d7fa53ef8e7ed | 5780 | 931f7716f6ebefe52ba134e25fc7a6e676a98b7ce502a06facc4ae7cfc070db9 |
| joint_problem.py | 5d1ef9e4809684f7ed97af0aa6f8920ac628474f | 9656 | 89277966ca7e4e812c8571e8b489167ec598dc746af71f1b5ae29a8e606f3442 |
| full_head_once.py | 6c1cf15c4fce8f831148dd3f094c0fd28a838b73 | 17219 | 3d86ea475ee7aca23e9ad5d09c4c1f12cfe322bdbbf1a82a3fd0bf70c6b71a4b |

此次没有独立解码 retained_inputs 的真实数据或 16 份旧概率区间证据。其父权重、固定特征、R/E 选择、既有精确区间与依赖二进制身份仍须由另行冻结的输入绑定和 root 审阅负责。

## 二、64 阶指数区间与 softmax 梯度

对于输入 \(x\le0\)，程序令 \(r=-x/2^m\in[0,1]\)，最多 16 次减半。正项 Taylor 和为

\[
S_{64}(r)=\sum_{k=0}^{64}\frac{r^k}{k!}.
\]

从第 65 项开始，后续相邻项的比值不超过 \(r/66<1\)，因此

\[
S_{64}\le e^r\le S_{64}+
 \frac{r^{65}/65!}{1-r/66}.
\]

倒数会交换正区间的端点。于是 \(e^{-r}\) 的下界为上端点倒数，上界为 \(S_{64}\) 的倒数。先以 256 位二进制定点向外舍入，再重复非负区间平方，每次再次向外舍入，仍包住 \(e^x\)。已知真值属于 [0,1]，与该区间相交是有效收紧。达到固定范围或有理数位数上限时抛出 unresolved，不作未经证明的外推或自适应精度搜索。

每行以最大 logit 为零点。至少有一个指数精确等于 1，所以分母下界至少为 1。若指数区间为 \([\ell_j,u_j]\)，程序使用

\[
p_j\in
\left[\frac{\ell_j}{\sum_k u_k},
      \frac{u_j}{\sum_k\ell_k}\right]\cap[0,1].
\]

此式保持包含关系，不需要把相关的概率误认为独立。

交叉熵的 logit 梯度是 \(p_j-\mathbf1_{j=y}\)。多类 one-hot Brier 的梯度为

\[
\partial_{z_j}B
 =2p_j\left[p_j-\mathbf1_{j=y}
     -\left(\sum_kp_k^2-p_y\right)\right].
\]

源码的概率平方和上下界、区间减法、四端点乘法与该式一致。概率单纯形给出 \(\sum_k p_k^2\le1\)，因此其上界与 1 相交是有效的。

## 三、192 位近似系数为什么仍是必要割

设真实类别梯度 \(g_j\in[\ell_j,u_j]\)。程序取区间中点向下舍入到 192 位定点数 \(\widehat g_j\)，并保留

\[
d_j=\max\{|\ell_j-\widehat g_j|,
          |u_j-\widehat g_j|\}.
\]

9 维固定特征为 \(\phi\)，90 个自由权重增量满足
\(\|\delta\|_\infty\le\rho=1\)。于是

\[
\left|(g-\widehat g)\otimes\phi\cdot\delta\right|
 \le \rho\|\phi\|_1\sum_j d_j.
\]

右侧再次向上舍入到 192 位，得到 \(b\)。任何满足真实必要条件
\((g\otimes\phi)\cdot\delta\le0\) 的增量，都满足程序采用的
\((\widehat g\otimes\phi)\cdot\delta\le b\)。
特征可以有负号，绝对值一范数已经覆盖其符号。

因此，所谓原始精确系数与 RHS 指的是这个经过证明的有理数外包必要割问题。它不表示 192 位数与超越函数梯度恰好相等。

CE 凸性直接保证：若某行 CE 不升，则其父本处的梯度沿该增量方向不为正。Brier 必须使用下一节的额外前提。

## 四、Brier 割所需的是正确类别锥内的子水平集结论

不能声称 Brier 对全部 logits 全局凸。这里的可用结论更窄。

固定 one-hot 真类 \(y\)，仅在正确类别闭锥 \(z_y\ge z_j\) 中讨论。令

\[
t_j=e^{z_j-z_y}\in(0,1],\quad
T=\sum_{j\ne y}t_j,\quad S=\sum_{j\ne y}t_j^2.
\]

此时

\[
B(t)=\frac{T^2+S}{(1+T)^2}.
\]

因为 \(t_j\le1\)，有 \(S\le T\)，并且

\[
\frac{\partial B}{\partial t_j}
 =\frac{2[T-S+(1+T)t_j]}{(1+T)^3}\ge0.
\]

故 Brier 在这个 t 域上逐坐标不减。正确类别的概率满足 \(p_j\le p_y\)，所以父本水平
\(c=B(t^{(0)})\le1-p_y<1\)。固定该 c 的子水平集可改写为

\[
(1-c)T^2+S-2cT-c\le0.
\]

左侧的二次项是凸的；其与单位立方体相交后的子水平集是凸且向下封闭的。两个可行 t 的算术凸组合仍在其中；对应 logit 线段的 t 是逐坐标几何平均，不超过算术平均，因此也在其中。于是父本水平 c 的 Brier 子水平集在 logit 差坐标内是凸集。

若父本和候选都在正确类别闭锥内，且该行候选 Brier 不超过父本，就可沿 logit 线段在父本处取右导数，得到必要条件
\(\nabla B(z^{(0)})\cdot\Delta z\le0\)。

源码对每行精确父本 margins 全非负时才使用这个 Brier 割，候选 R 约束则保留正确类别闭锥。父本不满足该前提或 Brier 区间达到固定算术上限时省略该行 Brier 割；省略只会扩大外包域，不会产生错误排除。

该证明仅适用于每个固定行的 one-hot Brier 保持。它不能替换 split 均值、改变占用分布后的加权 Brier 或全局价值约束。闭锥允许 ties，是严格 first-max 标签保持域的放宽；对闭锥外包域的有效排除同样可排除其更严格子域。

## 五、两次从零重建的弱对偶

设目标行约束为 \(A\delta-t\mathbf1\ge-m_E\)，保护标签约束为 \(C\delta\ge-m_R\)，必要割为

\[
G_{\rm CE}\delta\le b_{\rm CE},\qquad
G_{\rm B}\delta\le b_{\rm B}.
\]

从一次浮点 LP 提议的 row_dual 中取非负部分，所有角色一起除以正的 E 权重和，得到
\(\lambda\ge0,\ \mathbf1^\top\lambda=1,\ \nu,\mu,\eta\ge0\)。

定义

\[
q=A^\top\lambda+C^\top\nu
  -G_{\rm CE}^\top\mu-G_{\rm B}^\top\eta.
\]

逐个乘约束并相加，对盒内的每个真实可行点都有

\[
t\le
 \lambda^\top m_E+\nu^\top m_R+
 \mu^\top b_{\rm CE}+\eta^\top b_{\rm B}
 +\rho\|q\|_1 = U.
\]

源码的符号、原 RHS 和盒支撑函数一致。任意非负归一化权重都可给出这个弱上界；无需相信求解器的最优性、primal 可行性、dual_valid 标志或浮点 infeasible 状态。原浮点矩阵舍弃绝对值不超过 \(10^{-12}\) 的小系数，仅用于产生乘子，不能被称为已证明的外包 LP；随后证书重新使用保留的精确有理行。

联合证书包含 \(\eta\)。CE-only 证书把所有 Brier 权重置零，并从零重新构造 q 和一范数；源码没有仅删除 Brier RHS 后复用旧支撑函数。只有严格 \(U<\tau\) 才能排除对应理想域。若联合上界低于阈值而 CE-only 上界不低于阈值，仅能报告更强联合约束域的排除；未得到排除也不表示存在可行候选。

## 六、控制器与失败证据

已检查的静态路径包括：固定 source/plan/proposal 身份；固定 exclusive attempt 目录；一个 LP dispatch 与一个实际 h.run 上界；零候选序列化、零模型或训练；两次精确重建；异常时把部分 dual 移出聚合成功主张；已知证据收尾失败时降级为 unresolved；原 parent 不改写。

发现的最小记账问题位于 Git blob 6c1cf15c4fce8f831148dd3f094c0fd28a838b73：

- fixed 仅在 load_fixed 成功返回后赋值。
- 收尾却以 fixed is not None 填写 input_arithmetic_started。
- 若装载器读取或算术进行到中途后失败，这个字段会为 false，不能代表零输入工作。

已建议：在调用前记录 loader dispatch 标志，现有成功返回布尔改名为 fixed_inputs_assembled_successfully。部分工作应以保留计数或未知状态说明，不推断为零。此问题不改变成功路径上的弱对偶数学。

1800 秒 Python alarm 不独立保证 C 扩展调用的硬截止；固定 solver 600 秒限制与外部 2400 秒 supervisor 仍是必要边界。此次仅检查控制器，不替代运输层独立审核。源身份检查、claim 或目录创建的早期失败可能只留下 outer 日志或部分目录；磁盘拒写时不能保证 FAILURE 文件落盘。controller_complete 仅表示这次有界证书尝试完成，科学状态仍可能是 unresolved，且 accepted_candidate 始终为 false。

## 七、此次成本与结论使用方式

新增科学成本为零：未导入以上 Python，未解码私有数据，未运行求解器、模型、原生核或数值例。执行行为仅为读取固定 Git 源、计算文本身份并保存本静态审阅。

此审阅可支持 root 对冻结源的静态验收。实际科学结论还须依赖该唯一执行的输入身份、完整计数、保留乘子与双证书、收尾清单和独立证据审核。不得把本报告当作实际运行通过、真实候选改进或全局 NDU 最优证明。
