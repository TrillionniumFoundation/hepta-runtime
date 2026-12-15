# 零上界、first-index 严格标签与必要编辑半径

**纯数学补充；不改冻结源码、不读数组、不运行求解，也不声称本次数据满足任何新排除条件。** 所有结论仅针对已冻结 H 与固定 terminal 词定义的参考实数仿射 Q147 模型。

## 定义与弱对偶

对已注册的合法可变比较，设 \(g_i(\delta)=m_i+c_i^\top\delta\)。记 \(S\) 为必须严格胜出的比较：原 first-index 规则下，竞争者索引小于目标索引。固定/固定比较另按原门检查。

在 \(\|\delta\|_\infty\le R,\ R\ge0\) 内，closed-label 必要域要求全部 \(g_i\ge0\)；first-index 域另要求 \(i\in S\) 时 \(g_i>0\)。取任意精确 \(\mu_i\ge0,\ \sum_i\mu_i=1\)，定义

\[
\beta=\sum_i\mu_i m_i,\quad q=\sum_i\mu_i c_i,\quad
n=\|q\|_1,\quad B(R)=\beta+Rn.
\]

这里 \(B\) 尚未与 \(t\le1\) 的上界取 min；并不要求使用所有原始数值乘子。任意有效的已注册支持子集经精确归一后均适用。由 box 的支持函数，

\[
\sum_i\mu_i g_i(\delta)=\beta+q^\top\delta\le B(R).
\]

因此 \(B(R)<0\) 排除 closed-label 域，也排除其 first-index 子域。

## 零上界也能排除严格标签

**若 \(B(R)=0\)，且存在 \(i\in S\) 满足 \(\mu_i>0\)，则 first-index 可行集为空。**

证明：任何 first-index 可行点的全部加权项非负，且该项严格为正，故 \(\sum_i\mu_i g_i(\delta)>0\)，与其不超过零矛盾。没有使用统一正 margin，也没有把严格不等式替换为 epsilon。

更精确地，若 \(B(R)=0\) 而 closed-label 点存在，则必须同时满足：

- 每个 \(\mu_i>0\) 的比较都有 \(g_i(\delta)=0\)；
- \(q^\top\delta=R\|q\|_1\)，故每个 \(q_j\ne0\) 的坐标必须为 \(\delta_j=R\,\mathrm{sign}(q_j)\)。

所以该证书可以允许 closed-label 的边界点，同时排除严格标签。若所有严格行的乘子为零，此证明不能排除 first-index；也不能据此断言它可行。

## 与 uniform 门、cap 的区别

冻结程序用 \(U(R)=\min(1,B(R))\)，且 \(0<\tau=1/65536<1\)。因此：

| 精确条件 | 这份证书支持的结论 |
| --- | --- |
| \(U<0\) | 等价于 \(B<0\)：closed-label 域被排除 |
| \(U=0\) 且严格行有正乘子 | \(B=0\)：first-index 域被排除；closed-label 仍可能非空 |
| \(U=0\) 且无上述正乘子 | uniform 正 margin 被排除；标签可行性未决 |
| \(0<U<\tau\) | 只排除全部可变比较都至少为 \(\tau\) 的 uniform 子域 |
| \(U\ge\tau\) | 当前证书不排除该 uniform 子域；不证明存在候选 |

零与正性必须由原系数、原 RHS、原半径的有理数精确判断；显示为 0 的浮点摘要无此证明力。

## 必要半径与全仿射排除

若 \(n>0,\ \beta<0\)，定义 \(R_{\rm crit}=-\beta/n>0\)。任何 closed-label 可行点必有

\[
\|\delta\|_\infty\ge R_{\rm crit}.
\]

若严格行有正乘子，则任何 first-index 可行点必须更严格地满足 \(\|\delta\|_\infty>R_{\rm crit}\)。这是同一弱对偶直接应用到该点实际范数所得：前者须 \(\beta+n\|\delta\|_\infty\ge0\)，后者须严格大于零。

所以 \(R<R_{\rm crit}\) 排除 closed-label；\(R=R_{\rm crit}\) 只可能落在上述边界，正乘子的严格行会排除 first-index；\(R>R_{\rm crit}\) 仅表示这份证书的半径阻断消失，绝不保证可达、机器可实现或其他门通过。增大 box 不在本补充中获得执行授权。

其余情形：

- \(n=0,\ \beta<0\)：对任意 \(\delta\in\mathbb R^{147}\) 都有加权 margin 等于负常数，故是整个固定参考仿射 Q147 子空间的 closed-label 排除。
- \(n=0,\ \beta=0\)：严格行有正乘子时，整个参考仿射子空间的 first-index 域被排除；否则此证书未决。
- \(n=0,\ \beta>0\)：没有这类排除结论，不能除以 \(n\) 定义半径。
- \(n>0,\ \beta=0\)：形式阈值为 0；只有零半径的零界情形可用上述严格支持论证。
- \(n>0,\ \beta>0\)：形式阈值为负，对 \(R\ge0\) 不提供正的必要半径下界。

## 证据与机器边界

“整个参考仿射子空间”仍固定 H、terminal、mask、目标及可编辑 Q147；不等于所有神经网络权重或真实 NumPy/BLAS 程序不可修。尚无覆盖所有编辑的原机器 H/terminal 恒定性或误差外包络 \(e\)，本补充不能填补这个缺口。物理候选仍须按原协议逐词编码、实际 delta 和完整同 local M 前向验收。

本补充没有检查实际乘子或严格支持。v2 控制器及原状态字符串保持不变；若以后精确证书恰满足零界严格支持条件，可另作独立证书解释，并保留原运行回执。
