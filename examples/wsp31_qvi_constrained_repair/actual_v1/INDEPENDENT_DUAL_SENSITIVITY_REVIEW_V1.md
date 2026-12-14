# WSP31 同一对偶的半径与 margin 松弛界：独立数学审阅

**结论：所给公式及必要条件方向正确。** 本审阅只检查符号推导、已保存证书标量的对应关系和结论范围，没有再次读取 NPZ、求解、forward，或重跑 root 的 BigInt 派生。

固定 \(\lambda,\nu\ge0,\ \mathbf1^\top\lambda=1\)，令 \(q=A^\top\lambda+C^\top\nu\)。若目标满足 \(m+A\delta\ge t\mathbf1\)，保护条件为 \(C\delta\ge-\alpha C\theta\)，则：

\[
t\le\lambda^\top m+\lambda^\top A\delta
\le\lambda^\top m+\alpha\nu^\top C\theta+q^\top\delta
\le\lambda^\top m+\alpha(q^\top\theta-\lambda^\top m)+\rho\|q\|_1.
\]

第二步直接使用 \(-\nu^\top C\delta\le\alpha\nu^\top C\theta\)；恒等式使用 \(m=A\theta\)。最后一步是精确的 infinity-box 支撑函数，不需要额外最优化，也不要求原数值 LP 点精确可行。

记 \(a=\lambda^\top m,\ s=q^\top\theta-a,\ n=\|q\|_1\)。本案 n 与 s 都严格正；s 是非负保护乘子对原 margin 的加权和。要达到 \(t\ge\tau\)，必须满足 \(a+\alpha s+\rho n\ge\tau\)。所以：

- α=0 时，\(\rho\ge(\tau-a)/n\)；
- ρ=1 时，\(\alpha\ge(\tau-U_0)/s\)，其中 \(U_0=a+n\)。

root 提供的同一证书派生值如下；本审阅未另跑一次数值计算：

| 母本 | α=0 时必要 ρ 下界 | ρ=1 时必要 α 下界 | s 近似值 |
| --- | ---: | ---: | ---: |
| raw | 153.22217355082904 | 0.9628478224665422 | 0.8876511569120332 |
| anchored | 12.393954931583236 | 0.07342378566413121 | 1.4068377847788032 |

α∈[0,1] 表示统一允许原保护 margin 下降的比例上限，不能表述为每一行实际上都下降该比例。α=1 是新 margin 非负的必要弱闭域；first-argmax 的较小索引 tie 仍需额外处理。这些下界只是同一证书给出的必要条件，不是最小可行半径/松弛比例的最优值，不证明达到下界即可修复，也不证明 CE 改善、浮点门禁通过或新的编辑被接受。

输入标量来自 ROOT_EXACT_AUDIT.json，SHA b4cfb2f6cd003eff2b47c31528e5d2fcebaf04e1a2a81312922ab5702398e822；其独立算术源 SHA 为 4f7d67dd517523e7384aa8142fc3fc8861f5dd8bdd7cca920012dac008385071。既有 INDEPENDENT_ACTUAL_REVIEW_V1.md/.json 保持不变。

