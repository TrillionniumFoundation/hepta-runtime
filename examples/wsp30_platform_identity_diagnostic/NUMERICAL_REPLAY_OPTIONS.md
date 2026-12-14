# H 的平台差异：现有证据与最小后续验证

本说明不修改 WSP28、WSP29 或 WSP30 的冻结源和期望值，也没有运行新模型、LP 或原生调用。WSP30 已完成的独立诊断由根代理回收；完整私有归档为 440,923 bytes，SHA-256 `3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f`。它不是原 WSP28 的重试。

## 1. 已经定位到了什么

两个原 world 共 1,004 个状态。WSP30 分项比较中，world、状态数量、root、状态顺序、action map、mask 解码、固定 target、learned graph、independent graph 的身份均匹配。只有 H 的字节身份不匹配：

| World | 原冻结 H SHA-256 | 当前观察 H SHA-256 |
|---|---|---|
| IID / 459 states | `4d7336395b33556a96a24d6e981a2e0a4be49457fdfefe062c41601befbd1a74` | `600db1833111afe8b4fbc4bf0e4b69eed2f5c06acce7d453fde165c6c1543b2e` |
| OOD / 545 states | `5047978ba7da169967bd3e216501dacc81f9b08e1777f14575e634f82abec9dc` | `e79a9bd37b4a05283f83d0d696d593bbf1636f4c1dc2b0cb6e823ef5a4c83dbe` |

原 prepare_world 在该平台内比较 ordinary NumPy 与 checked reduction，两个 world 的 action mismatch 都为 0，score 最大绝对差均为 `4.440892098500626e-16`。这是**同平台两条归约路径的差**，不是两个平台 H 的差，也不是全域浮点误差界。没有逐元素参考 H，当前不能计算跨平台绝对误差、相对误差或 ULP 距离。

原 WSP28 的 `fixed action/feature identity differs` 现在可进一步解释为 H 身份门失败；原失败仍保留，1,500 行集成没有因此变成通过。WSP30 没有优化参数，也没有调用 HIA gate。

## 2. H 的真实生成路径

[原 run_compile.py](../wsp19_checkpoint_research/neuron/guard_weight_compile/run_compile.py)的 `prepare_world` 使用完整原始 `NumpyPolicy` 的 ordinary NumPy `represent(public,state)`，然后计算

\[
h=\tanh\bigl(W_1[\mathrm{public},\mathrm{mass},\mathrm{bank}]+b_1\bigr),\qquad H=[h,1].
\]

这里是 `W1 @ concatenated_vector`，然后加 `b1`，再调用 `np.tanh`。不能用改过归约顺序的批量 `H @ W1.T` 代替，再把所得差归因于原权重。

所绑定历史 `joint_deploy.py` 的 SHA-256 是 `c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26`。当前 renewal 模型的 mass 从原 prior 开始，按存储转移矩阵逐 tick 相乘；有观察时，利用原 confusion/emission 乘法更新 mass，再做原 `mass /= mass.sum()`。bank 从同一 mass 沿未来存储转移表向前求得各 horizon 的 mask 概率。完整路径仍含多处矩阵乘法、加法及归一化。

`joint_deploy.NumpyPolicy.predict` 将 H 内联进 `w2 @ tanh(...) + b2`，返回 q、belief、mass、bank、logit；它**没有返回 H**。因此，之后若从返回的 mass/bank 再计算 W1+tanh，必须称作单独的 hidden audit，而不能称作捕获到了原 predict 的内联临时值。

历史 `checked_replay.py`（SHA `d0922ab0c458d9d382e1f9c851c52731c4a71256870000862dbebf5d38366b24`）把 `@` 改为显式 sum/einsum 结果，并与 NumPy matmul 作差。`planning.py`（SHA `2fbd9b00861d3ff932c81b975b60e39dc9d4e9138e160a99222e6fdc6eb0a687`）经 AST 加载这个 checked context。原 prepare_world 同时运行了 ordinary policy 与 checked policy，但公开的 H 取自前者。

independent graph 使用独立解析 law；learned graph 使用存储表 law。两张 graph 的 hash 均匹配不等于所有中间 mass、bank 或 H 相同。反过来，也不能将独立 graph 中的 `expm` 直接指定为当前 H 变化的原因：ordinary H 的 renewal 路径读的是存储转移表。

以上源文件均已按 WSP30 的原 `source_binding` 读取核对；本说明没有运行这些函数。

## 3. 原参考数组实际缺在哪里

原 WSP26 的[私有结果清单](../wsp26_fixed_policy_margin/evidence/cloud/TRANSPORT_RECEIPT.json)只有两个成员：

| 私有成员 | Bytes | SHA-256 |
|---|---:|---|
| CANDIDATE.json.gz | 162,369 | `ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385` |
| EXACT_WITNESS.json | 19,424 | `2f7182e1790d4f104adce965bb62872a3b22c224443efbaba432aed25ac413f7` |

已知完整归档 SHA 是 `c8dc5c5c3951b2a3be3eb15b27ef69a2dfbf85e21c607c378973a4eef2e33884`。已有逐成员审计确认 witness 保存 147 个实际 delta、1,500 个 normalized y 及矩阵/RHS/metadata 身份，没有 H、A 或 b 的完整数组；candidate 也不是 activation cache。[原逐成员验证](../wsp26_fixed_policy_margin/LOCAL_ARTIFACT_VALIDATION.json)记录的 exact bounds 重算范围亦应保留。不能从一个矩阵 hash 或一组 delta/y 恢复唯一 H。

[原 RUN_STARTED](../wsp26_fixed_policy_margin/evidence/cloud/run/RUN_STARTED.json)记录 Linux 6.18.55+ / glibc 2.39、Python 3.12.16、NumPy 2.3.5、SciPy 1.17.0。原 Python ELF SHA 是 `869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff`。ROG 的 WSP30 记录 glibc 2.43。这个差异是可核查的环境线索，不是因果归因；原记录没有完整的当时每个 numerical shared library、SIMD/BLAS dispatch 与 CPU 身份。

## 4. 三种问题需要三个不同的后续合同

### A. 当前平台上的同一候选是否仍通过

可以单独冻结 WSP30 的观察 snapshot，保持 mother A、WSP26 candidate、两个 world、target、law、支持集合及门槛不变，重建当前平台的精确 affine rows。给这项独立验证一个新协议，明确它没有满足原 H hash，也不修改原协议。

计划中的 WSP32 将复用原已资格 HIA 内核：检查 1,500 条 Q147 comparison，并把 1,284 条 fixed terminal comparison 作为 n=0 行核对。fixed terminal RHS 是两个 snapshot machine score 分别转 Fraction 后相减；strict tie 用 Q58 的 `2^-58` 门、weak tie 用 0。严格门产生的拒绝可以是保守拒绝，不能自动转成不可达结论。

另运行一次完整原 `predict`，共 1,004 个状态，核对真实动作、机器 margin、terminal words 与两套已知 law 的值；计划单列 1,004 次 W1+tanh hidden audit，从原返回的 mass/bank 与原 public_features 再算 H，避免修改或钩住原 predict。该预算需要在运行前写入新协议。

无需重新训练，无需 LP，也无需重复 prepare_world。当前平台仍须绑定 Python、NumPy/SciPy、关键已加载库 hash、CPU/dispatch 与原观察 profile；变化应拒绝，不能当场替换 snapshot。原 WSP28 继续显示失败。通过此验证只解决这一当前平台实例的候选执行义务。

### B. 找到两个平台 H 差异的首个发生位置

需要在合法可用的原数值环境中取得绑定原 source、baseline 与 world 的参考中间量。一次有固定预算的最小采集应保存：每个状态的 mass、bank、public features、W1 preactivation、H、原完整 score、mask、state-order hash，并记录 Python ELF、loaded lib hashes、CPU features、NumPy ufunc dispatch 与 BLAS identity。

先按身份对齐，按 `mass -> bank/public -> preactivation -> tanh(H) -> score` 比较第一次不同的阶段。只有拿到原参考后才有逐坐标数值差；禁止为匹配 hash 而反复切换 BLAS/SIMD、试多种归约并挑选成功者。若必须开展归约方法消融，应作为另一项预先冻结的工程实验，保留每个 arm 与固定预算。

### C. 证明迁移到更广的平台范围仍安全

实测两个平台接近不提供全域误差保证。需要有来源的 H、terminal 和机器 score 区间，再按[PORTABILITY_OBLIGATIONS.md](PORTABILITY_OBLIGATIONS.md)传播。同一 H 同时进入 A 与 b 的相关性不能写成两份独立事实；保守独立外包可以用，但应承认更易拒绝。1,284 条 terminal comparison 与原 tie 顺序必须纳入。

HIA 整数区间内核只对其已验证输入域负责。它没有证明 NumPy、libm、tanh、sigmoid 或整个 forward 的跨平台舍入界。没有这层证明时，不能给未观测平台发放同一能力或 NDU 保持性证书。

## 5. 本说明完成的边界

已完成源级路径拆分、原参考数组可得性审计及独立当前平台验证合同设计。没有修改旧冻结期望、扩大编辑支持、换 candidate、重训练、重新选择 target、提交 WSP27 或变更生产模型。WSP32 的源码、独立审阅、冻结与实际结果须各自给出证据；本说明不是其执行回执。
