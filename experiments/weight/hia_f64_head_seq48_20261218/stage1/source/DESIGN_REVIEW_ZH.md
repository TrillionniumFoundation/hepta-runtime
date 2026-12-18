# HIA 原生 Q147 head：真实浮点与数值迁移合同

状态：源码审阅阶段；新编译、发射、链接、native、Actor、优化器、价值 DP 均为 0。本文不是执行回执；完整冻结封套须另行审阅。

## 原件和范围

原 233-call argmax 资格：hepta-runtime commit `9ab8d5e62cc1ac399fb8cd7184d38b02b8609a50`，tree `54c9f4a47077f416904414de4e363ace4187c5e1`。不重跑这 233 个旧输入。后续新 head 输出交给同一已资格 ELF 是新的组合输入，单独计数。

原 Actor `joint_deploy.py` SHA `c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26` 先执行 `w2 @ hidden48`，再单独加 `b2`。三个 Q 行共 147 个 F32 参数；第四个 B 行的 sigmoid 和两个终端 score 固定，保留已有 replay 的 binary64 words。H49 最后一列 +1 是存储约定，不执行第49项 dot。

实际 profile SHA `d144062bcf424b1cf31445611440e4efe9ee508fe4d6f2321dde9f16b9e5efad`：NumPy2.3.5，OpenBLAS0.3.30/Haswell/单线程。对应一手源码的条件路径为 C-order4×48 → ColMajor/Trans(48,4) GEMV → Haswell4×4四路FMA → `(lane2+lane0)+(lane3+lane1)` → alpha1/+初始零 → 独立bias。原库的二进制 dispatch 尚未单独绑定。

- https://github.com/numpy/numpy/blob/v2.3.5/numpy/_core/src/umath/matmul.c.src
- https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/interface/gemv.c
- https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/dgemv_t_4.c
- https://github.com/OpenMathLib/OpenBLAS/blob/v0.3.30/kernel/x86_64/dgemv_t_microk_haswell-4.c

## 明确的新合同

每个 Q 行先精确升格 F32 参数，`acc=+0`，按 k=0..47 执行 `product=RN64(w[k]*h[k])`、`acc=RN64(acc+product)`，最后 `score=RN64(acc+widen32(bias))`。使用 ties-even、gradual-underflow、独立 mul/add，不使用 FMA，不宣称原 BLAS 逐位等价。q0/q4/q5/mask 保留原 words，输出已有 HFARGM01 wire。

基线为 Hepta `0ff780faf809fc111aaa89a6531c34a2171e429a` 的原52文件闭包，全部SHA先校验。隔离研究 schema `hepta.hia.program.fp64_words_research.v1` 新增：

| 指令 | 类型 | 真实机器运算 |
|---|---|---|
| f64.bits.add.rne | u64,u64→u64 | ADDSD |
| f64.bits.mul.rne | u64,u64→u64 | MULSD |
| f32.bits.widen.rne | u32→u64 | CVTSS2SD |

是 IEEE 位模式操作，不引入 float ABI。NaN统一为 `0x7ff8000000000000`；signed zero/Inf 遵循IEEE。STMXCSR保存后安装0x1f80（RNE、DAZ/FTZ关闭、异常全mask），真实SSE2计算后恢复完整原MXCSR，包括状态flags。只使用 SysV caller-clobbered XMM0/XMM1；无Rust/NumPy/Python float/libm计算回调。五个编译器文件的差分和SHA已保存。

默认 latest=v9，旧v1-v9仍通过原版本门拒绝新指令。借用、extent、导出、所有权和资源流检查保留。VM、LLVM、静态资源证书、生产registry未扩展，不宣称其支持新profile。

## 精确参考与误差门

`fp_word_oracle.py` 仅用整数/移位/余数实现RNE，分别处理NaN/Inf、signed zero、subnormal、overflow、ties-even。参考与原生实现机制独立，共享IEEE语义理论。

设 u=2^-53，γ100=100/(2^53-100)，S=Σ|w_k h_k|+|b|。不超过100个相关舍入阶段、无上/下溢时，原/new对精确实数dot的误差分别保守界为γ100*S。先从实际保存H words提取最小格点指数e；F32参数是2^-149整数倍，若e≥-873，则非零精确中间积/和至少为2^-1022，舍入不会产生更细格点，因此无下溢。|h|≤1和有限F32权重使49项和远低于F64 overflow。条件不满足即保存拒绝，不临时换规则。

执行器须逐行用精确整数计算 dot 和 S，并验证：`|new-exact|≤γ100*S`、`|old-exact|≤γ100*S`、`|new-old|≤2γ100*S`。通过乘整数分母比较，不用float容差。old门实际核对已保存score，不能只信BLAS声明。

所有固定score与mask逐字保持。新score通过已资格HIA argmax逐项与原BP4 action比较；合法tie仍选最小合法index，无统一positive margin。任何偏差保留为负结果，不写回参数、不采用。

## 待冻结的有界两阶段资格

阶段1拟本地单核/CPU hard60s/AS512MiB/wall90s，仅编译一次，执行预声明原语边界、MXCSR恢复和synthetic head。须验证新profile可接收、旧v9拒绝。精确控制数和全部原件在launch前另行冻结审阅。

阶段2复用同ELF，不重编译。只读取原161world/71433states的BP4 checkpoint、migrationH49、saved replay、mask及manifest。每world一次新head、一次旧argmax，共322个新组合调用；0Actor/优化/价值DP/新模型选择。完整输入与SHA必须在首次native前冻结。独立硬预算与完整封套执行前审阅。

拟闭合范围为“固定参数+保存H→新F64score→原动作”。caller保存H的来源不是本阶段重算，因此不能宣称解析状态/Belief完整原生forward，也不证明模型质量提升。

## 执行前修订 v2

首次发射在实际链接/native前因错误声明2MiB被原borrowed ABI拒绝。v2严格保留原MAX_EXTENT=1MiB，只将head的N上限与对应最大批控制收紧到2048；word原语上限4096不变。完整旧失败由PRIOR_PHASE1_RESULT.json绑定；所有历史次数累加。SSE2后端和48项算术合同不变。详见EXTENT_REPAIR_AMENDMENT.json。
