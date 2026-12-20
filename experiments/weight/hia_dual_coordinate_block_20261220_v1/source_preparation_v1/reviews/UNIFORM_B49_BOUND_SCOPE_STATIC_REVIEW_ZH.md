# B49 全域误差与 caller 浮点环境：静态复核

2026-12-20。只读原源码、原常量证书和实际SSE实现；0常量重算、reference、ELF加载、native或模型调用。

## 条件结论

指定已资格 B49 原生链，在有限 F32 参数、|H_i|≤1 的 ABI 域内：
Ez=γ97 S+97·2^-1075/(1−97u)，u=2^-53；
概率对σ(clip(z_exact))误差<2^-47+Ez/4；
每个terminal对其理想值误差<2^-46+Ez/2。

原METHOD §§2–5和固定常量证书证明这个全域结论；它不依赖2288×2有限实测外推。若候选盒已独立证明S<700，条件更强。clip是1-Lipschitz，允许native舍入跨clip边界。范围只覆盖指定native链，不能用于未证明的NumPy exp或完整body。

## 证明链核对

48乘49加，F32 exact widen，无FMA。有限F32且|H|≤1时S<49·2^128<2^134，F64中间无溢出；gamma97界包含绝对下溢eta。

整数位clip给a=min(|z|,700)。原固定ln2 split、invln2和degree16系数证书对全a∈[0,700]给n≤1010、reduced error<u、|r|<7/20、Horner相对<128u。P>1/2；n=0时P≤1、n≥1时P<2，幂二缩放normal且精确，故0<t≤1且exp(-a)相对误差<130u。

d=RN(1+t)∈[1,2]；53轮整数倒数正确RNE。两稳定分支总误差<2^-47。每terminal最后RN加减已计入<2^-46，不能只把概率界乘2而丢掉最终舍入。

再用clip的1-Lipschitz、sigmoid的1/4-Lipschitz与terminal的1/2-Lipschitz，把exact head到native logit的Ez加入。动作比较仍须处理margin/tie；此理论不自动保证动作同一。

## 非默认caller

实际hia_machine_x64.fp_word_rne对每个add/mul/widen执行STMXCSR保存，安装0x1f80，执行SSE2，最后LDMXCSR恢复原MXCSR完整字。0x1f80为RNE、noFTZ/noDAZ、异常屏蔽，未用x87。因此合法caller原有非默认舍入/FTZ/DAZ/状态flags不会改变内部RNE路径，返回时恢复原字。

有限fenv门不是所有环境枚举证明；这里的范围依赖已保留实际emitter/编译/ELF绑定。它不是任意compiler或CPU的形式化正确性证明。

## 原字定位

统一根：research_resume21/hia_common。

- belief_chain_source_preparation_v1/METHOD_ZH.md：9990 B，cbacaea3d013c2064141005d5fa776410fcff83b2a200c4b48c594047119a554。
- source/emit_constants_once.py（同preparation根）：8188 B，e4aa512fd8557270fae7284e4ac96952572ef3fc98b78c2e69d1e677e2280669。
- source/CONSTANT_EXACT_BOUND_RESULT.json：26968 B，52e60a170ac0bc9f0d84301e7d02c6f9550766b27e82826fc30415b9804cecbb。
- source/CONSTANTS_FROZEN.json：941 B，37c025f5d98584147b9440f3457aa68e6a29a98b317116ea71ba231910f2b911。
- source/b49_sigmoid_chain.hepta：29628 B，9ae2b63220d67be23fded224699e0c6be44f816606c88524ece7dd3e731f2f6f。
- belief_chain_qualified_v1/b49_sigmoid_chain.so：50912 B，ef57f123f94f2190f8715d7bb6b0266acb856e30a1c7d436c2d9aaaed3c02761。
- belief_chain_qualified_v1/QUALIFICATION_RESULT.json：15425 B，994c3cf8156872a474a74e07a8cdb48f39a59cdc6397b989af43ced0ed37d662。
- execution_preparation_v2/compiler/hepta/hia_machine_x64.py：16769 B，c4564b00233b5b259f457050747f928b530e9deec851ecfbdd1c53a489435af9。
- 同compiler/hepta/hia_program_native.py：54451 B，314616a776305c79934237f00b286e1c9b025f9d6c0022b3d85ee9b5fa462315。

Git：TrillionniumFoundation/hepta-runtime，commit18269abc5c8c09c740eb07aa7cb1d421a3ff6dfd，experiments/weight/hia_b49_native_belief_chain_20261220_v1。

