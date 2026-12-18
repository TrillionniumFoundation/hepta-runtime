# HIA 原生 F64 head：阶段一资格与失败记录

**实际通过 141/141 固定 native 调用。** 原语结果由独立整数 RNE 参考验证；机器码直接执行 SSE2，不借助 Rust、NumPy、Python float 或 libm 完成 head 算术。

本次只验证 IEEE word 运算和合成 head。真实 BP4 的全 71,433 保存状态、参数到动作迁移、完整状态/Belief forward 与模型收益，仍没有在这个阶段获得通过结论。

## 实测范围

| 项目 | 实测 |
|---|---:|
| 原语 batch | 78 |
| 独立校验的 IEEE word 结果 | 225,654 |
| MXCSR 初始设置 | 39 |
| 合成 head batch / 行 | 7 / 2,059 |
| 格式、范围、非有限 head 输入、借用 ABI 拒绝 | 56 |
| 全部 native 调用 | 141 |
| worker / supervisor 时间 | 3.4796 s / 3.9485 s |
| worker 最大 RSS | 40,520 KiB |
| CPU / AS / wall 封套 | 1核、hard 60 s、512 MiB、90 s |

全部输入与 canary 保持，所有成功输出逐字符合精确参考，所有拒绝保持完整输出不写，全部调用正常返回时 MXCSR 完整恢复。例外 mask 清零的测试仅使用零 pending flags；运行中的 SSE2 算术临时 mask 全部例外。Python 异常以 finally 恢复外部环境，fatal signal 或非局部退出不获得成功回执。此处没有对异步 longjmp 提供通用恢复保证。

## 实现合同

隔离 schema：hepta.hia.program.fp64_words_research.v1。旧版 v9 拒绝新操作，默认 latest 仍为 v9。新增三个 raw-word 操作：

- f64.bits.add.rne：真实 ADDSD；
- f64.bits.mul.rne：真实 MULSD；
- f32.bits.widen.rne：真实 CVTSS2SD。

每项操作保存 MXCSR、安装 0x1f80、执行 SSE2、恢复原 MXCSR，并把 NaN 规范化为 0x7ff8000000000000。x86-64 编码器及 lowerer 的实际修改位于 compiler_delta，完整五文件差分在 source/EXPERIMENTAL_BACKEND.patch。原 52 文件闭包来源为 Hepta 0ff780faf809fc111aaa89a6531c34a2171e429a；全部文件身份在 compiler manifest。

头部计算依次执行 48 个独立 RN64 乘法与加法，初值 +0，最后独立加 bias。H49 的末列 +1 不成为第49项 dot。三个 Q 行使用 F32 参数，q0/q4/q5/mask 保留输入原 words。该合同不宣称原 Haswell OpenBLAS/FMA 运算树的逐位等价。后续必须另做精确误差门与动作一致性迁移验证。

只读 objdump 在实际 ELF 中发现 3 个 ADDSD、2 个 MULSD、3 个 CVTSS2SD、8 个 STMXCSR、16 个 LDMXCSR 静态指令位置。它是静态指令清单；141 次真实执行承担本阶段的行为资格检验。新增操作尚未扩展至参考 VM、LLVM 或静态资源证书，生产 registry 未修改。

## 首次失败与修正

首次协议错误请求 2 MiB borrowed extent，原 ABI 的 MAX_EXTENT=1 MiB 正确拒绝。该尝试完成 2 次 assembly（含1次旧 schema 预期拒绝），进入1次 emit，但没有链接或 native 执行。prior_abi_refusal 保存其原协议、源码、输入清单和终态；完整原始 synthetic wire 在已保存的全证据包中。

v2 保持原 ABI 不变，把 head 批量域从 4096 收窄为 2048，最大输入 869,592 B。word 原语批量仍为4096。后续原 world 最大1036行，未因此丢弃任何保存 world。数学操作与五个编译器修改文件逐字保持，修订在 EXTENT_REPAIR_AMENDMENT 和 TASK_ONLY_REPAIR.patch。

两次尝试累计：assembly4（含2次旧 schema 预期拒绝）、emit2、实际 link1、native141。Actor、优化器、价值DP、真实保存状态求值及生产参数修改均为0。

## 关键原件

- 当前协议 SHA：33987355e3f4035be17576bb07843d2153e8efe820d985a20b31e60a61e9bf81
- RESULT SHA：df80c05c4feebf95a4ee62fdb3aeefbfd37ab5ffdaaf0bfc657980c409d00e3c
- supervisor SHA：2a601607e7b38f0131ba223f6a5f06bf7ccef979d2d8e08ff490b3ad06e43f8f
- 实际 ELF：34,384 B，SHA a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d
- 隔离 compiler implementation SHA：1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275
- 完整原件 ZIP：HeptaRuntime_F64_Head_Stage1_Qualified_20261218.zip，1,396,514 B，SHA 347545fd06a6ee7e8d57dca7d04ef66891697dda888c5e39dfa641a0b2c1dac7

kernel/*.base64 是实际测试 ELF，不是重新编译的替代文件。verify_retained_results.py 只检查保留回执与 hashes，不调用原生模块、不执行 Actor。原控制 generator 和源已全部保留；完整 Library 包包含52文件闭包、原始控制输入/期望和两次尝试，支持受审阅的新协议复现，不能复用旧执行身份偷偷重跑。

## 下一阶段

复用同一 ELF，完整冻结原161 world / 71,433保存状态，每world一次新 head、一次此前已资格 argmax。逐个 score 以精确整数检查 old/new 各自对实数 dot 的 γ100*S 界及差的2γ100*S界，逐项比对原动作并保留合法 tie。所有输入、成本与预算仍需预先冻结；阶段一通过不能替代这一资格。
