# HIA B49 完整 Belief 链：14 项有限原生资格

## 结论与边界

新模块已实际完成并通过唯一一次冻结功能门：14/14目标返回，2个有效批次、12个精确语义拒绝。有效批次真正执行了49个F32权重的顺序线性头、clip、sigmoid与两个terminal表达式，未复制已有terminal分数。

这闭合本模块的有限合成计算正确性与拒绝行为。没有执行实际checkpoint的head/body/Actor/argmax/DP，也未产生新候选。固定b980 B49候选在同平台2288保护集已有5修复/86回退；质量拒绝保持，native14不能成为候选部署、NDU或OOS准入。

## 唯一执行身份

科学key：wsp601614-b49-native-chain-functional-20261220-v1。

协议：44cb3bab2a6bc514873d4bf99e98fa78fc17a5fce789da2c05339b4424922f3a。
请求：0f745c774c52f3747b17db85009c9fd39ba77b29f69c1228232a3970079c41d6。
Root准入原件：802B，540ab14bcd00f85051787e9d01965268cabc3e04686cd2748d49380ac28556be。

唯一exec session42893，初始65b798、终态92e239，正常exit0。完成时间原记为2026-12-20T19:34:23.490767Z。持久CLAIM和终态镜像已落盘，未换key或重复执行。

## 实际内核

ELF：50912B，SHA256 ef57f123f94f2190f8715d7bb6b0266acb856e30a1c7d436c2d9aaaed3c02761。

HIA源：29628B，9ae2b63220d67be23fded224699e0c6be44f816606c88524ece7dd3e731f2f6f。
Compiler implementation：1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275；52原文件复用，未新增opcode。

实际public symbols严格为两个borrowed-buffer目标入口与一个自动scalar倒数导出。scalar导出外部调用为0。驱动使用完整u64返回，保存高32位borrowed ABI状态和低32位Core状态。所有14次外部范围合法，高32位均0；十二项拒绝是规定的Core错误码。

数学实现为48次独立乘法与累加、最终bias加法，随后固定ln2拆分、Taylor16和53轮u64正确RN倒数。每个FP add/mul/widen沿用保存MXCSR、安装0x1f80、计算并完整恢复的原语；没有host exp/div回调。

## 实际功能结果

| 分组 | 实际调用/行 | 结果 |
|---|---:|---|
| 固定probe | 1次，32个logit | 全部9字段原字等于整数IEEE参考 |
| 固定B49 | 1次，12个H行 | 完整头、概率及双terminal原字相等 |
| 精确Core拒绝 | 12次 | 状态码全部准确，完整输出填充值未变 |
| 输入原字与边界 | 28个输入、42个映射 | 物理只读、前后字与canary全部通过 |
| 独立数学sigmoid包围 | 44行 | 概率与双terminal的冻结绝对误差界全部通过 |
| 标量helper外部调用 | 0 | 未把内部helper额外算作实验 |

拒绝类型包括bad magic、零/过大状态数、expected-header绑定不一致、F32高槽位、最后非有限参数、最后H超界、最后bias增广字错误、输入/输出/header短长度和最后probe非有限。

实际source-entry观察器恰好记录：fixture两函数各1、saved-head reference12、sigmoid reference44、独立区间44、三项误差检查132、整数IEEE add1556/mul1544/widen588。新常量derive和source emission均0。两个有效native批次源定义add/mul3144、F32 widen588；这不是硬件instruction trace。reference少44个add是因为整数n转换使用独立rational rounding而非native magic-word加法。

## 环境与ABI实际证据

28次mprotect均成功将输入映射设为PROT_READ；42个独立anonymous映射。全部input readback SHA与冻结fixture一致，完整实际输出也再次按保存原字回读核验。

正常MXCSR为8096（0x1fa0）。valid_head12实际先安装65509（0xffe5，含RZ/DAZ/FTZ与异常标志），返回后仍为65509，随后恢复8096；该批仍完整等于RN/gradual参考。其余调用也都保留原MXCSR。总计43次fegetenv、15次fesetenv。保存完整32B fenv，但资格断言只针对MXCSR，不夸大为全fenv逐字不变。

唯一assembly、一次顶层emit、一次compile wrapper，wrapper内第二次emit得到总2次；一个linker身份查询和一个真实shared链接都有完成回执。ELF只加载一次。真实导出和闭包字节前后保持一致。

## 数值结论的准确含义

一次此前已保全的精确有理数常量证书证明，在已资格原语/固定常量和算法条件下：

- 相对于本native logit对应的理想clipped sigmoid，概率绝对误差<2^-47。
- 两个terminal相对于各自理想表达式的绝对误差<2^-46。
- 53轮倒数自身为正确RN64，二进制指数缩放在normal域精确。

本次44行独立交错级数+192位向外平方包围支持这些冻结检查。它不等于穷举全部F64输入，也不使原NumPy exp路径与native稳定分支逐位等价。顺序head与BLAS求和次序的差异必须在真实保存H门另报；本次未运行该门。

## 实际资源

| 指标 | 观测 |
|---|---:|
| worker自身CPU | 2.193770s |
| worker已回收child CPU | 0.147981s |
| worker自身+已回收child | 2.341751s |
| launcher wait4 CPU | 2.365024s |
| child组墙钟 | 2.422707199s |
| launcher自身CPU | 0.553095s |
| launcher总墙钟 | 2.794618389s |
| worker maxrss | 47740KiB |
| 完成child maxrss | 39224KiB |
| wait4 maxrss | 47868KiB |
| 采样RSS之和峰值 | 48885760B |

worker与wait4 CPU观测重叠，不相加。内存是独立rusage和采样RSS，未宣称cgroup聚合峰值。全部处于原CPU30/组wall45/outer55封套内。没有追加测试、放宽封套或重跑旧24/27/59/684等资格。

源准备另有一次有理数常量证明和一次文本生成，CPU0.262714651s/wall0.3092082s；不是本次native执行内的重复计算。

## 主要原件

- QUALIFICATION_RESULT.json：15425B，994c3cf8156872a474a74e07a8cdb48f39a59cdc6397b989af43ced0ed37d662。
- LAUNCH_RESULT.json：4196B，7816bdeba6036ea35bacd52c56a54a0e890d50840235e6098007ddd286d4e7ff。
- CALL_RESULTS.json：17029B，6e85efb1f0da4c4b9c11cbc310c9da716f05deda32522025c856023109c824f3。
- B49_CHAIN_RESEARCH_PROFILE.json：1037B，16f9edb710f919da7cefec8e48fb713248af8d873864de7b102753622d7d0153。
- INDEPENDENT_SIGMOID_BOUND_RESULTS.json：30421B，4051ee07d5f3d167e5afafe8980527bb0120a606950f92b28644aea823651cde。

完整归档包括ELF、所有fixtures与expected/native输出、构建和命令原日志、意图、终态、源/ABI/协议及全部绑定。原件Library位置与全文件校验记录见同目录归档/发布回执。

