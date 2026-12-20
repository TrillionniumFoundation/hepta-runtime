# Fresh6（固定 939b，128 世界）独立执行前静态审阅

审阅时点：2026-12-20 17:01:18 America/New_York（22:01:18 UTC）。本审阅没有导入 Torch、NumPy 或实验模块，没有生成熵、世界、Actor 输出、DP 结果或重跑人工测试。

## 结论

在所审范围内未发现阻止进入 root 最终冻结/放行的静态问题。审阅对象是 draft SHA256 `5944ad81e25c2578a2106a1f310c54092a3e5265ee716aa5490eebe03dcf8cec`，source manifest `d50b79d7078f5196f8670daef6ebc31e26a4828f783c89664125c7b948dbf610`，input manifest `c5780f85121c119258e6d504846ca1af9cd82d2600e60070edb4861799485e69`。当前仍 prepared-only；该静态结论不是执行授权，也不是模型质量结果。

实际完整复核了 11 源、34 输入、12 份原源和 10 个已命名数值映像（78,164,379 字节）的大小与 SHA。原源与继承成功包逐字一致，original.py、fixed_value_core.py、common.py、limits.py 亦完全一致。当前工作目录所有 launch、run、最终 protocol 与 prelaunch marker 在本次审阅前后均不存在。

## 候选、曝光与熵顺序

五个完整候选固定为 parent、reference、R3、576、939b；939b 与 576 均恰有 147 个 Q 存储字异于 R3，其余网络字与全部模型正文维持原合同。两者这 147 个字都可精确表示成 F32，但实际 Actor 仍为原 NumPy F64，不能称完整 F32 模型执行。原 939b 构造失败与后续同字节独立验收被分别绑定，未改写原 accepted=false。

4112 个完整物理世界 signature 及逐项 hash mirror 全部一致，前 4096 行原字节前缀未变，追加的 16 个 signature 从保存 public 元数据独立重构相同，旧 33 个设计世界的 signature hash 仍全部覆盖。没有生成新的世界来做这项核验。

执行路径在核完所有源/输入/候选/环境/原审批与 Library prelaunch 后，保存 IDENTITY_BEFORE_ENTROPY 和唯一熵意图；仅一次取得 131,072 字节 tape。每个域 4096 个固定槽，每槽 16 字节，以无符号 big-endian 转 seed，检查实际 bit_generator 类确为 PCG64。每提案严格调用原六个 choice。完整已曝光集合只读；每域接受前 64 个不在历史集合的世界，同时保留本轮 peer 重复。固定 tape 不够、执行失败或未知状态均不得补种子或替换样本。

全部 128 个世界及其全局/域内/提案 slot 元数据在第一次 Actor.predict 前已经完整落盘。旧 pinned_proposal_adapter.py 内另有未使用的旧 sample 函数；新入口只导入该模块的 original_single_proposal，实际采样由新的 fresh16_sampling.sample 执行，未调用旧 3952 分支。

## 原 Actor、law、费用与评价

原 Actor 的完整 represent/predict、两个原 head MatMult 与原 public_features 闭包未改；没有调用旧训练 main、重建或 optimizer。上下文的 checked_mm 路径仍用于原 law/参考代码，实际 Actor 仍用原导出的 F64 MatMult。

每个世界先枚举所有合法状态，再固定同一 mask/排序/root 和两套原声明 law；所有五臂共享它们。learned law 只读原部署表，另一 law 使用原上下文及训练拟合的 decoder confusion；后者不能写成对未知真实物理世界的完美 Oracle。每个 policy 通过合法 mask 后，以原 NumPy argmax 的低索引 tie 顺序取动作。

固定策略 DP 使用原 Fraction 核心：终端 STOP=0、两 SUBMIT 为保存的 ±(2p−1)，继续边只扣 after.charges−before.charges。不存在重复扣累计费用或把新增共同终端偏置混入这里的问题。数学精确性限定于保存的 F64 数值字及逐行归一化后的边，不扩大为未知实数物理 law 的精确性。

## 计数与有界资源

从原 legal/due/successor 的不变量可见：pending 与 broken 不同时成立；正常状态至多 WAIT 一个后继加 READ 的失败/0/1 三后继，最多四个，tick 每次增加一且深度 6。因此完整树的节点上界为 1+4+…+4⁶=5461，去重只会减少。

| 量 | 固定数量或上界 |
|---|---:|
| 新世界 | 128（64 IID + 64 OOD） |
| 状态总数上界 | 699,008 |
| 完整 Actor 实例 | 5 |
| learned-law 额外 context policy 实例 | 1 |
| Oracle / law_graph | 256 |
| Actor.predict 上界 | 3,495,040 |
| 固定策略 DP pass | 1,280 |
| DP 行更新上界 | 6,990,080 |
| 12 对照 × 两 law 的状态差比较上界 | 16,776,192 |
| 两 law 全合法继续边上界 | 5,592,064 |

主入口、合同和终态计数核对一致。Actor 实例数为 5，不能与每世界重新构造 5 次混淆；预测次数才是五倍实际状态数。两个 self-control 属于原 12 对照，保持为 0 的自对照并未删掉。

CPU 完整 owner 终态门为 600 秒；worker/supervisor 成功墙钟门为 900 秒。**最外 owner 从自身预检到收尾允许 930 秒**，与 900 秒内层墙钟应分列报告，不能写成所有进程完整 wall≤900。worker AS4GiB，RSS2GiB 由轮询/ru_maxrss 核对，未声称是全进程组 cgroup 峰值。总输出预算512MiB，单文件 FSIZE256MiB；开始前需至少2GiB可用空间。失败保留已生成/已执行部分，不当成完整128个世界，更不重抽补齐。

## 四个统计端点

主统计只比较 939b−576 在 IID/OOD × learned/independent 四端点的 root utility。每端点 n=64 个世界；零差从符号检验中排除并单列。代码对非零数 m、正差数 u、负差数 v 计算双侧精确 p：

`min(1, 2 × Σ(k=0..min(u,v)) C(m,k) / 2^m)`，m=0 时为 1。

Holm 校正使用精确 Fraction，按升序 p 乘 4、3、2、1，再取前缀最大值并封顶1，与 family-size=4 一致。该校正在四端点相关时仍是这项预声明多重检验的口径；同一世界的两 law 不构成额外独立样本。

检验零假设是“给定非零差时正负符号等概率”，**不是零均值效用检验**。双侧显著既可能朝好也可能朝坏，必须同时报告正/负方向、均值、最差世界与所有状态负例；不能用 reject_sign_null 布尔值直接命名为“改进通过”。零结果不证明等价。parent/R3/reference 的其他对照仍报告为预声明描述统计，不事后扩充这四个检验的 family。

## 数值身份与限定

原 Python3.12.16 / NumPy2.3.5 / SciPy1.17.0 及 NumPy core、两 BLAS、Python ELF、libc/libm、PCG64/Generator/SeedSequence/default_rng 文件的现有 SHA 全部读回一致。当前 Colab T4 可用的事实没有被隐藏；选择此小 CPU 评价的理由是延续原已资格数值后端，未把 Colab 不同 Python/NumPy 堆栈冒充同一环境。

本次只对实际命名映像做文件核对，没有重新执行 active fenv/profile；真正入口仍会在源加载前后及全部计算后检查原 profile、单线程、affinity 和 FE_TONEAREST。该 profile 明确是命名映像集合，**不是全部 SciPy 扩展/OS/硬件依赖的闭包**，不应在最终报告中扩大这个范围。

完整只读字节回执和审阅脚本与本文件一同保存。原 10 项人工/保存字节资格只读取其已存在记录，没有在本审阅中重跑；新科学调用全部为 0。
