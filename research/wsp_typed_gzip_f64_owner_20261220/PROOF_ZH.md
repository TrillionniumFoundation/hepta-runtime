# Typed gzip / F64 owner 的格式与事务保证

本文件解释原 Rust artifact owner 的研究格式扩展。Rust 负责有界 gzip/JSON 解析、完整文件身份、精确预算、持久日志和原子发布；已资格化的原 HIA ELF 仅处理 196 个字的 literal-F64 头。它不是端到端 HIA JSON 解析器，也不执行 Actor、价值 DP 或训练。

## 1. 完整文件与可编辑字的绑定

输入是一个且仅一个完整 gzip member，无尾随数据，压缩字节上限 192 KiB、展开上限 8 MiB。沿用原递归唯一键和有限 JSON 数值检查，并额外要求原 Actor 的 schema、public_dimensions 与 head_dimensions。网络字段必须恰为 w1、b1、w2、b2；维数为 48×85、48、4×48、4。

投影顺序按每行的 48 个权重及其 bias 交错，得到 4×49=196 个 binary64 字。前三行的 147 字为允许的 Q 编辑集合；最后 49 字是固定 Belief。原文件和目标文件的完整 gzip SHA、完整头 SHA 都与请求绑定。HIA 返回的完整 196 字必须逐字等于目标文件投影，不只核对编辑位置。

所有非 Q JSON 值保持其原始值拼写及值内空白。这包括全部其他顶层字段、整个 w1 和 b1 值、49 个 Belief 数值 token。因此规则比数值相等更严格。Belief 的 binary64 字还独立检查不变。JSON 字段顺序及包围这些值的分隔空白不属于这一非 Q 投影；完整 gzip SHA 同时固定了目标的全部原始字节。

浮点十进制由原生 binary64 解析。整数 token 另外与精确整数格点比较，不接受发生舍入的整数。整数 -0 按原 Python 投影规则得到 +0；十进制 -0.0 保留负零。有限的 literal Q 字额外限制绝对值不超过 2^500。上述限制是本格式的明确准入域。

## 2. 精确的 source-centered Q 距离

任何有限 binary64 值 x 都能写成 x=g(x)×2^-1074，其中 g(x) 是整数。于是：

    ||Q_target−Q_source||²
      = (Σ_j (g(target_j)−g(source_j))²) / 2^2148 。

实现使用 BigInt/BigUint 累加非负整数。对请求的精确有理数预算 N/D，只比较：

    D × Σ_j Δg_j² ≤ N × 2^2148 。

这个比较不依赖浮点平方、规约或平方根，边界等号也被精确处理。预算使用有长度界的规范十六进制整数，D 必须为正。符号零的字修改可以有零数值距离，仍作为 literal edit 记录。

这里的中心是本次 source 文件。它不是原训练 parent，也不重新证明原研究问题的 radius4、trust 或价值约束。原研究候选的质量结论只能来自其独立冻结的原实验验收。

## 3. 原 native patch 与九项绑定

沿用已资格化的 HQ64PT01 / hia_f64_q147_patch_v1 ABI。记录保持有序、位置唯一，每条带索引、byte offset、原字和新字。头部绑定 owner、源/目标 gzip、源/目标头、problem、request、protocol、最初原文件的九个 SHA。

正向 generation 0→1；逆向 1→2。适配器复用原 sealed memfd / dlopen 路径，核对受信 kernel/profile 身份、只读输入及输出 canary。完整输出与目标投影逐字匹配后，才允许进入发布流程。HIA 不自行解释 gzip，也不自行决定哪些研究点具有价值。

## 4. 持久意图、返回和不可重复的未知完成

扩展复用原 store、owner guard、effect fence、文件锁、日志记录及原子发布原语。native 调用前先 fsync 意图；调用返回后保存完整返回字与原回执。

若只有 native 意图而没有持久返回，完成状态为 UNKNOWN。系统拒绝再次调用同一 native 操作，不能因超时而默认它没有发生。若完整返回已保存，可以据此继续/核对 publication，而不再执行 native。原请求 key 对应的内容或实现身份改变会被拒绝。

candidate 文件先写入 staging 并 fsync，再经原排他 rename 发布，随后读回完整 gzip 与 manifest。发现已记录成功但实际 artifact 缺失时会失败，不静默重造已完成事件。

这些机制假定原操作系统与文件系统实现提供所用的写入、fsync、锁及 rename 语义。人工日志丢失测试只验证相应状态分支，不能被称为真实断电或完整崩溃矩阵资格。

## 5. 精确原 gzip 恢复

原始 gzip 字节作为私有 hex 快照保留在 owner manifest。逆操作要求同一 owner 实现、kernel 和原 forward artifact，使用其保留的候选和原始字节构造反向 patch。原文件无需重新压缩，也不依赖外部原路径仍有内容。

发布的恢复 artifact 必须完整等于原 source gzip，包含压缩头、时间字段和其余全部字节。失败候选及失败验证日志保留。恢复是创建新的不可变 artifact；本扩展没有切换生产 incumbent 指针，没有恢复训练优化器状态，也没有改写运行中模型。

## 6. 两种验证语义必须分开

HeadIdentity 只检查 artifact 头身份，是功能门，不是策略或价值门。

SavedPolicyIdentity 复用已完成的原 13,452 状态 native 策略资格。门同时绑定原 worker、原 supervisor 和原完成 exit0 的外层回执，检查它们的完整哈希、唯一执行 key、输入身份、14 次原 native 调用以及 all-state 动作一致结论。目标完整 gzip 与其完整头必须对应原回执中的同一个候选；H、mask、动作和协议也必须一致。只拿一份 worker 正结果不足以通过。

因此可以继承原固定状态域内的策略身份，而不再调用模型或 DP。这不是新质量测试，不是 fresh 泛化证明，也不是对同一 UID 可任意修改所有文件这一对手模型的认证方案。缓存证据的来源及取得过程仍需原事件证据支持。

验证失败先持久保留门结果，再由同一 retained owner 运行固定 key 的 inverse。逆操作未完成必须如实保留状态；不能把失败假装成功。最终报告需分别列出原资格的既有成本、本次实际 native patch 次数、编译和功能核验成本。
