# 真实 Q147 矩阵上的原生单轮提议

日期：2026-12-20。科学身份：`wsp601614-q147-native-fixed-sweep-20261220-v1`。

## 结果与边界

唯一冻结请求实际退出 0，27 次原生调用全部返回成功，13,459 行全部提交；全部状态、轨迹和精确后验得到保全。后验发现 **29 条收紧线性约束不满足**，原 196 参数 R4 范数门通过，精确 KKT 不成立。本次闭合真实数据进入原生有限规划器并验证唯一末点的执行链，未闭合模型质量、最优投影或生产准入。

29 条负约束属于固定收紧内域，不证明原接受合同无解。唯一末点经 RN32 后的原 46,686 门由独立流程执行，不能由于本次内域失败而换点、增轮、改 margin 或跳过原门。原训练对照的结果也未改变本次矩阵、初值或预算。

## 固定合同

13 件私有输入共 6,757,222 字节：原 R3、保存 H、固定目标、原 directed rhs、共同精确合同、已资格 ELF 和真实 metadata admission。实际共同编译 RESULT 为 `f24225b238e6da3090b650c099c5d6b2f91d7fb76a3fa2fb460403a212d63167`；实际 metadata admission 为 `c9264b00f6d49a2565b0649ec3d5bda21c26754c398b59944d5dd8512b58c984`。

矩阵由 13,165 条固定比较和 294 条真实上下盒界组成。17,116 条常量比较和 16,404 条固定 B trust 门继续通过原共同结果绑定，本次未重算。初始点与目标中心都是原 R3 的绝对 Q147，乘子初始化为正零。本提议器是新的 L2 有限坐标方法，不能声称与原 L∞ LP 目标相同。

执行一整轮：26 块各 512 行，末块 147 行。每块接续前一真实输出的全 x 和全 λ。算术为 `RN64(residual * RN64(1 / computed_q))`，不是一次正确舍入除法；FP 漂移不保证精确 stationarity，因此末点重新用原矩阵与实际乘子作完整整数后验。

原六个 helper 和 ELF 全字未变。worker 只改显式入口计数以及真实 local receipt 绑定，避免全局 profiler 的额外逐事件开销。ELF：75,352 字节，`47f4415cf7a44cf34f2a255f756f1c805c3f281c76178e453983f5ff9d950f28`。没有新构建或旧资格重跑。

## 实际次数

| 项目 | 实际次数 |
|---|---:|
| 共享行原字解码 | 1 |
| 完整 sweep / target | 1 / 27 |
| 行尝试 / 提交 | 13,459 / 13,459 |
| make_input / preflight / parse_output | 各 27 |
| 精确后验 / 完整 196 范数门 | 1 / 1 |
| fegetenv / fesetenv | 81 / 27 |
| 原生输入只读保护 | 54 |
| 新 ELF、模型 body、Actor、argmax、DP、训练 | 0 |
| RN32、权重 checkpoint、MCP 发布 | 0 |

27 次完整 u64 返回均为零，输入只读、canary 和调用方 MXCSR 检查通过。环境只限定已冻结的 Linux x86_64 / little endian / LP64 / glibc fenv 32 字节布局；不提供跨平台保证。父进程和子进程实际均退出 0，完整来源和输入前后未变，没有伪造云 attest。

## 唯一末点及后验

末输出 `native_outputs/26.bin`：129,224 字节，`9860c4605d92e37e019dc6ca9142b685e4e166ac5fb9deca9011852c81ccc822`。绝对 Q147 位于 offset 384，长度 1,176 字节，`0a98bb8a23a8d1f3d81eb65010b087e30a24194ac422d47f9b0c056ab9507f77`，不能再加 q0。全 λ 的 SHA 为 `0e033a0cfbcd15cb5726c78a8fcfce9571c4cf24ab95b15553a17294fc9c8a7a`。

后验扫描全部 13,459 行，33 个乘子非零，29 个负 slack，最小 slack 行索引 9266。全部 slack 以每条 400 字节有符号整数保留，总 5,383,600 字节。精确 gap 恒等式成立；因为末点不可行，可行目标 gap 上界为 null，不能把代数差当成可行最优性保证。原 196 项 R4 门通过，但本次没有 F32 量化或质量准入。

## 保全与实际资源

17 件声明产物共 29,287,019 字节；55 个逻辑对象包括 27 原输入、27 原输出、完整 slack，共 29,003,840 原字，七个分片各不超过 4 MiB。原预算不依赖压缩率。全部 17 文件与 55 重建对象均逐 SHA 读回；末点提取只是复制已有分片，不重新执行内核、参考或舍入。

| 成本口径 | 实际值 |
|---|---:|
| child wait4 user CPU | 7.396556 秒 |
| child wait4 system CPU | 0.422017 秒 |
| child wait4 总 CPU | 7.818573 秒 |
| child wall | 7.858939359 秒 |
| child maxrss | 66,880 KiB |
| parent CPU 增量 | 0.322571871 秒 |
| wrapper wall | 8.073795537 秒 |

worker 的进程 CPU 快照 7.805856638 秒发生在末尾序列化和退出之前，不替代 wait4。父进程未声明外层 wait4 或全 Agent 成本。CPU、内存、单文件和单核预算不变；父 alarm 在 finally 撤销后的保全成本按实计入 wrapper 值，不另称全 closeout 的硬 wall 门。

## 前驱失败不能省略

metadata v1 原请求退出 152，最后为进入 decoder 前的持久 intent，没有完成结果；实际 decoder 状态是未知的 0 至 1，不能记为零。该次完整实际 CPU 不可得，原 claim、事件及只读回执均保留。

独立审阅后的 v2 以显式入口计数替代全局 profiler，原 decoder、24 输入角色、身份及预算不变；唯一续接退出 0，完成一次完整字节解码，进程 CPU 快照 1.442540989 秒、wall 1.358225669 秒。此续接不抹去首次失败，也不能把累计尝试写成一次成功。当前 native 继承该事实。

## 可追溯原件

实际根目录：`/tmp/wsp601614-q147-native-fixed-sweep-20261220-v1`。
最终源码与冻结请求：`/workspace/scratch/601614ff46a5/research_resume21/hia_common/q147_native_sweep_actual_preparation_v1`。

| 原件 | 字节 | SHA256 |
|---|---:|---|
| RESULT | 3064 | ed1f2a24f37f2bcc6581cf2e110d8baf1e34a0ebd3fe612eba7eca2f89731452 |
| POSTCHECK | 8939 | 07d1de550c7677faad6ca80498bf019d96041e1f2c255f716a951ede1934a5be |
| CALL_RESULTS | 59721 | 11ce23cd14d95adca346b4aae37163bc8c7895fa9f1c119dfb430db12de97ff0 |
| PACK_MANIFEST | 13123 | 966154cbd6d5fe4f8dd7e679a6eb356c593ed6104794dc3d21b6793d8bc0ec07 |
| PROCESS_RECEIPT | 2018 | 7f1b863cf524e0a2c99a486c0e537a557c4c87125fb64adefa1666045cb3511b |
| LOCAL_ARTIFACT_MANIFEST | 2579 | 3d1d6772a93e13ee3173d2d3b157873fe40c077257c5bd3eba61741241ef1827 |

独立 root 已逐字核全 17 文件及 55 对象，审阅 1152 字节，SHA `fc957587a352651eb8a8ec2da800e22ba168005f1ba815939be4c8c29aad508f`。Library 完整私包和 Git 正常 CAS 回读另附回执；源码、执行成功与模型质量拒绝保持分开。
