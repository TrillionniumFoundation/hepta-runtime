# Hepta 原生 HIA 共同风险安全动作过滤：完成报告

## 结论与交付范围

**原生过滤器已完成一次实际编译、装载和 40 次固定 ABI 调用，原作业 durable exit 0。** 八组真实输入各含 76,984 条状态记录，共 615,872 条；七个既有候选的原生输出与先前封存的 1,239 个分世界过滤动作文件逐字一致，E6 对照的 177 个文件也一致。32 个固定边界夹具中，4 个成功、28 个按预定状态码拒绝；28 个拒绝调用均未改变整个输出映射页。此次没有新增模型前向、优化、价值 DP 或 PMF 计算。[结果摘要](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651/experiments/weight/hia_joint_safe_filter_20261221_0b80/RESULT_SUMMARY.json)

这项结果落实了一个具体执行环节：将外层已经计算并核验的共同风险安全动作集合，转换为真实机器代码执行的保留／退回父动作规则。安全集合的数学来源、数据身份及科学质量验收仍属于外层合同。这里没有重新证明模型收益，也没有自动采纳任何权重候选。

完整证据位于 `TrillionniumFoundation/hepta-runtime` 的独立目录 `experiments/weight/hia_joint_safe_filter_20261221_0b80`，不可变证据提交为 **`b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651`**。42 个文件共 2,565,686 字节已通过 Git 完整读回、SHA 核对与提交树路径绑定；从 Git 读回分片重新组装的两个原始 ZIP 也通过完整 SHA 和 CRC。九次证据提交各新增 5–495 行，均使用非强制 expected-head CAS，保留并发 main。

文件名中的 `20261221` 是本轮研究系列标识。原生作业实际启动于 **2026 年 12 月 22 日 06:25:46.961，美国东部时间**（11:25:46.961 UTC），不将文件名日期当作执行时间。

## 1. 固定输入、语义和实现

输入来自已封存的 development177 状态轴。每条记录只有四个无符号字节：旧候选动作、父动作、六动作合法位集、共同风险安全位集。外层准备程序将原世界顺序、状态范围、动作文件和风险门来源 SHA 一并冻结；原生程序不负责重新取得这些证据，也没有增加新的模型输入。

令合法动作集合为 L、安全集合为 S、父动作为 a0、旧候选动作为 a。内核要求 S 为 L 的子集，a 属于 L，且 a0 属于 S；通过后返回 a（若 a 属于 S），否则返回 a0。两种分支都落在 S 中。这个集合关系只说明对给定位集的过滤正确性；位集是否确实对应指定模型、环境、费用和风险目标，需要外层证据成立。

实现采用两遍扫描。第一遍检查整个输入及全部记录，返回首个错误的位置与类型；所有检查通过之后，第二遍才写输出头与动作。输出包括状态数、保留数、退回数、改变数、首次退回索引与完成标志。常规参数拒绝没有部分写入；进程被强杀、原生异常或主机失联不属于这一原子性声明。

| ABI 项目 | 固定合同 |
|---|---|
| 程序与符号 | `hepta.hia.program.v9`；`hia_joint_safe_filter_v1` |
| 原生调用 | SysV AMD64 `(read_ptr, u64, write_ptr, u64) -> u32`；另记录完整 64 位返回寄存器并检查高 32 位为零 |
| 输入头 | 64 字节；`HWSPSAF1`、版本、N、expected N、记录宽度 4、头宽度 64、两个零保留域 |
| 输入范围 | `1 <= N <= 131072`，N 等于 expected N；输入恰为 `64 + 4N` 字节 |
| 输出范围 | 恰为 `64 + N` 字节；头标识 `HWSPSAO1` |
| 记录合法性 | 动作 0–5，legal 在 1–63，safe 不超过 63 且为 legal 子集；旧动作合法，父动作合法且安全 |
| 拒绝结果 | 头部／范围错误 1–3；逐行错误为 `16*(i+1)+4..9`；同一行与跨行优先级固定 |
| 指针前提 | **读、写映射必须不重叠**，覆盖声明长度，并在调用期间保持存活 |

调用器分配两个独立 mmap，检查完整地址区间不重叠，将整个输入映射设为只读，输出映射仅由本调用持有。真实数据窗口位于映射页的 **+32 字节**，其余哨兵区域也完整保存、核对。本次通过不等于原始指针任意重叠时仍安全，也不等于 HIA 自行证明指针来源。[调用器](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651/experiments/weight/hia_joint_safe_filter_20261221_0b80/source/qualification/native_filter.py)；[HIA 源码](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651/experiments/weight/hia_joint_safe_filter_20261221_0b80/hia/joint_safe_filter.hia)。

## 2. 八组真实状态表结果

每行覆盖同一组 177 世界、76,984 状态。退回数也是改变动作数；首次索引为拼接状态轴的零基索引。

| 已封存策略 | 保留旧动作 | 退回父动作／改变动作 | 首次退回 |
|---|---:|---:|---:|
| direct_q147 | 69,513 | 7,471 | 41 |
| direct_belief49 | 74,607 | 2,377 | 400 |
| direct_joint196 | 69,179 | 7,805 | 41 |
| pgd20 | 69,591 | 7,393 | 41 |
| pgd100 | 69,094 | 7,890 | 41 |
| pgd500 | 69,179 | 7,805 | 41 |
| pgd2000 | 69,179 | 7,805 | 41 |
| E6_BASELINE | 76,984 | 0 | 无 |

独立保存字节审计将七组原生动作按原世界边界分片，核验全部 **1,239 个原过滤输出 SHA**；另核 177 个 E6 对照、1,416 个旧动作输入片段、1,416 个父动作输入片段。全部匹配。这只读取已经产生的文件和原生返回字节，没有再次执行过滤参考、模型或价值评估。[分世界核验](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651/experiments/weight/hia_joint_safe_filter_20261221_0b80/verification/ORIGINAL_GOLD_AXIS_AUDIT.json)

32 个合成夹具覆盖六动作全部保留、全部退回、混合退回、最大 131,072 条记录，以及错误头、长度、计数、保留域、位集、动作范围、合法性、父动作安全性和首次错误顺序。全部 40 次调用的返回码、完整输入前后页、完整输出预期页和哨兵与冻结结果一致。**40 次调用是 8 次批量真实字节轴加 32 个边界夹具，不是 40 次新策略回报分布实验。**

## 3. 原生身份和完成条件

唯一执行 key 为 `wsp0b80-hia-joint-safe-filter-native-reviewed-once-v1`，H 作业 **`1a29d801651-d253-9cdf`**。原 H 终态 succeeded、exit 0，未超时、未取消；729 字节 stdout、空 stderr 均完整同步，终态出版确认成功。原请求、原状态及原日志逐字保存在回执 ZIP。

| 固定对象 | 字节数 | SHA256 |
|---|---:|---|
| 冻结原生协议 | 36,776 | `72a24ad645a8e293e2509902be39e37d11eab776813f7605c94f60877f801405` |
| 生成 HIA 源 | 10,792 | `04ebf06296c30eb70daf68cf7472e898a63142db0ae4a70c6d829e1a71f37132` |
| 实际 `filter.so` | 26,016 | `ea2f1a034ebe583e33f29ddef53a52b45b8e614cde678bd9f7ad9b88e92de58c` |
| 原生 RESULT | 25,800 | `fe6f5935fbb40ce1cc23290068164e03c7353d4038fffbfc848a9af69f22201a` |
| 输出 manifest | 46,116 | `a74311a64ba2ede90ce0109fb854d1601cbe17739c5f842559ccd1244f8600d5` |
| 终末资源记录 | 820 | `a9538691003a6f4f833d57149e1ee8dc02c3d37352861c390bec555ce7a70fea` |

完整包保存 52 个编译器源文件、固定 GNU ld、Core、对象、ELF 和构建记录。编译器实现身份为 `1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275`。主流程显式 assemble／emit／compile 各一次；内部实际入口是 assemble 1、verify 3、emit 2、compile 1。两个 ld 子进程分别用于版本读取和链接。

这是经明确研究操作权限装载的 **v9 借用缓冲区内核**。原 BUILD 的 `backend_refinement=false`、`native_emitted_not_executed` 等构建时字段保持原字；后续装载、执行证据单列。没有把构建状态回填成形式证明，也没有声称 live v8 已导出相同缓冲区接口。

## 4. 成本与资源口径

终末 stdout 在全部原始工件 fsync 后报告以下用量；随后执行 stdout flush 和最终预算检查，原 H durable exit 0 才满足完成条件。更早的 `TERMINAL_RESOURCE_CHECK.json` 有自己的时间快照，两者均原字保留。

| 项目 | 实际值与口径 |
|---|---|
| 原生事件自身 CPU | **0.262275 秒** |
| 已回收子进程 CPU | **0.026595 秒** |
| 合计 CPU | **0.288870 秒** |
| 脚本 wall | **0.981340456 秒**；不是含调度、运输的端到端时长 |
| 自身峰值 RSS | 29,920 KiB |
| 子进程峰值 RSS | 29,152 KiB；`RUSAGE_CHILDREN` 累计峰值，非每个阶段独立峰值 |
| 原生调用 | 40 次意图、40 次返回；1 次用户 ELF 装载 |
| 映射管理 | 80 次创建、80 次关闭；40 次输入只读保护 |
| harness 读取计量 | 29,651,543 字节；不含编译器内部重哈希、系统动态加载器 I/O |
| `native_once` 输出 | 305 件，**9,065,635 字节**，含 manifest 和终末记录 |
| 外层一次性 claim | 另计 **226 字节**，不含在上一行或 `io.written` 内 |
| 新模型／优化／价值 DP／PMF | 全部 0 |

固定资源为单核、512 MiB、每进程 CPU soft 50／hard 55 秒，Python wall 60 秒、H wall 75 秒、链接 wall 20 秒。**累计 CPU 不超过 50 秒是完成验收门，不是父子合计的硬限额。** 16 MiB 写前预算覆盖 `native_once` 与链接器预留；外层 claim 单列。64 MiB 是 harness 显式读取帽，不代表全进程所有系统读取。Python 路径、版本、主机 ABI 和 linker 有固定证据；没有声称整个解释器及系统共享库均逐字冻结。[原执行审阅](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651/experiments/weight/hia_joint_safe_filter_20261221_0b80/review/NATIVE_EXECUTION_REVIEW_ZH.md)

输入准备是另一个已完成事件：40 次独立参考、1 次 HIA 文本生成，CPU 1.965724 秒、wall 2.346133500 秒，0 原生／编译器／模型调用。原包导出只做复制、哈希和 ZIP，CPU 0.302105 秒、wall 0.422726947 秒。后续本地及 ROOT 保存字节审计成本单列，没有混入原生内核时间，也没有据此推导未测吞吐或模型训练加速比。

## 5. 完整回收和失败保留

原始 ZIP 有 **462 个成员**；manifest 中 461 个载荷全部 SHA 匹配，所有 ZIP CRC 通过。包内有 305 个原生工件、87 个准备工件、52 文件编译器闭包以及冻结协议、源码和 claim。总解压量 15,693,400 字节，原 ZIP 1,757,515 字节。

ROOT 独立核验 143 项冻结源码／输入 pin、40 组整页和真实 +32 数据窗口、28 个拒绝不写、8 个独立实际动作文件。首次 ROOT 检查器误将正文放在页偏移 0，并误假设合成成功案例也有单独动作文件，在 case 0 报 AssertionError。检查器错误及修正说明原样保留；修正后只重读已有字节，**原生作业仍是同一次成功事件，没有重跑**。[ROOT 完整审阅](https://github.com/TrillionniumFoundation/hepta-runtime/blob/b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651/experiments/weight/hia_joint_safe_filter_20261221_0b80/verification/ROOT_FULL_ARCHIVE_READBACK.json)

还保留了一次本地 ENOSPC：当时只是在保存导出请求时写满本地盘，尚未派发 H 导出作业。改用自有缓存目录后，唯一导出作业 `1a29d84aefc-d253-9d57` 完成。原失败与实际导出回执均在第二个 ZIP，没有用后来的成功抹去失败。

## 6. 证据恢复

| 归档 | 字节数 | SHA256 |
|---|---:|---|
| `Hepta_HIA_Joint_Safe_Filter_Full_Evidence_20261221_0b80.private.zip` | 1,757,515 | `80809bea4b554e28adb051a4f23aa0e75e3c67cb6e454bd5ce23a49df93ff8aa` |
| `Hepta_HIA_Joint_Safe_Filter_Original_Receipts_20261221_0b80.private.zip` | 52,557 | `72e89d9b8962b2eef62a61bd8a0be97ae42ccb00f2a239065e8b1aa199e5ba3f` |

原字 ZIP 分片及各片 SHA 位于 [archives](https://github.com/TrillionniumFoundation/hepta-runtime/tree/b4c1fe33e72a7de54f74fb77f37e6cc0cb0ec651/experiments/weight/hia_joint_safe_filter_20261221_0b80/archives)。`reconstruct_archives.py` 只解码、核 SHA／CRC 并输出两个固定 ZIP，不导入模型、参考或原生模块。源码中的原执行路径及 key 是历史记录，不能直接作为新科学运行的权限。

本地完整原件在 `/dev/shm/wsp0b80-recoverable-cache-v1/safe_filter_delivery/`；ROG 原件在 `/home/REDACTED_OPERATOR/wsp0b80-hia-joint-safe-filter-v1/`。缓存不是唯一持久副本：Git 分片已完整读回并实际重建，远端原始输出也保留。

## 7. 对 WSP 子系统的贡献与剩余边界

此前 READ49 F64 桥已将 HIA 输出作为正式 MCP replacement 唯一来源，核 49 个修改字、147 个保护字，并经原生逆编辑及官方 restore 恢复整个父工件。其独立记录见 [提交 `0f869f1bcc5103cd7c19354d99666addb5e6a5e7`](https://github.com/TrillionniumFoundation/hepta-runtime/tree/0f869f1bcc5103cd7c19354d99666addb5e6a5e7/experiments/weight/read49_f64_x230_hia_bridge_20261221_0b80/completion_v1)。本次新增策略输出端的安全过滤内核；两项事件使用不同输入与权限，不能合并计数为一个全 HIA 事务。

已验证的分工是：外层取得并核验模型、世界、父策略和风险门身份；HIA 内核检查位集和动作并执行保持／退回；精确参数 CAS／restore 由正式 Rust MCP 管理；调度、授权、证据绑定及质量判定仍有 Python／host 逻辑。过滤器不推导概率分布、不计算 CVaR、不从权重自动识别语义电路，也不证明任意宿主或 backend 的等价性。

live v8 缓冲区导出、生产路由或新的权重采纳，仍需分别补齐 ABI、调用权限与科学验收。七臂收益和风险结论继续以原封存的独立评估为准；本次字节等价不产生新的质量提升，不解除未知成本或尚未通过的模型准入条件。
