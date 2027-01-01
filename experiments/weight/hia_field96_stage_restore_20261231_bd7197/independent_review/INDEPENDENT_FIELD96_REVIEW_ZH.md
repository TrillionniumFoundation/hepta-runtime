# Field96 条件字节替换与恢复：独立只读审阅

## 结论和证据范围

已读完整 HIA 源、冻结协议、资格程序和构建报告，并独立核验全部 **230 条原生观测记录、41 组 Core VM 对照**。未发现声明合同内的实质错误。本次独立审阅新增 native、Core VM、模型、训练调用均为 0，没有覆盖或重跑原科学单元。

核验对象是固定 v8 工具链上的隔离、同步、调用者独占缓冲区。两份旧真实 parent 与历史已拒绝字段完成同一 target 的正向 stage 和原字节 restore。**该单元没有操作新 joint-positive 候选、生产模型 owner 或 installed v9；后者原 source 身份仍为 UNKNOWN。**

| 对象 | SHA-256 |
|---|---|
| SOURCE_FREEZE | `4433769c4859915992bfba3438db51f7c6ee35d3434dfcd872e283fb23ac695a` |
| HIA source | `2df1554529f9a2bb3f26fcf4a4f5e3b8be8995e7396fa70e54963cd9aa02493d` |
| 原 RESULT | `f9d8cf7792fc79cd52e766caae22ea30b9011b9b6aac72f793cfe66010c3f885` |
| 原 BUILD | `c30ea86faa4419b733b8018df6a11599c1b1d3c7a00ebcb51597fd4dd8cc0584` |
| 独立审阅 JSON | `05e8df553dfa89340fb6c6f99b04dcaac41903f5cd46e06fb6b9969502953990` |

原资料在 ROG `/home/qian-qi/wsp-bd7197-20261231/field96_stage_restore_v1/`；本审阅在相邻 `field96_independent_review_v1/`。原作业 `1a2cbe3266e-13a23-4032` 与独立只读审阅 `1a2cbee74c5-13a23-41c0` 均已查询到 succeeded、exit 0、durable output、terminal publication confirmed。

## 前置检查与写入顺序

入口为三个 buffer：expected:readbuf、desired:readbuf、target:mutbuf，均须恰为 384 字节。固定 v8 的 mutbuf 可读也可写；readbuf 不可写。本次正 Core 探针接受 mutbuf load，负探针以 E_HIA_TYPE 拒绝 readbuf store。实际 native 内核读取 target 当前字，不是把另一份快照输出当作读取 live target。

源与实际 Core 仅有一个 buffer.store，位于 write_byte；不存在隐藏 call 写路径。长度门失败时不进入 load/store。预检 i=0,4,…,380，四个 load 的最大索引为 383，汇总全部 96 字的 mismatch、desired 非有限、current 非有限状态位。只有完整扫描后 flags=0 才能进入写循环；写索引为 0…383，均落在固定长度内。所有整数偏移与移位在这些界内可表示。

预检比较原始 u32 位模式，所以 +0 和 −0 不相等。有限性只检查 IEEE binary32 exponent 是否为 255，允许 signed-zero、subnormal、normal 边界与有限最大值；Inf 和全部 NaN 符号/quiet 类均拒绝。成功后逐字节复制，不执行浮点 delta 或其相反数。

恢复时 expected 是实际 staged 字段，desired 是保留的 parent 原字节，target 是原来那个隔离分配。独立审阅确认两份真实字段的四步记录共用同一目标对象，stage 后的 bytes/SHA 串接到 restore 前，恢复后全部字节等于 parent。包括 signed-zero 的信息不会被浮点相减丢掉。

## 逐记录复核

独立标准库程序从原归档 NPZ 核验四份输入字段的原始 payload，从 12 批原记录核验字节数和 SHA；依冻结控制定义恢复各例的期望输入，逐例对照实际输出 hex、状态、readonly 源和 canary。没有再次执行 HIA 或模型。

| 检查 | 结果 |
|---|---:|
| 全 96 个 current 字低位不匹配 | 96/96 原 target 未变 |
| 全 96 个 desired 字注入 qNaN | 96/96 原 target 未变 |
| 所有 Core 拒绝（含特殊值、长度和组合错误） | 219/219 原 target 未变 |
| ABI alias/extent 拒绝 | 3/3 全分配未变 |
| 真实字段同 target 的完整恢复 | 2/2 |
| 有限边界 byte fixture 正逆恢复 | 1/1 |
| Core VM 配对记录 | 41/41 与 native 及独立 byte oracle 一致 |

原生共 230 次，227 次进入 Core、3 次由 ABI 拒绝；成功复制共 8 次。Core 状态计数为 0:8、1:9、2:101、4:102、8:6、14:1。原 attempt 日志的 230 个 native 身份和 41 个 VM 身份也与记录一致。

构建的 Core/object/shared artifact 哈希、导入模块源码哈希均已独立核验。构建明确使用 direct x86-64 machine emitter，C driver 仅链接生成的 object，没有 C/LLVM 计算 fallback。BUILD 的“未执行”属于构建时历史阶段，后续 RESULT 才是原生执行证据。

## 必须继续保留的边界

这不是硬件 atomic CAS，也不是并发事务。调用者必须保证真实有效且存活的分配、target 在整个预检到写入期间独占、readonly 输入同时保持稳定、可写区间与只读区间不重叠。数值地址/长度和 ABI alias 检查不能认证任意指针的来源与存活性。

current 非有限是保守拒绝条件。若进程中断导致半写、或其他主体破坏 current，则本组件不提供通用抢救恢复；即使损坏后仍有限，expected 不匹配也会拒绝。精确原字节 restore 的保证仅针对所声明的正常有限、匹配 current 路径。持久 journal、版本锁、owner 采纳和崩溃恢复仍是独立未闭合项。

历史已拒绝字段可以通过这个纯字节 stage，不能解释为质量采用。该原语不检查中心化、354 行、RMS 预算、NDU 或新 seed 质量。有限 native/canary 资格与这里的源级控制流分析，也不构成任意程序、任意 backend 或任意外来指针的普遍安全证明。
