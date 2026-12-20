# B49 完整原生 Belief 链：字节 ABI v1

本版本是离线计算正确性研究接口。固定候选 b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb 已在同平台 2,288 状态保护集中出现 86 处回退，质量门不通过。本接口不发布候选，不创建参数，不转移 NDU 准入。

## 1. 导出与借用

两个导出函数：

- `hia_saved_b49_sigmoid_chain_v1(readbuf input, readbuf expected_header, mutbuf output) -> u32`
- `hia_b49_sigmoid_probe_v1(readbuf input, readbuf expected_header, mutbuf output) -> u32`

底层 SysV x86_64 为三个指针/长度对，共六个标量参数。调用者须提供真实、互不重叠且有效的输入只读缓冲区、完整独立 expected_header 和输出可写缓冲区。内核验证字节长度和内容，不能验证一个伪造原始指针的实际映射，也不承担进程隔离。资格驱动使用独立映射、只读输入、边界 canary 与完整前后字节核验。

输入最长 897,544 B，输出最长 164,864 B；没有外部数学回调、动态权重选择、主机 exp、模型主体或 DP 调用。输入不能携带预计算的终端分数。

## 2. 输入头：256 B

所有整数均为 little-endian u64，只有六个 SHA 字段是按原始 32 B 摘要顺序保存。

| 偏移 | 字段 | head | probe |
|---:|---|---|---|
| 0 | magic，8 B ASCII | HB49CH01 | HB49SG01 |
| 8 | version | 1 | 1 |
| 16 | rows | 1..2288 | 1..64 |
| 24 | row_bytes | 392 | 8 |
| 32 | parameter_count | 49 | 0 |
| 40 | word_slot_bytes | 8 | 8 |
| 48 | total_bound_states | rows..2288 | rows..2288 |
| 56 | reserved | 0 | 0 |
| 64 | candidate_checkpoint_sha256 | 32 B | 32 B |
| 96 | saved_hidden_payload_sha256 | 32 B | 32 B |
| 128 | ordered_state_identity_sha256 | 32 B | 32 B |
| 160 | math_source_profile_sha256 | 32 B | 32 B |
| 192 | source_owner_identity_sha256 | 32 B | 32 B |
| 224 | parameter_payload_sha256 | 32 B | 32 B |

expected_header 必须恰好 256 B，逐 32 个 u64 与 input 头相同。内核不重新计算 body SHA，也不把相等的 owner 字段当作身份认证。完整输入的 SHA、来源、状态顺序与真实 owner 权限由调用层和资格驱动绑定。两个入口对这个职责边界相同。

### head body

先是 49 个 8 B 槽位：每个槽位低 32 bit 是原始 F32 权重字，高 32 bit 必须为零。顺序是 B49 的 48 个权重与最后一个 bias；不接受 NaN/Inf。

随后是 rows 个 49×8 B 的增广隐藏向量。每个 F64 字必须有限且绝对值不超过 1；最后一字必须严格为 +1 的 F64 字 3ff0000000000000。最后一字只用于验证增广合同，bias 采用独立最终加法，不执行额外乘一。

精确输入长度是 256+49×8+rows×49×8。顺序为 48 次分别 RN 的乘法与累加，再加 bias；共有 97 次 add/mul 与 49 次精确 F32 提升。

### probe body

rows 个有限 F64 logit 原字，精确输入长度 256+rows×8。probe 为数学功能验证入口，不是实际 checkpoint body。它与 head 共享全部 clip/sigmoid/双终端原生函数。

## 3. 输出头：128 B

前 64 B 为八个 u64：

1. ASCII HB49OUT1。
2. 版本 1。
3. rows。
4. row_bytes=72。
5. 原 input magic。
6. 原 total_bound_states。
7. reserved=0。
8. reserved=0。

64..95 是原 candidate 摘要；96..127 是原 math_source_profile 摘要。完整输入六项绑定仍保存在输入、驱动记录与证据清单中；不要只凭输出里的两个摘要代替完整绑定。

每行 72 B，依次九个 u64：

1. raw logit F64 bits。
2. clipped logit F64 bits，幅值最多 700，保留符号。
3. range index n，普通 u64，0..1010。
4. reduced argument r，F64 bits。
5. exp(-abs(clipped_logit)) 的原生近似，F64 bits。
6. RN(1+t)，F64 bits。
7. Belief 概率 p，F64 bits。
8. RN(1-RN(2p))，F64 bits。
9. RN(RN(2p)-1)，F64 bits。

双终端分别计算，保留 p=.5 时两个表达式均得到 +0 的实际舍入语义；不通过符号位翻转复制另一个终端。每个 sigmoid 行执行 45 次 add/mul 与至多 53 轮整数商位计算。RN 倒数没有新增 div opcode。

## 4. 返回码与写入顺序

| 返回码 | 含义 |
|---:|---|
| 0 | 完整成功 |
| 1 | magic/version/row/parameter-count/slot/reserved 元数据不匹配 |
| 2 | 缓冲区精确长度或状态计数非法 |
| 3 | expected_header 绑定不相等 |
| 4 | 参数非有限 F32，或 8 B 槽位高 32 bit 非零 |
| 5 | H 不在有限 [-1,1]，或最后增广字不是严格 +1 |
| 6 | probe 有非有限 logit |

所有元数据、全部参数与全部状态的语义验证均在首次输出 store 之前完成。正常语义拒绝必须保持全部输出填充值。首先检查 input 至少 256 B 与 expected_header 恰好 256 B，然后依次检查元数据、计数/精确长度、完整头绑定、参数、全部行。驱动按这个顺序固定拒绝期望；不接受任意非零码作为通过。

底层 checked 整数或 buffer 原语 trap、OS 信号、映射异常与 unknown 不能伪装成正常返回码。驱动保存原始意图、实际输出和终态，不自动重试。输入/输出别名属于调用者合同之外，资格驱动不提供这种别名。

## 5. 数值与准入范围

采用已资格的三个研究原语 add/mul/widen；每个原语内部保存 MXCSR、设为 0x1f80、计算并恢复原字。完整 fenv、x87 和任意平台 libm 的等价性不是由这三个原语自动保证。新有限门会记录实际 MXCSR 前后字节；异常信号终止不视为正常恢复。

源码数学证书给出相对于本内核自身 logit 的理想 clipped sigmoid 的一致绝对误差界；不是与 NumPy exp 的逐位合同。原 NumPy 与 sequential head 的不同求和次序也须另记。完整数学假设、下溢项与误差式见 METHOD_ZH.md。

本 ABI 的功能资格、真实保存 H 的数值回放、目标动作保护和 NDU/生产准入是不同结论。任一语义失败不能被成功的参数事务覆盖。

