# Q147 F64 原生迁移：独立 ABI v1

状态：SOURCE_ONLY；新的 HIA 编译、ELF 装载、目标调用均为 0。源生成器已经仅输出一次 HIA 文本；这不等于原生资格。旧 F32 profile、旧 Q147 KKT ABI 和旧 MCP 路由均未修改。

## 1. 为什么单独建立 F64 路径

已逐全文核对 runtime 提交 `14e19209c790b68614848742932332f6cce116de` 的六份源：`weight_tensor.rs` 的 unhex 最多 4 字节、cohort 的元素检查最多 8 个 hex 字符、represented_value 只接受 F32/F16/BF16、原生 patch 的符号和范围是 F32、saved-head 输入把 F32 词零扩展至 64 位槽、weight_norm 使用 F32 的 2^-149 格点及 9 个 u64 limb。它们不能被重新命名为实际 F64 候选。

正候选的原始 freeze 源在 private-ci `93f967666d88a4a7193f41f3042d068bb501b3fc`：147 个参数明确经 np.float64，重读时逐 uint64 比较；其完整 gzip 身份为 162027 B / `326b49f09f9703e3d15744550abaa09258159da21b1cbb47934777b201d49588`。本准备尚未载入该私有候选的参数，不将源码审计写成实际字节投射通过。

## 2. 公共约束

平台限定 Linux x86_64、小端、64 位 usize，使用已保全的 fp64_words_research 编译器闭包。只复用已经资格的 `f64.bits.mul.rne`、`f64.bits.add.rne`、整数/边界/缓冲区原语，不改 SSE 编码或编译器。

readbuf/mutbuf 在 C ABI 各展开为 (pointer, uint64 byte_length)。全部缓冲区指针必须有效；输出与任一输入不得重叠。调用者提供独占的不可变输入、输出 canary 和前后全字节读取。native 不进行哈希计算、鉴权、存储发布或模型格式猜测。

trusted_expected_header 是从已认证 owner、冻结协议和已读回工件生成的独立可信参数。native 对完整 header 逐 u64 比较，检查请求与该参数是否一致；把不可信请求复制成 expected 不能构成鉴权。真正的 caller owner 与代际 CAS 仍由既有 owner fence 负责。

所有非零返回都发生在第一次输出写入前；输出必须保持调用前的全部字节。发生执行未知时，保留同 request 的 intent 与日志，只读对账，不重新调用。

## 3. F64 saved-head

符号：

```c
uint32_t hia_saved_head_f64_seq48_v1(
    const void *wire, uint64_t wire_bytes,
    const void *trusted_header, uint64_t trusted_header_bytes,
    void *output, uint64_t output_bytes);
```

输入布局为 256 B header、147 × 8 B F64 原始参数、N × 424 B saved row。1 ≤ N ≤ 2048，完整状态总数 1…13452，global_first + N ≤ total。最大输入 869784 B，最大输出 114736 B。

Header 每个标量为 little-endian u64：

| offset | 含义 |
|---:|---|
| 0 | ASCII HQ64HD01 |
| 8 | version = 1 |
| 16 | 本批 N |
| 24 | row_bytes = 424 |
| 32 | Q parameter count = 147 |
| 40 | element_bytes = 8 |
| 48 | global_first |
| 56 | total_states |
| 64…95 | owner SHA-256 字节 |
| 96…127 | 完整 checkpoint gzip commitment |
| 128…159 | 不变 body / preprocessing / numerical-profile commitment |
| 160…191 | 全 row identity、H、fixed score、mask 数据 manifest commitment |
| 192…223 | problem / evaluation contract commitment |
| 224 | artifact generation |
| 232 | profile version = 1 |
| 240, 248 | 保留值 0 |

参数是三行按 `48 weights + bias` 交错的 147 个 uint64 F64 词。所有参数必须有限且 |w| ≤ 2^500；不存在 F32 cast 或 widen。此界有意限制原生数值合同，不宣称覆盖全部 F64 模型。

每个 row：H[48]、精确 +1 bias 坐标、STOP、Call、Put、legal mask。各占 8 B。H 的绝对值 ≤ 1；STOP 必须是 +0 原词；Call/Put 必须有限，逐原词复制。mask 为非零低 6 位，即 1…63。实际检查点若不满足该明确输入域，应拒绝并单独修订，不作隐式转换。

对 j=0,1,2：

```text
acc := F64 +0
for k = 0..47:
    product := RNE64(load64(w[j,k]) * load64(H[k]))
    acc := RNE64(acc + product)
score[j+1] := RNE64(acc + load64(b[j]))
```

每行每个 Q 为 48 mul + 49 add，共 97 次；无 FMA、无树形 reduction、无 BLAS 位等价主张。四个功能正例合计 6 行、18 个 dot、864 mul + 882 add = 1746 次原语运算。

输出严格复用现有 F64 argmax 的 HFARGM01 wire：48 B header [magic,1,N,6,56,0]，每行 [mask,Q0,Q1,Q2,Q3,Q4,Q5]。本阶段 argmax 调用仍为 0；可复用 wire 不等于已通过实际动作身份验证。

返回码：0 成功；1 schema；2 shape；3 trusted-header binding；4 参数；5 H/bias/fixed score；6 mask。

## 4. F64 typed patch

符号：

```c
uint32_t hia_f64_q147_patch_v1(
    const void *snapshot, uint64_t snapshot_bytes,
    const void *request, uint64_t request_bytes,
    const void *trusted_header, uint64_t trusted_header_bytes,
    void *output, uint64_t output_bytes);
```

snapshot 和 output 均严格 196 × 8 = 1568 B；前 147 词为 Q，后 49 词为固定 Belief。request 为 384 B header + M × 32 B record；1 ≤ M ≤ 147；最大 5088 B。这里的 offset 是完整固定 head capsule 内的 byte offset，绝不是 gzip 内的偏移。

| header offset | 含义 |
|---:|---|
| 0 | ASCII HQ64PT01 |
| 8 | version = 1 |
| 16 | M |
| 24 | record_bytes = 32 |
| 32 | element_bytes = 8 |
| 40 | snapshot_bytes = 1568 |
| 48 | tensor_begin = 0 |
| 56 | editable_words = 147 |
| 64…95 | owner |
| 96…127 | 本次 source 完整 gzip |
| 128…159 | 本次 target 完整 gzip |
| 160…191 | source 196-word head |
| 192…223 | target 196-word head |
| 224…255 | problem |
| 256 | current generation |
| 264 | next generation = current + 1 |
| 272 | direction：0 forward；1 inverse |
| 280 | profile version = 1 |
| 288…319 | caller stable request commitment |
| 320…351 | protocol / implementation closure commitment |
| 352…383 | 首次源 R3 的完整 gzip commitment |

每条 record：[index, offset, before_uint64, after_uint64]。index < 147，offset = 8 × index，严格递增且无重叠；snapshot 的 8 字节必须逐词等于 before；before/after 均满足 |w| ≤ 2^500。generation = 2^64−1 会在加法前拒绝。

完整验证后先复制全部 1568 B，再写 admitted after 原词；Belief 49 词自然保持逐字不变。direction 的合法值由 native 检查；“inverse 必须回到哪一个原件”由完整 source/target/parent 绑定及宿主的已冻结输入验证，而非仅凭方向标志。

返回码：0 成功；1 schema；2 shape；3 binding；4 generation/direction；5 record/offset/order；6 before 不符；7 word bound。

## 5. 新的精确 F64 范数合同

`exact_f64_budget.py` 将每个 finite F64 词精确映射到 2^-1074 格点，计算全部 Q147 的整数平方差和。平方的公共分母是 2^2148。预算是显式非负有理数 numerator/denominator，使用整数交叉乘比较，不用 sqrt、普通浮点差或 F32 的旧 576 位累加器。

即使允许全部 finite F64，单个幅值格点 <2^2098、差 <2^2099，147 项平方和 <2^4206。代码以 4224 位作为保守容量界；输入实际还有 2^500 上限。±0 的距离为 0，但 patch 仍保留二者不同的原词。

这是 R3 源到正 Q147 点的一步范数，不替代原 exact check 中相对于更早 parent 的 radius4 / trust / comparison 证明。实际预算必须来自已经冻结的原 source-to-target 合同；禁止根据新的候选结果临时放宽。

## 6. gzip 原件与事务交接

`artifact_transaction.py` 已实现可调用的投射、检查和 commit-plan 生成：完整 gzip SHA、最多 8 MiB 解压、唯一 JSON key、finite F64 读数、全部非 Q literal 不变、49 Belief 原词不变、精确 Q147 步长、native 的 request/snapshot/trusted-header/output 完整绑定、owner 和 current-generation 比较。

原生输出必须等于已冻结 candidate 的完整 196-word head；之后交给 owner 的 target 是原来就存在的 candidate gzip 原字节。不存在“把 head 写入 gzip 偏移”的操作，也不重新 gzip 压缩后声称恢复原 SHA。

本步骤的“原父工件”明确是正 Q147 编辑的直接源 R3：162023 B / `90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff`。它已经包含 R3 的既有 body/Belief 修改；恢复它不宣称恢复更早训练 parent。

inverse 使用同一 typed 原语、反向 before/after、新 generation 和新 inverse request，且 target 必须逐字等于保全的 R3 gzip。带 mtime 的功能 gzip 原件用于确认整个压缩文件恢复，不只是 JSON 语义恢复。

当前交接 API 返回不可变 CommitPlan；`apply_owner_commit_plan` 仅调用 operator 安装的既有原子 owner capability。**此包没有实现或安装新的 Rust/MCP F64 owner 路由，也没有资格声明文件原子发布或 crash recovery。** owner CAS、quota、journal、不可取消 effect fence 和原子目录/指针发布必须复用既有机制并单独集成验证。功能 mock 只验证未知结果不自动重试。

## 7. 与真实策略收益的连接条件

原13452行/33world的 H 未包含在原 positive forward NPZ（该文件只有 q/actions/belief/logit/mass/bank）。已读原 `run_linf_lp.py` 明确 centers=8202；对应 H、原 grouping、全部成员身份与不变 R3 body 的关系仍待原件追溯。

只能在完整 H/row provenance、原始 mask、同一候选 F64 原词及固定 score 全部绑定后，运行一次有界真实映射验证。若所有原13452状态的动作和 tie 行为与原 accepted candidate 全同，且原 DAG、转移律、payoff、索引均不变，可按已审价值转移定理复用原66次 DP 结果，新增 DP 为 0。safe-set membership 或 LP slack 单独不足以继承原候选的精确收益。

当前本包的 actual-checkpoint/native-action/value-transfer/production admission 全部为 false。
