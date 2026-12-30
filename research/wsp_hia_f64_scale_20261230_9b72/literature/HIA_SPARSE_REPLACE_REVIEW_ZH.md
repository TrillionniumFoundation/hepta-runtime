# HIA 任意有限 FP64 稀疏替换入口：独立源码评审

日期：2026-12-30。评审对象是 `native_patch/weight_f64_replace_buffer.hepta` 和 `build_v2`，不是新写一个替代实现。源码评审阶段未调用编译器、原生函数、模型或训练。随后获得根代理授权，实施并完成一次 78 例公共原生资格；实际结果见文末和 `native_patch/QUALIFICATION_RESULTS_ZH.md`。

## 结论

当前源码在下述明确前提下没有发现算法级阻断问题：三个借用范围真实有效、source 与 patch 在整个同步调用中不可变、destination 与两个输入不重叠、字节长度及数据通过完整预验证。成功结果是原块逐字节复制后，在指定唯一索引写入任意有限 FP64 新位模式；该入口确实超出原 scale 的参数族。

必须保留两个边界。第一，**ABI 拒绝或正常返回的 Core 预验证拒绝保证所有 caller-owned 字节不变；异步终止、机器故障或违反借用前提不具有同一保证**。原 borrowed-byte ABI 明确不提供一般事务回滚。destination 应当是尚未发布的候选缓冲区；任何非成功结果都由主机丢弃整个候选。第二，源码要求全 source 有限，因此它不接受含 NaN/Inf 的源块，即使某条补丁准备修复那个位置。这是当前有界接口的定义，不应宣传成 NaN 参数修复入口。

## 审阅身份和来源

| 对象 | 身份 |
|---|---|
| 当前 HIA 源码 | 10,038 B，SHA-256 `e4cc1a97b4c320b870660bea401309ac0387ec8f65ddc0ee6d5dd0b904dfe16a` |
| build.py | SHA-256 `fb4764f1bde427b2f18d7fe572ebc01b3dbc1d99349d912074d79fe3b989800c` |
| canonical Core identity | `3c63f279bb4faee40ff08855eef2308b52d81cbf4256712b8ad568c4360ba131` |
| pretty-printed core.json 文件 SHA-256 | `4a2618d5a546ab6a13b66adae6c2cb570420626949fa167628712144cf08bf24` |
| ELF object | 8,352 B，SHA-256 `05c4de688d4fc9639a91669e696b5252b66b51112ef534cc1d19e8fb3e08f7df` |
| 未执行 shared ELF | 17,832 B，SHA-256 `dd7415d1f5df7c5ee75a006f93dc305188997c1f48aab23619c2fae91570ec83` |
| build receipt 文件 SHA-256 | `d7565dfa13c0f1b36719656046dacfdaddd3dc6fd37c5bb42fd33e4317641441` |

审阅的实际 ABI 一手代码为 `/workspace/scratch/131612d1dcfb/language/hepta/hia_native_byte_abi.py`（SHA-256 `65393efd9d0fee950b45e06976f07c917e77843ad6ba151e39f20c763e54be39`），以及同树 `docs/HIA_DIRECT_BYTE_BOOTSTRAP.md`、`docs/HIA_WORD_MEMORY_V9.md`、`hepta/hia_agent_buffers.py`。沿用当前 direct Linux x86-64 borrowed-byte profile；不能由此推定别的架构或未启用的 MCP profile 已获得资格。

build_v1 因全函数 SSA 名称重复而在静态阶段拒绝，native/model 调用均为零；该失败未覆盖。`HIA_SPARSE_REPLACE_RENAME_AUDIT.json` 通过仅剥去当前非 entry block 的局部变量前缀，恢复了 build_v1 保存的每个原始字节，确认 v2 差异是所声明的 alpha-renaming。这并不使旧源码变成合法 Core，也不是机器码等价证明。

## ABI 和记录格式

Core 函数为 `source:readbuf, patch:readbuf, destination:mutbuf -> u32`。按照现有 wrapper，外部函数有六个依次展开的参数：source pointer、source byte length、patch pointer、patch byte length、destination pointer、destination byte length。三个长度均为 unsigned 64-bit；恰好六个参数仍必须遵守现有 wrapper，不能重新猜测 ctypes 签名。

外部返回是 **uint64**，高 32 位为 ABI status，低 32 位为完整 Core u32。应先检查 ABI 为零，再解释 Core。Core `4` 是索引或顺序错误；ABI `4` 是借用范围重叠，二者不得混为一谈。

每个 patch record 是连续 24 B little-endian：`index_u64`、`expected_word_u64`、`new_f64_bits_u64`。index 是元素索引，不是字节偏移；所有记录严格递增。不要通过 JavaScript Number 或 JSON 浮点数传送任意 64-bit 位模式；用规范字节快照、hex 或服务器明确支持的精确整数编码。此布局的版本必须在主机 plan manifest 中显式冻结，不能只凭总长度猜版本。

wrapper 的统一 extent 为 524,288 B，因此 patch 超过 24,576 B 但不超过 wrapper extent 时，应由 Core layout 检查拒绝；超过 wrapper extent 才是 ABI extent 拒绝。原 ABI 允许只读范围相互重叠，禁止 destination 与任一非空输入重叠；相邻范围及空范围允许。若主机额外要求三个独立 allocation，应在其接口声明，而不是错误地声称底层 wrapper 会拒绝两个 readbuf 重叠。

## 源码逐阶段推导

1. **layout**：要求 source 与 destination 等长，长度至多 524,288 且是 8 的倍数；patch 长度至多 24,576 且是 24 的倍数。所有除数为非零常量。故最多 65,536 个源词、1,024 个 patch records。目标长度无需另写一个上界：等长与源上界已推出它。
2. **source**：以 8 B 步长扫描完整源块。循环中 `index < length` 且两者是 8 的倍数，推出 `index <= length - 8`，完整 load 合法。指数位掩码为 `0x7ff0000000000000`；等于掩码的正负 Inf、quiet/signaling NaN 和所有 NaN payload 都拒绝，其余全部有限位模式接受。
3. **patch 索引**：record offset 以 24 B 步长遍历。首记录通过单独 first 条件允许 index=0；以后必须大于 previous，拒绝重复和降序。先验证 `index < source_word_count`，才转换为 usize 并乘 8，因此包括 `UINT64_MAX`、高位值在内的非法索引不会先溢出或访问源。
4. **expected old word**：比较源位置的完整 u64，不能按浮点相等替代。源中的 `+0` 与 patch expected `-0` 因而不匹配。所有 old checks 都针对冻结 source；当前实现不允许顺序依赖于“上一条补丁的新值”。
5. **new word**：同样用指数位拒绝非有限值。record 起点最多 24,552，加 16 后最多 24,568，完整八字节 load 不超过 24,576。next 不超过 patch 长度。所有 expected/new/ordering 验证完成后才有路径进入 copy。
6. **copy + apply**：先原样复制全部 source，再按已验证的 records 写 new bits。两个输入在整个调用中保持只读，且 destination 与它们 disjoint，因此第二次读取索引及新值与验证阶段相同。copy 的 word offset 最大 524,280；patch 的目标 offset 也不超过该值；后续 checked add/mul 在这些已建立的界内不溢出。

源码只有 `copy_word` 与 `apply_word` 含 store；所有 `reject_*` 块都只可能在首次 store 前到达。写入阶段没有普通业务拒绝分支。源/patch 稳定和 pointer 生命周期是必需前提，不能用“已有 expected-oldword 检查”代替并发排他。

有限源词数记为 n，record 数为 m。四个主循环合计至多 `2n + 2m <= 133120` 个主体迭代；无动态 payload 分配。条件式源码终止界不等于 wrapper 自带 CPU/fuel 限制，资格仍应在 disposable child 中限制 CPU、wall 和 address space。

## 返回码和错误优先级

| Core code | 含义 |
|---:|---|
| 1 | 完整复制与所有替换成功 |
| 2 | layout/长度/数量限制不满足 |
| 3 | 任一 source word 非有限 |
| 4 | patch index 越界、重复或降序 |
| 5 | expected-oldword 与冻结 source 不相等 |
| 6 | new word 非有限 |

Core 先 layout，再完整 source，随后按记录顺序执行 index → expected → new。因此同一输入若含多个错误，不宜用抽象“任意一个拒绝码”掩盖差异。资格负例应主要只放一个错误；若专测优先级，明确预期最早被发现的错误。ABI 的范围与 alias 拒绝在进入 Core 之前。

## 浮点与模型版本陷阱

该函数完全按整数位模式读取、验证和替换，不执行浮点加减乘除，所以不会在这个入口里引入舍入、FTZ/DAZ、NaN canonicalization 或 `delta` 相减回滚误差。`+0`、`-0`、正负 subnormal、正负最大有限数都应保持原始 bits。允许记录 new==old；这属于合法 no-op record，不能把 record 数当作实际 changed weight 数。

该保证仅适用于 **FP64 序列**。若宿主把真实 FP32/BF16/FP16 参数先编码成 FP64，必须把转换、目标 dtype、舍入和最终写回作为独立契约：有限 FP64 可以在窄类型中变成 Inf，也可能被舍入成旧值。全模型 generation 应绑定原始 dtype bytes；candidate 质量验证应针对最后实际写回并重新加载的模型。finite 输入之差也可能溢出，例如最大正负有限数互换；宿主的 edit norm/gain 检查须稳定计算或显式拒绝非有限统计量。

expected-oldword 只能发现本块已选位置的旧值变化，不能发现其他权重、normalizer、alias、结构或优化器状态改变；它不是模型 generation 的替代。主机 plan 至少绑定完整基准模型身份、generation/epoch、张量名与 dtype/shape/布局、block offset、alias map、patch 格式及 payload 摘要、评价数据与目标版本。不存在“未改位置的字节恰好相同，所以旧评估仍有效”的推论。

## 跨块事务必须由主机完成

任意一个块调用成功不会构成全模型提交。主机应从一个不可变基准构造独立 candidate，所有块均验证、替换、摘要核对且独立加载通过后，才对完整 generation 做 compare-and-swap 发布。任何中间块失败、超时或证据缺失，整个 candidate 丢弃；不得逐块改当前训练模型后再希望最后一个块不会失败。

提交应拒绝 stale generation，保留旧 generation 给已在运行的 reader lease 使用。质量回滚恢复保留的完整模型版本，并检验当前 generation/epoch，不能仅反减 delta。若继续训练，optimizer moments 和训练迭代号还需要明确处理。回滚模型版本不能逆转已发生的交易动作或外部 I/O。

还需区分 HIA 执行工件的 generation 与神经网络 checkpoint 的 generation。前者绑定函数/程序、机器码与调用槽；除非明确把完整模型参数 manifest 和状态一起纳入，其 CAS 不能替代后者。计划和提交回执应同时记录两种身份，禁止用“编辑 kernel 版本没变”推出“被编辑模型没变”。

训练中的 live tensor 也不能直接当作不可变 source：HIA 类型系统无法阻止另一个框架线程通过隐藏别名写同一内存。主机必须提供与训练写者隔离的 immutable snapshot 或排他锁覆盖整个同步调用，保留已核验的参数 alias 关系。仅在前后算两次摘要不能排除中间 A→B→A 的变化，也不能保证采到的中间张量来自同一次训练迭代。

此入口只负责执行经校验的参数替换；电路定位、候选规划、局部解析目标、保留能力和独立 NDU 验证仍在上层。Core 1 不能被称为“语义修复成功”。

## 建议的固定公共资格矩阵

初始 70 例设计在执行前扩展了 source 非有限值的中间位置，最终冻结于 `native_patch/PROTOCOL.declared.public.json`，共 78 个确定性案例：14 成功、55 Core 拒绝、9 ABI 拒绝。所有 input/expected owner 摘要、源码/ELF/原 ABI owner 摘要已冻结，随后只运行一次。

| 类别 | 数量 | 检查目的 |
|---|---:|---|
| 成功 | 14 | 空输入、无 patch 复制、首末位置、稀疏洞、全小块替换、no-op、signed zero、极值、最大块/1024记录、三范围非对齐、相邻范围、read/read alias |
| layout | 7 | 目标长短不等、源余字节、1/23/25 B patch 尾、1025 records |
| source nonfinite | 24 | 8 种正负 Inf/NaN 位模式 × 首/中/末位置，patch 为空 |
| index/order | 8 | 空源非空 patch、index=n、UINT64_MAX、高位索引、两种重复、降序、末记录越界 |
| expected mismatch | 6 | 首/中/末、两个零的符号、非有限 expected 对有限实际源 |
| new nonfinite | 10 | 覆盖全部 8 种非有限位模式，Inf 和 NaN 均覆盖首/中/末记录 |
| ABI extent | 3 | source / patch / destination 单独超 wrapper extent |
| mutable alias | 6 | destination 与 source / patch 的同址、向前、向后重叠 |

每次实际 destination 用独立 poison 初始化，expected 输出只在 oracle 对象中保存。每次都比较所有 owned allocation 的完整字节、source/patch 未改变及 canaries；拒绝尤其要检查有效 patch 前缀之后的坏末记录没有留下部分 copy 或写入。成功输出按独立字节切片规范构造，不用候选指令逻辑计算 expected。

全部地址来自自己的 live ctypes allocations；alias 负例也只在合法 owned allocation 内构造视图，不用伪造地址或访问越界内存。新增资格不需要重新证明原 wrapper 的所有 NULL/address-wrap 路径，但也不能冒称这些未执行路径已经由本矩阵覆盖。拟定预算可沿用 1 CPU、512 MiB AS、60 CPU s、120 wall s；实际输入/输出快照大小另行冻结。MCP 路径应重新核对其单 artifact 和 aggregate workload 限制，不能把本地 ABI 资格自动当作 MCP 集成资格。

预期资格层次为：源码推导、当前编译 admission、这个固定公共矩阵的 finite native evidence。循环 buffer 程序的全输入 machine refinement 若正式 profile 不支持，应如实保留 unsupported；不能把 78 个案例或一次 build 当作全域证明。

## 授权后的实际资格结果

唯一运行成功，78 次 dispatch/return、14 份实际输出共 131,174 词逐字匹配；55 Core 与 9 ABI 拒绝均全 owner bytes 不变。全部 source/patch/canary 检查通过。总 wall 0.510029 s、CPU 0.493402 s、peak RSS 31,876 KiB；原生调用累计 wall 0.007908 s。未改源码、ELF、原 ABI 或已有 scale；0 模型、0 梯度、0 编译、0 远端。这个阶段是有限实际执行资格，原先的源码条件和事务边界保持不变。
