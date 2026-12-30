# 原生 FP64 批量缩放：源码独审与固定公共资格

## 结论与证据边界

本次未发现新增 buffer 函数的源码级错误；唯一预声明公共矩阵通过。实际运行 67 次 sealed ELF 调用，逐字比较 628,203 个 FP64 输出词；29 次成功、32 次 Core 拒绝、6 次 ABI 拒绝。38 次拒绝的全部 owned 缓冲字节保持不变，67 次调用的源字节和前后 canary 均保持不变。

这是新增批量入口的有限执行资格与手工源码推导，不是全输入机器码证明，不是 compiler lowering refinement，也未改变正式 MCP、生产接口或 checkpoint。没有模型读取、训练、梯度或远端计算；没有重跑既有标量 ABI 矩阵或 checkpoint 桥。

| 工件 | SHA-256 |
|---|---|
| 原始标量源码（保持不变） | `82edaccd1905daa0d8c17b32405377af2b01a5315b327e5efae7730622a411e6` |
| 新 buffer body | `e77548b3285fae145964839103a782cf89af36a5ca2dcd8aec8490545320f28a` |
| combined v9 source | `c56b46de73b2f516befccaab2b3e249cf2ac4ad93ed3b57d808130edd74d9dd6` |
| Core | `d4b2a46f0c248fabb4cf4bff2906d05a716e578dc5a3acb61c94f5463b413cb8` |
| 实际运行 ELF | `e9cd0b073c57d8d5635479d394cc09d83c2836041d39ec7f32664aaf9643915b` |
| 冻结协议 | `ad446a1ac395b759a4c550f988ff829f2aeb4d1730f08be01988b759cab8f84c` |
| 原始结果 | `0b53da12b96c116328931451d305ca50f37f02a796d591534211c302be05af26` |
| 134 条 dispatch / return 记录 | `b6e93fd4aff1392b8e6f600c4b19e7c2cf8aab8ffeafb0b1d535be461758208a` |

这些值分别来自当前文件摘要、`build_v2/build_receipt.json`、`PROTOCOL.declared.public.json`、`qualification_v1/RESULT.json` 与 `SAVED_EVIDENCE_REVIEW.json`。结果文件在冻结源码与工件的 pre/post 摘要一致后才声明通过。

## 新增函数的源码推导

源码首先检查 source 与 destination 的字节长度相同、长度不超过 524,288、长度模 8 为零以及 scale 的标量 admission。scale 的检查使用零权重，因此只拒绝不属于有限 `[0,1]` 的 scale，保留 IEEE `-0`。任一失败直接返回 Core `2`，尚未执行任何 store。

验证遍历以 index=0 开始，每次增加 8。进入 load 前满足 index<length；由于 length 是 8 的倍数且 index 保持为 8 的倍数，有 index≤length−8。完整八字节访问在范围内。index+8≤524,288，`usize` checked add 不溢出。每词调用未改动的 `weight_f64_scale_admit`，遇到任何 NaN 或 infinity 即返回 `2`。只有整个输入验证成功才进入写入阶段。

第二遍具有相同索引不变量，每次读取一个源词，通过已审标量 RNE 函数求积，再写到 destination 对应位置。第一遍和第二遍之间，调用者必须维持源只读、生命周期有效与排他的可变目标；这正是原借用 ABI 的假设。满足这些假设时，已通过的有限词不会在第二遍变为非法词。原标量有限域推导见上级目录 `FINITE_DOMAIN_ALGORITHM_PROOF_ZH.md`，这里没有改变其整数算术、signed zero、subnormal 或 ties-to-even 路径。

当长度为零时，验证循环与写循环均不访问任何字节，合法 scale 返回 `1`。非法 scale 仍返回 `2`。合法输入两遍各恰有 length/8 次词迭代，最多各 65,536 次；这是一条条件式源码终止界，不是原生 ABI 自带的 fuel 限制。

这套“两遍”保证的是预期 validation 拒绝无写入。不能把它扩大为所有异常或机器 trap 都具备事务回滚；通用 borrowed ABI 文档明确不作该承诺。

## 原 ABI 与 build 审查

审查使用 `/workspace/scratch/131612d1dcfb/language` 的 `hepta/hia_native_byte_abi.py`、`hia_agent_runner.py`、`hia_agent_buffers.py`、`hia_native_byte_runner.py` 与 `docs/HIA_DIRECT_BYTE_BOOTSTRAP.md`、`docs/HIA_WORD_MEMORY_V9.md`。

`build.py` 逐字保留原标量函数 body，只替换 v8 header 为 v9 并删除原 explicit scalar exports 后附加新函数。独立资格脚本重新构造此串，与 build_v2 保存的 combined source 逐字比较。删除 exports 是为满足现有 borrowed-byte profile 的禁止扩展显式 scalar contract 规则，不是修改原始标量源码。

新 manifest 仅为 `(("weight_f64_scale_buffer",524288),)`。外部 ABI 参数依次是 source pointer、source length、destination pointer、destination length、scale uint64；返回 uint64 的高 32 位是 ABI status，低 32 位是 Core u32。wrapper 在进入 Core 前检查 extent、非空 null pointer、pointer+length 溢出和至少一方可变的重叠范围。`ABI_EXTENT=1`、`ABI_ALIAS=4`；ABI 错误返回的 Core 低半部为零。

本次只提供自己拥有、存活、尺寸正确的 ctypes allocations。三个别名负例也引用自己的有效 allocation；没有使用伪造、释放后、任意系统或越界指针。空范围允许，两个相邻不重叠范围允许。v9 明确允许非对齐 u64 load/store，字节序显式为 little endian。

实际装载使用原 `_sealed_native_functions` 和 `BUFFER_PROFILE`，检查 sealed inode 的原始字节及实际函数映射身份。结果不是用 Python 参考值填进 target 后伪装为 native。每次 actual target 初始为独立 poison 字节，或者负例中同一 owned allocation 的既有字节；expected bytes 仅保存在独立 Python 对象中用于比较。

本 ELF 的 dynamic export 表仍列出内部 scalar helpers；本资格仅将 buffer 函数放入 frozen invocation signature，不把这些 helper 当作对任意参数安全的独立 API。特别是 normalize helper 的零输入不属于该 buffer 可达的合法调用域。

## 冻结矩阵与实际结果

公共 corpus 从既有公开整数生成器的有效案例取有限权重，按首次出现顺序去重，共 2,132 个词。新任务不重跑该生成器原来标量 ABI 的 4,704 对；它将同一公开权重词用于新增 buffer ABI 的固定九个 scale。

| 类别 | 调用次数 | 实际结果 |
|---|---:|---|
| 完整公共 corpus × 9 scales | 9 | 全部逐字匹配 |
| 65,536 词最大块 × 9 scales | 9 | 全部逐字匹配 |
| corpus 非对齐 source+1 / destination+3 × 9 scales | 9 | 全部逐字匹配 |
| 空范围、相邻 owned 范围 | 2 | Core 1 |
| 8 种正负 infinity/NaN 位模式 × 首/中/尾 | 24 | Core 2；全部 owned 字节不变 |
| 5 个非法 scale | 5 | Core 2；全部 owned 字节不变 |
| 两方向长度不等 | 2 | Core 2；全部 owned 字节不变 |
| 最后多出 7 字节 | 1 | Core 2；全部 owned 字节不变 |
| source / destination / 双方超过 extent | 3 | ABI 1；全部 owned 字节不变 |
| 同范围、向前重叠、向后重叠 | 3 | ABI 4；全部 owned 字节不变 |

九个 scale 是 `+0`、`-0`、`1`、`1/2`、`3/4`、`nextdown(1)`、minsub、3·minsub、2^-53。预期值由既有独立 Python 全整数 oracle 生成；其未使用候选的 32-bit limb 分解、tag 或 sticky 分支。

全部 actual owner bytes 都与预期 owner bytes 比较，因而同时覆盖目标内容、范围外写入和源只读性；前后 32 字节 canary 另行明确记录。保存 29 份实际成功输出文件，包括零长度输出。只读复核再次核对全部 29 文件的长度与 SHA、67 对事件和总词数，没有再调用一次 HIA。

## 资源与时间

运行限制为 512 MiB address space、单 CPU affinity、60 CPU 秒、120 wall 秒，禁止 core dump。原始结果记录 wall 9.109104161994765 秒、CPU 8.311990934999999 秒、峰值 RSS 44,924 KiB。其中 67 次直接原生调用累计 wall 0.31057076401339145 秒，CPU 0.29652961699999913 秒；9 个最大块原生调用累计 wall 0.28533757699187845 秒。其余时间包含参考值生成、装载身份校验、输出比较与工件写入。

这些是一次固定公共资格测量。这里没有同机、同输入、重复交错的标量对照，因此不能把它与之前 ROG checkpoint 桥的时间直接相除来宣称可靠加速比。bulk 的接口收益已经具体实现为一次调用处理最多 65,536 个词；checkpoint 接线与正式 MCP 批量集成仍是独立工作。

## 复现

当前冻结目录不可覆盖。`qualify_bulk.py --freeze` 已完成一次，不应对现有协议重新执行。使用当前已冻结目录，可以指定一个全新的输出目录运行 `python -B qualify_bulk.py --compiler /workspace/scratch/131612d1dcfb/language --output /absolute/new/directory`；它拒绝已存在输出目录，并要求所有 frozen source 和 ELF 摘要保持一致。本任务已完成指定矩阵，不再追加执行。
