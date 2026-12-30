# HIA 稀疏 FP64 替换：固定公共资格结果

2026-12-30，唯一冻结矩阵已执行并通过。实际 ELF 调用 78 次，14 次成功、55 次 Core 拒绝、9 次 ABI 拒绝；64 次拒绝全部 owned bytes 不变。全部 78 次 source、patch、canary 和完整 owner 比较通过，14 份真实输出共 131,174 个 FP64 词逐字匹配独立字节 oracle。

本次使用未修改的 `weight_f64_replace_buffer.hepta` 与 build_v2 ELF；没有运行模型、读取 checkpoint、训练、梯度、远端计算或重新编译。原 build_v1 的 SSA 重名拒绝保留。此前源码审阅与本次有限执行分别记录，不把编译成功视为原生执行成功。

## 执行范围

| 类别 | 次数 | 结果 |
|---|---:|---|
| 合法替换 | 14 | 完整实际输出精确匹配 |
| layout / 长度 / record 数 | 7 | Core 2，所有 owner 不变 |
| source NaN / Inf | 24 | Core 3，8 种位型覆盖首/中/末 |
| index / sorted-unique | 8 | Core 4，包含 UINT64_MAX、高位索引和末记录错误 |
| expected-oldword | 6 | Core 5，包含 signed-zero 位差与首/中/末错误 |
| new NaN / Inf | 10 | Core 6，8 种位型、Inf/NaN 首/中/末 |
| ABI extent | 3 | ABI 1；分别 source、patch、target 超界 |
| ABI mutable alias | 6 | ABI 4；target 与 source/patch 同址、向前、向后重叠 |

合法案例包含：空输入、无 patch 全块复制、首末位置、稀疏洞、整个小块替换、合法 no-op、正负零互换、subnormal、最大正负有限数、65,536 词最大块、最大 1,024 records、三个范围的非对齐访问、相邻 ranges，以及原 ABI 允许的 source/patch 只读同范围。

所有地址均来自本资格进程自己的 live ctypes allocations。非重叠 target 从 `0xd3` poison 字节初始化；重叠负例保留安装只读输入后的真实 owner 初始字节，因此没有把 expected output 预写进实际目标。expected 由独立 Python 字节复制和八字节替换切片构造。每个返回后比较整个 owner，而不仅是被修改的位置；source/patch 只读性及前后 32 B canaries 另行检查。

## 运行与身份

| 项目 | 观测 |
|---|---|
| 限制 | 1 CPU affinity、512 MiB address space、60 CPU s、120 wall s |
| 实际总 wall | 0.5100293169962242 s |
| 实际总 CPU | 0.49340199900000004 s |
| peak RSS | 31,876 KiB |
| 78 次原生调用累计 wall，含 FFI | 0.007907702020020224 s |
| 78 次原生调用累计 CPU | 0.0063014580000001486 s |
| Frozen source SHA-256 | `e4cc1a97b4c320b870660bea401309ac0387ec8f65ddc0ee6d5dd0b904dfe16a` |
| Canonical Core identity | `3c63f279bb4faee40ff08855eef2308b52d81cbf4256712b8ad568c4360ba131` |
| 实际 ELF SHA-256 | `dd7415d1f5df7c5ee75a006f93dc305188997c1f48aab23619c2fae91570ec83` |
| 协议 SHA-256 | `b867e5808637369598a22c723de0ba8d96d8a18052bcc4c8c10c17ad1e9c9dad` |
| 原始结果 SHA-256 | `2be977f43b7959537f38f3c08a35936b65f53616b6add70b38b7acc68a3a8993` |
| 156 条事件 SHA-256 | `8f3d0cc361c4024d7c0bcd134bba549d3fae607fdf8cdfb4bc6b52dad8cacf3b` |

使用原 `_sealed_native_functions` 装载 owner 验证实际 ELF 字节及映射身份。每次调用的 ABI 高 32 位和 Core 低 32 位分别解码。冻结的输入、源码、ELF、loader/ABI 实现和协议在执行前后摘要一致。`SAVED_EVIDENCE_REVIEW.json` 又只读核对了所有 156 条事件及 14 个实际输出文件，没有重跑一次原生调用。

## 能力和限制

入口能在全部预验证通过后复制一个有限 FP64 参数块，再写入 Agent 指定的任意有限 FP64 新位模式；不再限于一维缩放。但它没有选择修改方向，没有验证模型能力、NDU 或财务收益，也没有自动获得生产模型的写入权限。

拒绝无写入保证针对 ABI 和正常 Core 验证拒绝。一般 trap、异步终止及无效/并发变化的借用内存不具有整体 buffer 回滚保证；主机必须只把未发布 candidate 交给此入口，失败时丢弃整候选，最后做全模型 generation 绑定、原子发布和质量回滚。

FP64 有限不自动保证 FP32/FP16/BF16 写回有限或不被舍入。source 全有限的定义也使本入口拒绝含 NaN/Inf 的源块。expected-oldword 比较只能保护对应旧位模式，不能代替全模型版本、normalizer、别名及 optimizer 状态约束。

这是有限实际执行资格与条件式源码推导；`all_input_machine_proof=false`、`lowering_refinement_proven=false`。一次计时不能作为稳定加速比。源码审阅的完整 ABI、边界、浮点、版本和跨块论证位于 `../literature/HIA_SPARSE_REPLACE_REVIEW_ZH.md`。

## 复核入口

冻结协议：`PROTOCOL.declared.public.json`。唯一执行声明与终态：`EXECUTION_REQUEST.declared.public.json`、`EXECUTION_RECEIPT.public.json`。原始结果与事件：`qualification_v1/RESULT.json`、`qualification_v1/observations.ndjson`。14 个 `qualification_v1/*.f64le` 是实际原生输出，不是参考值填充的文件。

脚本 `qualify_replace.py --freeze` 不得覆盖当前协议；已完成的 `qualification_v1` 也不可覆盖。本轮矩阵已经完成，不需追加调用来重做相同验证。任何后续源码、ABI、ELF 或目标范围变化应获得新的冻结身份和独立资格。
