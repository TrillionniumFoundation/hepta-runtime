# 完整有效权重 582 次资格路径独立源码审查

## 结论与绑定

**源码与数学范围审查通过。实际执行资格仍待 Root 新配置、物化回执及运行资源绑定。** 本审查没有调用 H，没有导入 SDK、Torch 或任务模块，没有读取权重数组，没有执行范数、整数参考、VM、编译器或原生入口，也没有修改 Git refs。

审查对象为 TrillionniumFoundation/hepta-runtime 的不可变树 `c4810ab508f753aeb4cdc86e91beb4e8096b18cd`。40 件原字共 692,920 B 已完整读取；其中 SOURCE_FREEZE 绑定的 38 件共 679,464 B 全部逐项长度和 SHA256 一致。冻结本身为 6,726 B，SHA256 `7bc0a745724b7ba64d5d0eeb4950e556eb66c0ba34d02181fb909dc8cf9b3c90`。

正式机器可读结论见 INDEPENDENT_SOURCE_REVIEW.json；源文件与 Git blob 的逐项身份见 SOURCE_READBACK.json。新增九份执行源逐项绑定，继承的 norm90 common、open guard、exact_reference 和两个 Core 声明保持原字。原 r4 实际独审 50,235 B、SHA `076d520882a438b1670326023410cb42a8ac71d32896a77ddb84d6bc92e7dd2f`已读取；这里没有重新取得 ROG 活库或重跑其 90 个夹具。

## 1. 检查对象是三张完整有效权重

| 层 | 完整形状 | F32 词数 | 1024 词页数 |
|---|---|---:|---:|
| scorer.1 | 768×768 | 589824 | 576 |
| scorer.3 | 1×768 | 768 | 1 |
| act_head.2 | 2×256 | 512 | 1 |
| 合计 | 三层完整域 | 591104 | 578 |

FixedPlan 核完整 child 和预先选定 adapter 的原 SHA、safetensors 的实际 A 区间、容器及非 A 字节。总共六个因子，只有 scorer.3.A 可变，其余五个包括 B 均固定。父锚来自原九张 tensor 的十一份原 part；完整 parent、base 和 bias 分别有原字身份。没有把 A 的范数、child 的权重或零填充矩阵当作原父分母。

最小 receiver 不调用 Linear/LoRA/完整模型构造器。它按原 oracle 的冻结行重建规则填入真实原数据，再绑定原 full_effective_weight 和 norm_report 方法。未编辑行采用实际 parent 的对应行，而非虚构内容。此次私有装入的是已保存候选 A，**不是新原生 patch**；此前十事务与本次预算检查属于两个范围。

## 2. 原 CPU 门与捕获确实来自同一次调用

原 norm_report 的每层步骤先取 parent.double()，再消费该层原 full_effective_weight() 返回的 F32 tensor。新观察器检查原函数 code object、receiver、自身父 frame、层顺序、CPU/F32、形状、连续布局与无梯度条件；仅在返回事件复制原字。观察器没有替换返回值，也没有第二次计算有效权重。

因此完成分支的计划是：一次原 norm、三次原 full_effective，而非“另算一份相似图像再比较”。tensor_bytes 的 detach/cpu/contiguous/numpy/tobytes 路径在此固定 CPU/F32/连续、小端环境中导出实际字节；输入 ±0 原字保留。

安装 A 的 try/finally 后核六因子、base/bias、parent、A 地址和方法身份。只有全部恢复检查通过，才形成成功的捕获回执。随后才允许 SDK 构造、六个正常 path artifact 请求及任何原生调用。

异常时 restore_completed 只能说明相应复制步骤已返回，不能单凭该计数证明全部恢复条件；worker 的失败语义已保留这一界限。硬终止或缺少结果不能冒称恢复成功。共享生产模型没有写入口。

若原 CPU 门为 false，源码返回独立的“已完成原门拒绝”：保存捕获和恢复证据，SDK constructor、正式 path capture、精确参考和 HIA native 都为零。该分支 exit 0 不代表候选通过预算。

## 3. 精确整数门保留原门

有限 F32 字的精确值为 I·2^-149。次正规数 I 为带符号 fraction；正规数 I 为带符号 (2^23+fraction)·2^(exponent−1)。指数 255 在 native 前拒绝，±0 数值都映为 0 而原字保留。

因为 |I|<2^277，两个值的差绝对值小于 2^278；N=591104<2^20，所以

- S=Σ(I(E)−I(P))² <2^576；
- D=ΣI(P)² <2^574。

九个 u64 limb 能容纳累加量。原 Python binary64 的两个阈值分别恰为 k/2^60 和 k/2^61，其中 k=5764607523034235。D>0 时精确相对范数门等价于 S·2^(2q)≤D·k²。左侧小于 2^698，右侧小于 2^680，十二个 u64 limb 足够。不能用理想十进制 1/200 或 1/400 偷换原字阈值。

新接受条件是原 CPU bool 与三层、全局四个精确 PASS 的合取。原 CPU 含 F64 减法、平方、reduction、除法及幂运算，边界处不必与精确整数门相同。代码保存这一区别，不用精确结果放宽原门，也不加容差改判。

native page 使用平方交叉项；独立 Python reference 使用精确差平方。每个本次输出必须与参考的全部 160 B 或 384 B 相等，且回读真正保留的 invocation-buffer。此为完整当前捕获域上的有限比对，不是机器码对任意输入的全域 refinement 证明。

## 4. 582 调用及正式权限链

578 个连续、非重叠页面各消费一段 parent/candidate 原字。每层完成后合并该层所有原页输出；全局合并再次消费全部 578 份原页，而非三个层决策。累计为 578 page +3 layer merge +1 global merge，正好 582。

正常完成时应有 578 次 page reference、4 次 merge reference、591104 对词和 1182208 次参考解码，merge 访问 1156 个页记录。每次仅一个 runner case、无 warmup、一次 repetition。readbuf 必须保持完整原字，mutbuf 初始 0xa5；状态返回 0 后还须核 decision 为 PASS 或 FAIL，不能把正常返回等同门通过。

六份新图像首先冻结 SHA 和文件身份，再由原 SDK source.kind=path 捕获。新有限 artifact root 由 Root 单独授权；最大路径文件 8 MiB 和原 symlink 规则不放宽。新 guard 扩展只认证原 capture_path/stable_read 的 code、namespace、精确 flags、真实父 fd、固定 basename 及文件 inode/size/time 身份，未包装或修改 SDK/posix。

保留代码来自已审 r4 store，page/merge 原 ELF 字节、Core、ABI、context 和 runtime/profile 都要匹配。原两 inactive lease 不复用；通过 acquire_slot 新发两份真实 lease，完成后 release_slot 两次。只允许 artifact root digest 改变；其他 compiler/target/backend 等 profile 保持一致。所有 selected_* /有效 HEPTA_HIA_*_MANIFEST 必须实际为空，不通过清空配置绕过权限。

## 5. SQL 保存范围与失败证据

首次范围硬绑定 188416 B、SHA `d1de57ea59e1664ff28fcffe08f8449e2b1c86cf164a9eebbff73cea6a64ea83` 的关闭原库。核无 WAL/SHM，对实际 inode 取得协作排他 flock 后再读 baseline。

比较器完整检查十张应用表的列、主键和所有既有行。contexts、slots、versions、execution_budgets 不增加行；leases 恰增加两个 inactive 行；profiles 恰增加新的有限 artifact-root 项。其余新增记录只允许正常 discovery/input/invocation-buffer 和已完成读/捕获请求等。旧 artifact 的每份字节在使用前后核 SHA。原 store 关闭后完整复制到私有证据目录，而非只保留部分成功摘要。

**“旧逻辑行保持”限定上述十张应用表。** SQLite 内部 sqlite_sequence 未进入 snapshot，costs 自增序列正常推进；数据库物理字节也会增长。这不支持“新旧 SQLite 文件完全相同”的表述。flock 约束遵守同协议的并发任务，不是对任意外部写者的强隔离。

原 invoke_lease 未扣 evaluate 的 execution_budgets；代码正确要求旧两行不变，并为 582 单独计 owner/provider/runner 成本。原库新增后的第二候选必须有新 custody 与独立绑定，不能复用旧 d1de 基线或自动重试。

任何未完成调用或释放错误都保留原 SQL、journal、已观察 lease，标明需 host/cgroup 终态核对；不自动退休 UNKNOWN，不根据零 confirmed 断言零工作。成功门要求两新 lease 全释放、所有原生调用真实终止。失败原始 store 可能尚未完成关闭复制，必须从保留原命名空间只读回收，不把缺包说成完整归档。

## 6. 资源与生命周期

新 owner 是一次性顶层进程，单次 Popen，ALRM/XCPU 在 spawn 与 PID/PGID 登记期间屏蔽；worker 建好处理器后解屏蔽。owner 用 WNOWAIT 保留 leader 身份，最终 killpg 后 direct wait/reap；PDEATHSIG、子进程独立 PGID 与原 runner 的逐次终态检查都有明确边界。

计划 600 秒成功、608 秒清理硬截止、provider 610 秒；worker CPU 550/551 秒和 4 GiB 虚拟地址，owner CPU soft15/hard551 与 256 MiB soft AS。实际任务要求 CPUQuota100% 和 MemoryMax1GiB。每个 retained native invocation 原 10000ms/256MiB 不提高。原 runner 自身有清理分支，整体仍必须受新绝对 owner/provider 截止约束。

**源码中的 required cgroup 字段不是实测值。** 最终 Root/provider 请求与实际观察须绑定 610 秒、100% CPU、1 GiB 和原解释器；当前审查不能签这些已生效。Torch 原范数执行 CPU 原生内核，HIA native=582 只指声明的公开入口，不等于所有机器指令/库调用总数。

输出限制含单件64MiB、全证据128MiB/8192件、关闭 store 副本64MiB、两日志各1MiB、journal32MiB。成功路径在写 manifest 与 terminal 后再做最终只读库存。因此即使先写出 completed 样式的 terminal，最终库存或 fsync 超限仍可能导致真实外部非零；**外部 exit0 必须与结果和回执合看**。源码不保证 582 一定能在预算内跑完。

Pocket 对 owner/worker/common/protocol 的独立有限生命周期审查已读取并原字收录；完整数学、母锚、SQL 与 SDK 审核由本审查补足。

## 7. 下一步允许什么

本结论可供 Root 准备原字 source 物化与最终配置。科学执行仍必须由 Root 单独发放当前 scope 的显式许可，并绑定实际源、环境、候选、SQL 基线和 provider 资源。完成后还需只读 actual 审查，才可报告本次有限结构预算结果。

本审查没有授予新训练、候选搜索、质量接受、NDU 提升、生产采用、全域原生正确性或跨 epoch 缓存复用。原始 SQL、lease、能力 URI 和 journal 留私有；公开部分应使用明确原件与投影身份，不把能力值直接附入仓库。
