# Posterior shadow：事后定义的离线 HIA 组件集成协议

本单元使用两个既定联合 F32 字段，复用已资格 field96 与 Q16 ELF 共享库，host 协调隔离字节 stage、保存行 head 消费、有限 law 比较和原字节 restore。它不是全 HIA owner、atomic/CAS/crash-safe、生产采用或交易 NDU。原 installed UNKNOWN 与旧 StrictReceiptBackend 注册表均不改。

## 数据准入与不可变对象

在 fresh 面板完整结束、独立机械/数值复核完成并由独立审阅确认记录有效之前，不读取或消费 EPISODES。先固定本协议和决策规则，再冻结完整源码、候选、原 native 库/源码/build/资格、fresh 任务协议/源码冻结/原始记录/RESULTS/INDEPENDENT_CHECK/外部独审及完整输出包的 SHA、字节长度和路径。缺项即阻塞；不得用自报 accepted=true 替代证据。独审“记录有效”不等同于所有任务门通过；真实任务或数值资格失败必须保留并使 shadow 拒绝。

HCSN candidate array SHA：3dfc665db84401ec4be1fa951dea92995fb979526baad6a189a269b7d065b4ff；EWMA：8bbe7ec9ea32734e398ac07b72245404aad479d8d9bb73e0c20f7aa3d4da8a2e。原 parent、两个已选 candidate 均为 C-order little-endian 2×48 F32/384B；档案/全部数组及重复 prior 必须逐字节核验。0 新候选、0 调参、0 新 seed、0 核心状态推进、0 梯度/训练。保存行必须完整为六族各 128 个独立镜像 seed 对，共 1536 行，row_id 用 Python int/int64。

## 同一实际 target 与额外消费

每表示建立一个独立 guarded 384B target，parent 初始化仅一次。host 隔离 owner id 包含唯一 run_id/表示，generation 规范字符串按已确认原字节状态 0(parent)→1(staged)→2(restored)推进；它不是 installed code lease 或生产 owner。原字段快照和磁盘输入始终只读。

对每表示依次完成：
1. 从真实 target 的 F32 view 消费全部 1536 保存行，得到 parent 分数。
2. 原生 field96 以完整 expected-parent、desired-candidate、同一 target 同步 stage；核 ABI/Core、384B 结果、全部只读输入与前后 canary。
3. 从原生 stage 后同一真实 target 的 F32 view 消费全部 1536 行。保持原“保存 F64 feature @ promoted-F32 两行，再 row1−row0”合同，禁止合并行或预相减 q 作为实际评分。
4. 无论原门或新 law 好坏，在 finally 中原生 restore 保存 parent 字节，核全部 384B、canary 与 owner 状态；再从同一 target 消费 1536 行，核 parent 分数恢复。

正常完整单元计划 9216 head readouts、18432 输出点积、4 次 field96 native（两 stage+两 restore）。这些是额外缓存 head 消费，不写成 0 模型消费；full Core/model-state forward=0。每次 head 对保存 F64 行重算精确 Fraction 分数与 gamma_99 绝对项界+196×2^-1074；实际 target 分数和原记录分数都须落界，并有相同判决。restore 后还核本机 parent 分数原字节一致。失败保留实际尝试/完成数与逐行证据，不补足计划数。

原生调用要求 caller 串行独占、真实存活分配、输入稳定且 mutable/read-only 不重叠。只保证已知预检拒绝无写；native trap/进程死亡可能无返回或部分写，不能伪报恢复成功。未确认状态保留失败/unknown；任何无法确认的 restore 使本单元失败。原始磁盘 parent 不变、生产采用恒为 0。

## 明确定义的新事后 law

每表示/每族，对 pair j 的两 episode 用上述实际 parent/staged target 分数作 sign>0 判 +1、否则−1；正确次数 c∈{0,1,2}。均匀 128 原子 law：

Y[g,j] = float(c[g,j]/2) − 1.25，范围 [-1.25,-.25]。

另单独定义“六族同 pair-index 配对组合”：

Y[combined,j] = float(sum_g c[g,j]/12) − 1.25。

组合 law 是人工定义的六族同 index 平均，不是随机抽一个场景的 mixture，也不是金融或原 decoder 的 NDU。后者按上述 binary64 运算存储；与数学有理值的舍入差独立记录。每个 parent/candidate law 固定 128 原子、概率 1/128，并记录 raw f64le SHA、行/字段/任务/protocol/source SHA、owner generation。不能复用旧 image/speech law 验证。

对 H/E 各六族+组合共 14 个父子比较，调用已资格原生 ndu128_q16_buffers，输入 2048B、输出 8B。F=mean−0.1*(sqrt(1+population_var)−1)，U 由既有单调映射定义。内核返回 status1/2/0/3=明确改善/下降/不确定/无效；Q16 1282 保守阈值与全部整数计算不改。host 精确 Fraction 与既有 Q16 oracle 仅复核，不能替代 native 调用；原 55/230/289 次旧资格不计新结果。

## 事先固定的 shadow 决策

只有全部原 12 主门通过、全部原数值资格与本次身份/实际 target 消费/包络/恢复检查通过、HCSN 与 EWMA 两个组合 law 各自获得 Q16 明确改善，才记 shadow_pass=true。任何失败整体拒绝；0 不确定不接受。每族方向完整保留，组合平均不能覆盖原 static≥+5pp/dynamic≥−2pp 任一失败。不挑选某表示、不改两候选、不更新阈值。即使 shadow_pass=true，仍恢复 parent，production_adoptions=0；该标签仅为本事后有限组件资格。

## 资源与执行

只在独立 Linux x86-64 小端进程运行，NumPy 精确 2.3.5、单线程/一 CPU，主进程 AS≤512MiB；科学墙钟120秒、预留20秒恢复/封存，外部进程上限180秒，输出包≤32MiB。全部库原字复用，0 新编译、0 VM fallback。执行前校验来源、真实参数类型和 ABI；无匹配库则阻塞，不增权限或替换实现。先由 hia 只读审源码，再由 root 授权一次独立执行身份；无自动重试。完整结果、拒绝和失败都 create-only 保存。
