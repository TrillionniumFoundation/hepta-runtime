# V2：分开绑定原族报告与几何序列化文件

本修订仅更正 V1 调用者的一项哈希身份类型错配，并使用独立 v2 key、claim、执行目录。原 global_result、GEOMETRY、STATE、9,093 原 H26 输出、ELF、参数域、原生调用次数及资源上限全不变。以下 V1 方法的数值、流式保全和完整计量合同原样适用。

原 `ALL147_INVERSE_RESULT.geometry_sha256` 由已保存 `shared147_inverse.py` 的 `FAMILIES_SHA256` 写出，代表原族报告 `5ee65e47f1c4182ad38052b3bec9ced1601a1e4d0a9cf8aab0ac37b48c0356ce`。`GEOMETRY_DOMAINS.original_family_report_sha256` 绑定同一原报告；整个 GEOMETRY 文件另有原字 SHA `e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be`，其 decoder 返回 `Geometry(expected_sha256)`，STATE header 使用此完整文件身份。V1 错将两者要求相等。V2 显式同时固定两 SHA，保留原 parent、status、false flags，并继续完整字节来源门；没有接受任意摘要或删除该门。

V1 原请求正常 exit 1，原生意图/返回、ELF copy/load、reference 均为 0，buffer 未构造。一次实际 byte-plan 已进入并在该身份门退出；不能把未完成阶段计时的 0 写成零宿主工作。原父 CPU 0.661135229 s、wait4 子 CPU 1.187591 s，合计 1.848726229 s；无 unknown 或 cleanup。原结果、claim、调用器、根工具回执和失败准备包已完整 Library 保留，V2 不覆盖。

新增 V2 仍最多 9,093 cut + 95 aggregate，0 新 H26/reference/inverse/compile/Actor/DP。每次执行上限与原冻结合同相同；最终报告须分列 V1 实际成本和 V2 实际成本，再给累计，不能把一次成功抹去原失败。本准备只做字节/元数据/AST；未经根节点最终准入不执行请求。

---

# 真实 9,093 个 cut 与 95 个区间聚合：保留投影输出的离线组合合同

## 本次唯一工作

本次只准备一个新、独立身份的正常有限执行。新增调用为 9,093 次 `wsp_midpoint_cut26` 和 95 次 `wsp_rank_aggregate`，复用 H40 已通过的同一 71,696 字节 ELF，SHA256 `d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712`。不生成、汇编、校验、发射或链接新内核，不调用导出的 `ip_bitlen64` 作独立实验。

9,093 次 H26 投影已有完整实际输入、输出及工作区。本次每个新 cut 必须先返回与该旧调用**完整 480 字节输入相同**的 wire，才把该条保存的原生 H26 输出送入 aggregate。没有新的 H26 投影、inverse-add、行构造器、参考数值计算、solver、Actor、DP、梯度或候选选择。新资格连接的是“已保存 q/H/prefix → 新 cut → 同输入旧投影输出 → 新 aggregate”；不将它写成一次从模型开始的新全链计算。

## 原始数据与范围

原 all147 producer 固定父 checkpoint 为 `563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86`。319 个同批 H48 状态保存在 10 个完整 STATE 页，每状态 28,416 字节。几何文件原 SHA 为 `e7165d353240dde045c6a2c7b6130fa15029bbab5b336b0b55480fdedb3306be`。147 个独立坐标族中，95 个非空轴恰为 `[0,98)` 去掉 25、29、78；它们覆盖前两行的 47 和 48 个坐标。其余 52 个几何空族保留原 `PRIOR_GEOMETRIC_EMPTY_NO_NEW_INVERSION` 标记，不冒造新的非空 domain。

每个非空族都有完整 319 条记录，共 30,305 条。先行字节普查只读取保留原件，没有导入或调用旧科学 decoder、inverse 或 projection：8,901 条非零隐藏特征乘积 cut、192 条偏置 cut，以及 21,212 条目标动作不合法的恒定分支。没有 zero-H 或 sole-legal 记录。本次实际范围因此不需要新增这些合成分支。

`SAVED_WORD_RANGE_CENSUS.json` 保留逐输入 SHA 和完整成本。其字段中 decoder=0 指没有调用旧模块的 decoder；普查本身确实进行了明确的整数位模式读取和比较，不声称零宿主工作。

| 保存字段 | 最大绝对原始 binary64 word |
|---|---|
| product 的 q | `3fe54b71162c02c3` |
| bias 的 t | `3fe667f5073c42f6` |
| bias 的 prefix48 | `3fe1cd67a11e706f` |
| 本次 product 的 H | `3fef8eb6f9355bc2` |

上述绝对值均小于 1；不把它们转换成宿主 float 来作门判断。实际 N 最大 1,075 位，D 最大 1,076 位；原生 cut 允许的 1,584/1,076 位界有充分余量。9,093 个 q 均非零，其中 3,812 个负，4,557 个闭 midpoint、4,536 个开 midpoint；4,130 个 LE，4,963 个 GE。原件中没有接口范围拒绝。未来请求若原 q 或 bias prefix 不满足严格 `|word| < word(2^508)`、product H 不满足 `0 < |H| ≤ 1`、rank/domain 不完整，或者固定原件/计数不匹配，整个本请求在加载 ELF 前拒绝，不削减记录后继续。

## q 与 N 的来源和等价关系

product 的 q 直接来自每条 256 字节 family 记录的 threshold word，辅助输入 H 直接来自同状态的 H48。这里不重算 suffix 或 prefix inverse。偏置使用原 row threshold t 与原 prefix48；它是实数 midpoint 减 prefix，不能先把差向上舍入成 binary64。

原入口对有限 t 用数值前驱 `prev(t)`；两个零的前驱均为负最小 subnormal。令 `I` 为精确的 2^-1074 整数坐标，`M = I(prev(t))+I(t)`。闭边由原 t 的最低尾数位为偶决定。

* H 正：GE，N=M，D=2I(H)。H 负：LE，N=−M，D=−2I(H)，只反号一次。
* bias：GE，N=M−2I(prefix48)，D=2^1075。

原 cut 已有这些公式的 40 项有限功能资格。本次不再执行其参考；新的完整 544 字节输出与保存数据格式化出的 header 加原 H26 输入逐字相同才通过。完整 1,040 字节工作区都会保留；N/D 两槽也与原 H26 输入逐字比较。M/T/C 三槽无原独立实际参考，因此只保全，不冒称对它们重新做了逐字算术参考。

旧 H26 输入的 26 limb N/D 不经归一化或截断，control 的 bit0 是 N 负号、bit1 是 closed、bit2 是 LE。旧原生输出保存完整 rank 半线边界和 winning interval。两个来源通过 480 字节同一性连接，不用仅比较一个 SHA 或调用者提供的 passed 布尔。

## 聚合接口

每个坐标族一次调用处理 319 状态，同时计算 inner 和 outer 两个允许集合。输入每状态包含 canonical state index、原 legal/inner/outer 三个非空 mask、原固定竞争动作和 target-winning rank interval。

对 9,093 条非恒定记录，winning 只从前述**已实际 cut 验证**的同一旧 H26 输出取得。21,212 条目标动作不合法记录使用保存的 empty winning 和原固定竞争动作；非法目标、完整零 payload 和 masks 均检查。完整 6Q 的构造与固定竞争者身份继承原 producer/既有资格链，本次不重新计算 head 或改换父 checkpoint。

原每状态 inner/outer interval 直接从保留 STATE 记录格式化为期望输出。原全局 lower/upper、首次严格收紧 witness、全部 local-empty 状态和最终 interval 直接来自 `ALL147_INVERSE_RESULT.json`。不调用 Python 的区间交或重新搜索 witness。期望字节组装虽是宿主工作，但不是新的数值参考 oracle。

每次 aggregate 的输入 10,272 字节、输出 10,400 字节、工作区 128 字节全量保留；新完整输出和工作区与上述保存结果序列化逐字相同。局部 empty、交集上下界冲突或原几何空都是有效数学结果，不因 empty 判函数失败，也不把非空判成模型质量通过。

## 原件与实际资格绑定

进入目标前绑定三条已完成链：all147 的完整 20 个角色及原父终态；真实 H26 的原 protocol/RESULT/LAUNCH/COMPLETION/manifest/外部 tool exit0、5 个完整 frame 页和 catalog；H40 的原 protocol/RESULT/LAUNCH/COMPLETION/manifest/外部 tool exit0 与实际 ELF。新读取地址可以是逐字 Library 恢复地址，但尺寸/SHA 必须与旧协议角色完全同一。旧云 PUT 的 UNKNOWN 状态不被本次本地复用改写。H40 的 imports 仍是 `abort, memset`，不是零外部 helper；标准 libc 与 Python/ctypes/libffi 等平台文件独立绑定。

旧 40 项成功与之前 imports/extent 两项失败均保留。本次没有通过重新运行旧门改变其状态。程序、source、数据与平台文件在父/子开始和结束完整回读，标准平台 owner/mode 独立绑定，不强迫它们属于任务 uid。

## 原始证据与资源

每次调用独占三个不重叠 mapping，input 经 mprotect 设为只读。有效区之外必须全为固定 `cc` canary。cut 的真实 input/output/work 共 1,648 字节；aggregate 共 20,800 字节。每次另存 128 字节 header，记录完整 u64 返回、长度、映射长度、状态/坐标。只有全页 canary 检查通过才省略可精确重建的固定外部填充；意外变化保存本次全部原始 mapping 到唯一 28,800 字节 failure slot 并停止，绝不设计或触发故障。

| 保存流 | 确切正常字节上界 |
|---|---:|
| 5 个 cut frame 页，9,093 × 1,776 + 5 × 64 | 16,149,488 |
| 1 个 aggregate frame 页，95 × 20,928 + 64 | 1,988,224 |
| CALLS，含每次 4 份原 fenv、返回和 frame 定位 | 2,352,192 |
| EVENTS，18,381 个固定记录加头 | 588,224 |
| 原 ELF 副本 | 71,696 |

6 个 frame 页总 18,137,712 字节；不用压缩率证明。每文件≤4MiB，metadata/failure/terminal 另有明确 cap，子实际所有输出≤24MiB，父与完整保留≤32MiB。源和 durable claim 在 workspace，新实际输出在 `/tmp` 独立目录；执行前分别要求输出空闲≥64MiB、claim 所在卷≥1MiB，门不降低。

沿原正常监督：每进程 CPU soft30/hard31 秒，父采样和最终 parent+wait4 合计≤30 秒；子 alarm40 秒、父 child-wall45 秒、outer55 秒；AS1GiB、child FSIZE4MiB、parent FSIZE32MiB、NOFILE64、CORE0、单固定 CPU、nice15。归档/只读收集仍消费原父限额；其末尾 wall 是观察值，不宣称独立硬截止。原真实9093耗时不能保证本次必定满足封套，超限保全前缀且不自动重投。

## 计数与数值环境

固定 9,188 target intents/returns：9,093 cut、95 aggregate；ELF load 1；旧投影输出复用 9,093；全 30,305 条局部允许区间、95 对全局结果/witness、52 空族标签。新 projection、inverse、row、参考、compiler、solver/Actor/DP/train 和直接导出 helper 调用均 0。27,564 个 mapping 全关闭、9,188 次 readonly；fegetenv 36,754 次，fesetenv 18,376 次。目标窗口只有预构造参数的实际 FFI 调用与 fenv 读取；文件写入、时钟、参数转换都在窗口外。完整 caller MXCSR 恢复并逐次比较，四份原 fenv 字节留存。当前真实输入按 RNE 调用，旧 40 项的多 rounding-mode 合成资格不重复。

阶段 CPU/wall 分列输入/来源读取、保存字节计划、native 观察窗口、保全/比较；总数由父 wait4 和父 CPU 给出。窗口计时包含 fenv 观测，嵌套计时不可相加成额外总成本；0 分辨率采样不是零成本，不承诺加速比。`memset` 次数 18,376 是完整成功 source path 推得，未直接硬件插桩，不写成实测 helper count。

父进程最后只读全部实际字节与原保存字节，独立核对 9,188 完整返回、所有新输入/输出、全 witness、事件次序和 fenv，不重新运行任何数学 target。异常、意图无返回、写入截断、同步失败和未知终态均原样保留，禁止同身份自动重试。该实验不触碰 live MCP、生产 pointer 或 owner；不选新候选，不宣称 NDU/模型质量、通用机器 refinement 或整个原生规划器完成。
