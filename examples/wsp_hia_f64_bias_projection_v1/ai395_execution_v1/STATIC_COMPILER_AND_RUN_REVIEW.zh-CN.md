# 固定编译器与 F64 三偏置规划器：ai395 执行准备

## 当前结论

这是一份待执行的控制包。它保留先前冻结的 17 个规划器源文件、原 source seal、布局、整数算法和 66 项新内核资格矩阵。未编译新 image，未调用 H、原生核、模型、DP、solver，也没有移动 Git refs。先前 63 次 pseudo 主机检查和 315 项 Fraction 最近点不等式确已完成；本包不重复它们，且不把它们称为新 native 通过。

新编译器来源采用官方公开仓库的精确提交浅 fetch。ROG 原 checkout 的固定路径已从历史实际构建记录恢复，但本包不使用 ROG，也不把该路径称为 ai395 已有副本。新工作树需要真实 detached HEAD=4eb5d1242f49745f5bceb2134e2db5f189952478、原 tree=6f45fc642d03dc3500229b86b32540424cc42929、浅历史计数 1 和完整 3,168 原始 blob 逐字验证。因此无需修改 v1 build.py，也没有伪造 Git 元数据或改造一个 archive 假 checkout。

## 原 source 与实际历史范围

`ORIGINAL_LOCATORS.json` 记录精确旧 ROG compiler/support、实际 HIA domain gate image/BUILD/原任务路径，以及原 WSP18 patch 的身份。旧 gate 的 52 资格和 6 历史事务调用并不为新规划器担保；本包不调用旧 gate 或 patch，也不重编或重跑旧资格。

新头布局依据原 Actor 的 q=[STOP, out0, out1, out2, SUBMIT0, SUBMIT1] 和已实际使用的逐行48w+b物理打包。196词中的48、97、146分别是WAIT、READ、REPAIR偏置；第四行147..195属于Belief。不是从49 stride猜测逻辑动作映射。新核只输出3条前向和3条逆向 WSP18 记录；它不修改实际模型，不承担完整 JSON.gz 回滚。

## 编译器静态兼容性

1. 固定 `generate_hia_selfhost.py` 的 Builder 对整数常量使用u64，对布尔常量使用bool；支持本pseudo的 BitAnd/BitXor、加乘、比较、分支、while和内部call。符号位通过u64掩码处理；这里没有依赖有符号右移或有符号溢出。
2. direct backend 按类型选择 unsigned compare；u64的lt/le/gt/ge分别走 b/be/a/ae。xor/and作为整数位操作发射，不将原始F64词加载为浮点寄存器。因此NaN检查属于 exponent bits 的校验，不受浮点NaN传播或quieting影响。
3. finite() 在所有196词和3个区间端点上拒绝 exponent=0x7ff。有限rank连续域为[0x0010000000000000,0xffefffffffffffff]；−0和+0相邻但分开。clamp保留原word；若区间排除其中一个0，按冻结word序选择另一0。这里只保证固定box内parent距离最小，不宣称整个NDU或全空间最优。
4. 三轮循环的有效计数分别至196、3、3；base最后读偏移1560、request最后读208、output最后写136，各读/写8字节，落在1568/216/144内。request动作/索引/oldword/finite/reversed bounds均在第一个put之前全部检查。
5. imported load/put/finite来自两份原支持源，compile_new会检查完整被调用Core闭包并逆映射保持AST。总Core块数/参数数/操作数仍由实际build中的既有verifier判定；本静审不冒充已经完成assemble或native。
6. borrowed-byte ABI显式接受u32 Core返回及readbuf/mutbuf，2048范围大于全部实际buffer且小于原ABI1MiB上限。所有输入buffer guard在Core之前完成；alias返回值是4<<32，Python读取完整uint64。66固定调用包括63语义案例、2个alias拒绝和1个三指针非对齐成功。
7. Core拒绝状态全部小于2^32；native层不把高32位ABI状态截掉。低32位0xfffffff1..5拒绝均要求输出仍为完整a5，且输入/canary不变。

这只建立源构造可由固定编译器表达的静态依据。新image是否实际构建、资格是否PASS，必须由后续两个独占阶段原始回执给出。

## 三个独立阶段

| 阶段 | H host / 时间 | 内存与CPU | 实际调用上限 |
|---|---|---|---|
| stage | ai395 / 180s | AS2GiB，CPU120s，单CPU0 | 10个Git子进程，1次depth1 fetch，0build/native |
| build | ai395 / 180s | AS1GiB，CPU120s，单CPU0 | 1次shared build，0native |
| qualify | ai395 / 60s | AS512MiB，CPU30s，单CPU0 | 恰66个新image调用；0旧核/model/DP/solver |

stage原始source数据82,785,539B，最大单blob7,203,152B；需要768MiB观察到的初始空闲和256MiB结束空闲，任务实际分配空间上界384MiB。它们是观测门，不能替代文件系统quota。H memory字段与进程RLIMIT分别声明；GOMEMLIMIT只控制可能的既有Git helper软堆，不把它叫AS硬界。

stage成功后root先核权威H终态和RESULTS/COMPLETE，再填下一request的stage SHA。build成功后root再核BUILD_BINDING、BUILD、Core/image和OWNER_RESULT，填qualification的两项实际SHA。请求模板中的future哈希目前未被猜造。stage、build、qualify均有不同stable key和create-only目录，任何UNKNOWN只能观察原job/目录；禁止改变key或自动重试。

每个编译/资格子进程用独立session，owner失败时只处理自己创建的进程组并回收直接child。这里不宣称所有后代必然静止，也不宣称SIGKILL/主机崩溃时持久恢复完备；原H超时为外限，fsync/最终receipt与数值验收时间分开。

## 执行和取证

根节点只需从公开包取三个UNEXECUTED请求。stage只替换40hex publication占位；原stdin为549136B，低于H的1MiB约束。余下两个request除publication外还必须填实际原件SHA；不更改argv或资源值。三个动作不自动链。

预期取回：
- `stage_attempt_v1/{CLAIM,RESULTS,COMPLETE,FAILURE?}.json`及原Git十组intent/stdout/stderr/result。
- `build_attempt_v1/{CLAIM,CHILD_INTENT,CHILD_STARTED,OWNER_RESULT}.json`、两log以及output内BUILD、BUILD_BINDING、Core、image或FAILURE。
- `qualify_attempt_v1` 的owner原件、两log、全部66 CALL intent/result与RESULTS/COMPLETE或FAILURE。

所有计数以实际原件为准。新原生planner通过也不能升级为完整模型质量、fresh holdout、生产采用、全HIA自主规划或全局最优证明。
