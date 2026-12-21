# H26 对保存 all147 投影的独立真实输入门：冻结执行方法

状态：SOURCE_FROZEN_NOT_EXECUTED。原三包已逐字恢复；最终协议与请求绑定下面的唯一预算。本文件不表示已运行。本轮科学键为 wsp601614-hia26-real147-projections-20261221-v1。只允许根节点按最终唯一请求启动。

## 1. 本轮验证对象

既有 all147 的 319 个状态各保存 95 个非空坐标族记录，共 30,305 件。其中 8,901 件为非零 H 的乘积阈值，192 件为偏置阈值，合计 9,093 件要调用已资格的 H26 投影入口。其余 21,212 件是已保存的常量分支。本轮完整核对这些常量记录和来源，不给它们制造 D=0 的投影请求。

本轮只复用已完成 H26 的同一 51,136 B ELF，SHA256 2df0373df30cf3a77daf711ff43aec0b25f4f2445455f8a7a9743a4e1caf613d。目标为 wsp_f32_project26，三个 borrowed byte buffers、六个 u64/指针参数、完整 u64 返回值。两个内部标量 helper 不由宿主额外调用。没有编译、链接、重新发射、旧 56 例重跑或新投影参考求值。

这是研究 profile hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1 的本地隔离验证，不等于当前安装 MCP provider 已开放该入口，也不改变任何 production pointer。

## 2. 先绑定全部原件，再执行固定序列

三件已经独立静审并 Library 保全的接口源保持原字：saved_projection_adapter.py、retained_dataset.py、projection_output_contract.py。它们负责原 20 个保存输入、完整状态页/索引/事件、family 几何与原成功父/子控制原件的检查。原 all147 云 PUT 的 UNKNOWN 不因本地成功而重分类。

在首次装入 ELF 前，一次完整解码 319 状态及 30,305 family 记录，确认固定的 9,093 请求、8,901/192 分组与 21,212 常量分支。此阶段失败即保留失败前缀，不装入 ELF，不把存在的文件当完整结果。真实原件终态与普通本地执行身份来自冻结的 PROCESS/ENTRY/外层工具/collection pins，不伪造云 attestation。

每个 N 沿原 203 字节保存幅值完整补零至 208 字节。normal H 的 D 为 mantissa 左移 raw exponent；subnormal 的 D 为两倍 fraction；bias 的 D 为 2^1075。负 H 的 N 已由原 producer 反号，接收端不再反号。control 的 bit0 是 N 符号，bit1 是 closed，bit2 是 LE。原 F64 signed zero 字和整数零的规范分别处理。此处仅解析已保存整数/IEEE 字，未重新求 inverse-add 或有限 F32 cut。

冻结序列按原 state/family 身份排序；没有根据新结果选择次序、参数或候选。每次调用前保全 durable intent。完整返回值、实际输入/输出/workspace 读回后，先写入原始帧，再验保存 interval、边界 bookkeeping、N/D 位长、输入不变及 canary。首个功能失败终止本次序列，不重放失败或未知调用。

## 3. 完整原始字节和独立只读接收

每次分配三个独立 4,096 B mmap，active offset=32：输入 480 B、输出 64 B、workspace 1,040 B。输入保护为只读，完整前后 canary 必须保持。9,093 次完整路径共 27,279 次 mmap 分配/关闭、9,093 次只读保护。

每个 compact frame 为 1,648 B：64 B 身份/返回 header，480 B 实际输入、64 B 实际输出、1,040 B 实际 workspace。只有实际整页 canary 检查和逐字 roundtrip 成功才能采用 compact 表达；否则至多保留一次完整三页加 header 的 12,352 B failure 原件并停止。未知尾、未完成帧与成功帧分别记录，不能把部分写入算成完成调用。

父进程只读核对全部文件、五页 frame、9,093 个目录条目和 18,189 个完整事件身份。父进程再独立解析原 N/D 字及保存 interval，用于确认原件到 wire 的映射；这新增一遍 319/30,305 保存记录与 8,901/192 denominator 字解码，必须计入父 CPU。父进程不调用 mapper 数学功能、projection oracle、原 inverse 或 ELF。T/U/R 工作区实际字节完整保留；本轮没有另加 bigint 工作区参考。

目录文件 872,992 B。五帧页的固定长度为 3,375,168 B 四页与 1,484,912 B 一页，共 14,985,584 B。完成事件为 3+2*9093=18,189 件，实际 582,080 B，事件文件上限 1 MiB。所有已声明 worker 文件上限之和为 18,885,584 B，低于 24 MiB worker 总上限；每件不超过 4 MiB。父终态三件各预留 262,144 B，两个原 stdout/stderr 各 131,072 B；整体上限 32 MiB。保全不依赖压缩率。

## 4. 正常本地资源合同与失败语义

父/子 CPU soft=45 s、hard=46 s；worker alarm=55 s；父 main 观察墙钟门=60 s；地址空间 1 GiB；单文件 4 MiB。父实际 wait4 子成本与 parent process_time 相加，包含检查和 I/O；父 process_time 从进程启动累计，外层工具保留启动/终态观察。不是另给父进程一份新的科学预算。

监督器仅一次 Popen，worker 不允许派生子进程。继承已审普通 supervisor 的资源异常清理，限当前请求观察到的进程身份；没有故障注入、计划崩溃、进程终止实验或旧 UNKNOWN 的重新进入。收集阶段沿剩余父限额运行；60 s 是完整验收墙钟门，不能把取消/未设置的收集 alarm 称作持续硬墙钟保证。

输出构造、写入、fsync、全字读回任何失败都使完整门失败。已写片段仍保留，metadata poison 禁止同流续写。父接收失败与 worker 数学/功能失败分开。before-call intent 没有相应完整返回原件时只能记未知是否已调用；不由旧 counter 值推出零调用。任何失败/UNKNOWN 不自动更换科学键或重试。

## 5. 可以和不可以得出的结论

只有全部绑定、全部 9,093 原生返回/保存 interval 比较、所有输入/输出/workspace/事件保全、完整父子终态与资源门同时通过，才可称“该固定真实输入集合的 H26 投影输出与保存 all147 producer 一致”。

本门不会重新证明 producer 的 prefix/suffix inverse、常量分支数学或完整 F64 head。不会运行 Actor、DP、BFS、梯度、训练，也不选择部署候选。不能由本门推出完整 147 族已全部原生化、任意输入机器精化证明、NDU 最优或模型收益。原 all147/旧 H26 成本与本轮新成本分开累计；无性能保证，有限旧例的速度不能保证本次一定在限额内完成。计时分辨率为零不表示零成本。

## 6. 物理路径与已保全的恢复边界

新 source、protocol、claim、execution 和 collection 均位于 /workspace/scratch/601614ff46a5/hia_v57_recovery。只有已完整 Library 保全且逐字复核的原 H26/all147/下载 ZIP 恢复缓存迁入 /tmp/wsp601614-hia26-real147-cache-v57；CACHE_RELOCATION_COMPLETE.json 保存 353 件一一对应、41,780,590 B 的源/目标 SHA。最终输入 pins 使用迁移后的真实路径；执行时若缓存不可读或字节不符，预检拒绝，不能自动重建或重算。

上游外层原件确为 90ed58/session7030 到 e6f17b/exit0。新门绑定该原响应、原 36 件完整 physical manifest、23 件/4 页 collection 索引，以及每个实际物理成员的原 SHA。根控曾独立完成全包核验；本轮只重新读原字节，不重新运行其 producer。旧 protocol/envelope、原 source 与原 H26 build/result/launch/completion 同时保留。完成源包将再次保全 Library 后交根控唯一准入。
