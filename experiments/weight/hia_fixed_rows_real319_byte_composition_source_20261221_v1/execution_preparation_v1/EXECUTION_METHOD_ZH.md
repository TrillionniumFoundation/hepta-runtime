# 真实 319 状态：固定行构造与既有原生证据的逐字接合

状态：SOURCE_ONLY / EXECUTION_PREPARATION。唯一新科学请求尚未派发。此前的 36、48、18,117、9,093 门不重跑。以本目录 PROTOCOL_FROZEN.json 和 REQUEST_FROZEN.json 原字为准，必须在根节点审阅后由根节点唯一派发。

## 一、此次新增的计算

只加载已经取得 36 项有限资格的 fixed_rows.so 一次，只调用 hia_fixed_q147_rows_v1 一次。新输入 N=319；每状态含原 H48、固定 STOP/Call/Put 三字与完整合法 mask。共同 Q147 从 563a 父的原 F32 储存字用纯整数位移精确升格，保留正负零。目标完成每状态三行各 48 次 RN64 乘法、49 次按原顺序的加法，再从完整 6Q/mask 得到首合法竞争者和 tie-aware 阈值。因此新目标算术固定为 45,936 次乘法、46,893 次加法。

本次没有新编译、没有生成器调用、没有数值参考调用，也不重新执行旧 inverse-add/H26。原生行构造实际输出须先完整等于已保存 STATE 页中缓存的序列化输出，才能进入后续接合。这个保存值比较不冒称新独立算术参考。

原始 STATE 的固定竞争者在目标动作非法时仍存在；只有阈值为空。已纯源码核对 shared147_inverse.py 的 _fixed_winner / row_records 与 HIA fixed_row_competitor，二者语义一致；不为此重算数据。

## 二、实际模型、数据与原算法来源

原共同父完整 gzip SHA256 为 563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86。H48 原件 SHA256 为 9ddbf252b21a1d1268279c99503bfc33693d146a2885f702a83f73f9a30dd556；world 原件为 f9f118b5931dd7f1e57854c8b02893d08b9fe9657cd6a95c60bc84fc6b67206f。

Q1、Q2、Q3 来自原 all147 producer 对上述 563a Q147 与同一保存 H48 做的 software RN64 计算。STOP、Call、Put 则是 e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4 原 Actor 同次 FORWARD50 的槽 0、4、5。不能把完整 6Q 都称作 e6 的 BLAS 输出，也不能用 e6 的 Q1..3 替代共同父分数。

全部原 59 输入 3,645,400B 保持完整身份；新的 binder 不调用硬编码旧 key 的原 reader，不伪造旧 key。它绑定原 all147 本地 RESULT/PROCESS/ENTRY/ADMISSION/协议及软件数值 profile；分别绑定旧 18,117、9,093 和 36 门的真实终态、结果、协议、数据及完整原输出。没有 cloud attestation 替换为本地成功的假定。

原 e6 Actor H48 来源只按原资格记录：同一次 tanh 返回对象、没有额外 body/forward，FE_TONEAREST 已绑定，原 global_DAZ_FTZ_qualification=false 明确保留。原 software RN64 由整数算法给出，不依赖调用者 BLAS/fenv。新的 HIA 机器调用使用独立硬件 fenv 门。原非 Q 一致性是 typed fields 与实际 number lexemes 的比较；没有声称整个 JSON 拼写同字。

## 三、位级接口与边界

既有 ELF 38,432B，SHA256 02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739。本次只解析并调用一个目标符号，六个 u64/pointer 参数，完整 u64 返回；其高 32 位必须为零。

输入 wire=134,136B，独立 trusted header=256B，输出 body=832,016B。三个 mmap 是独立不重叠的存储，前两者整页只读；每个完整保存 frame=974,912B，包括 64B 帧头、135,168/4,096/835,584B 三段整页。记录 input、expected、actual 三个全帧；输入与全部 padding/canary 也逐字比较。Q/fixed 绝对值严格小于 2^500，H 绝对值不大于 1，STOP 为原正零；所有输入有限。原有限域给出的无溢出界继续适用，未扩大已有 ELF 数学范围。

五个 header commitment 依次是完整 563a 模型、H48、world、实际 all147 RESULT、当前新协议 SHA256。索引 first=0、total=319、generation=0。最后一个 header 承诺仅绑定当前完整协议；外部真实来源仍由 binder 和不可变全输入门落实。

## 四、与旧原生输出的连接

在新行输出完整通过后，按原状态/行/族顺序读取 18,117 份既有 inverse-add 记录。每一份新 128B 接合记录绑定原完整 1,024B 原生记录 SHA、STATE SHA、轴及 t/c/返回 q。bias→suffix47、products47..1→suffix 前驱、prefix cuts 的顺序不变，17,925 个后继 t 必须等于此前实际返回 q。此次只连接原件，不运行旧 inverse 或参考。

随后读取 9,093 份既有 H26 1,648B 全帧。每份保存 128B 接合记录，绑定原 family 和整帧 SHA、原轴/control/区间。N 由已资格 STATE 的 203B 原整数幅值补 5 个零字节，不重新计算 midpoint。8,901 个非零 H 的 D 只做精确储存字编码；192 个 bias 的 D=2^1075。negative H 的原 N 已作方向变换，不能再反号；control bit0 是整数负号、bit1 是 closed、bit2 是 LE。所有原 workspace 保留原 SHA；本次不声称对 9,093 个 workspace 又做独立数学参考。

新原生行输出与原 inverse/H26 的相同输入逐字成立，是此次要核验的有限组合事实。midpoint→N、族的完整逻辑与全局区间聚合仍是宿主组件；这不是新的端到端全原生 planner，也不包含 body、Actor、DP、训练、质量/NDU/生产准入。

## 五、fenv 与实际调用窗口

平台固定 Linux x86_64、little endian、LP64；Python、glibc、libm、fenv.h 和 timeout 原字均单独绑定，平台 uid/gid 不冒充任务文件 owner。预检在数值 world JSON 读取前读取并验证 RNE、渐进下溢、全部异常 mask；JSON 数字使用字面字符串/整数读取，无机器浮点数值解释。

使用此前 36 项资格修正后的窄窗口：文件写入、事件、stat、所有时钟和 FFI 参数构造全部位于前后 MXCSR 观测之外。窗口仅含整数计数与一条已构造 FFI 调用。原 MXCSR 完整保存与恢复；before/after 必须全字相等，configured 值为 0x1f80。完整 32B fenv 被保留，但不声称整个 32B 逐字相等。

固定成功调用账本：1 libc handle、1 ELF load、1 target；6 fegetenv、2 fesetenv；3 独立 mmap、2 mprotect、3 close。复用 helper 中的原宽上限未改变，但本入口没有循环调用这些 getter/setter，源码路径成功恰为 6/2。任何失败只保留当次实际前缀，不重放。

## 六、输入、输出、内存和时间封套

全部 138 个去重物理输入 63,409,007B。任务文件要求同 owner、0600、单 link、不允许符号链接；平台文件使用其实际独立元数据和 SHA256。输入在 parent/worker 开始、结束与收集时复核。这里只做 hash 和来源读取，没有新矩阵编译或旧数学调用。

全部无损原始主体固定如下：

| 对象 | 件数 | 完整字节 |
| --- | ---: | ---: |
| 三映射 input/expected/actual frame | 3 | 2,924,736 |
| 18,117 条接合记录及头 | 1 | 2,319,040 |
| 9,093 条接合记录及头 | 1 | 1,163,968 |
| 合计 | 5 | 6,407,744 |

worker 共 19 个固定文件，逐文件上限之和 7,097,440B，全部单件小于 4MiB。worker 总上限 8MiB；RESULT/PACK 预留 131,072B。父控制流上限 2MiB、单 stdout/stderr 各 1MiB；整个实际输出上限 16MiB，收集前给最终父结果预留 2MiB。无压缩率假定，父不在执行中创建大归档。

CPU：parent 和 child 均 soft45/hard46 秒；采样 parent+child≤45，最终 parent自CPU+wait4CPU≤45 才通过。AS 每进程 1GiB，不声称 aggregate cgroup。child FSIZE 4MiB、parent32MiB、core0；CPU8、nice15。worker 普通 55s alarm、parent60s watchdog、外层 timeout70s。after-only 收集计入实际父 CPU 和观察 wall，但不冒称独立 60s 收集 hardwall。开始要求 output 空间至少64MiB、持久 claim 至少1MiB；不降低这些门。

仅正常资源监督；没有故意崩溃、故障注入或额外 getter 探针。所有历史失败和原 UNKNOWN 身份原样保持。

## 七、失败、终态及独立字节验收

parent 先验原 protocol/request/全部输入/Library 完整保全；然后 create-only durable claim，才 fork 唯一 child。没有 claim 也不自动授权重发；preflight 失败可只存在正常工具终态。child 若在 target 前失败，记录具体阶段和实际 counters；有 durable intent 无 return 时不把未知调用数写成零。

实际三个完整帧在接受之前保留。目标功能失败则不连接后续旧记录；成功后 join 失败保留目标成功和已写证据，整个请求仍失败。目标返回、fenv 恢复、写入/同步失败、内容或资源门不通过均终止原次，不自动重试。

成功要求：一次返回且 full u64=0；整页相同；MXCSR 相同/恢复；新行输出832,016B完全匹配保存缓存；全部18,117/9,093旧原件连接；12固定事件、一个CALL记录；全部19文件及两级manifest完备；完整原输入末尾同字；父真实wait4/终态/预算全部合格。after-only checker 不 import 数值 decoder/reference；只核原帧、对象hash和已记录的字连接。

计时分别保留输入SHA、历史绑定、STATE解码/序列化、目标观测窗口、历史接合、末次SHA以及worker/parent/wait4总账。目标时间包括窗口两端 fenv 相关操作，不写纯指令加速比；计时零只表示分辨率不足。

## 八、准备与持久保全状态

本目录 freeze_preparation.py 只执行过元数据/AST 冻结，不导入上述科学模块、不调用 decode/reference/ELF，也不创建科学 child。协议的 metadata_preparation_only 字段描述冻结阶段，不改变将来 request 的一次目标计算范围。

已发布 canonical source-only commit 为 cf40494efd6afd8e014f277f4c64d153e5f9c872，回读回执 commit 为 f15f0f239b281be59411fbc541f85771dda32e5f。旧 workspace draft 与 Git canonical 文本字节不同但均保留；canonical 以公布的 SHA 为准，不称旧 draft 原字复原。更早的 workspace ENOSPC 写 receipt 失败保留；三个实际归档从 Library 正常恢复并全字核，不重跑其科学过程。

最终 PREPARATION_LIBRARY_RETENTION.json 必须从真实 Library 成功响应和实际本地 xattrs 归一化生成，包含 status/current_version_number/protocol_sha256/library_file_id/returned_metadata_and_xattrs_verified；它在协议冻结后写入，不偷偷修改 138 个已绑定输入或 request。

