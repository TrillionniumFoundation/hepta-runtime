# Midpoint / rank aggregation：一次 24+16 功能资格执行合同

当前准备针对两个新整数 HIA 入口。数学源码来自已保全的 source-only v1，
本版仅将 aggregate 的 foreign-buffer extent 从128改为10400；
cut保持1040。原v1完整保留。extent是三个借用范围分别允许的最大长度，
并非 workspace 大小：aggregate 的input≤10272、output≤10400、workspace=128。
目标生成器、独立参考、数学定义和40例轴不因该修复改变。

## 一、唯一范围与来源

固定24个 midpoint-cut 用例（14正常语义、10明确拒绝）和16个 aggregation 用例
（9正常语义、7明确拒绝），按 case_factory.NAMES 原顺序各运行一次。
“正常语义”包含空区间；空域不构成机器功能失败。拒绝例只给有效独占分配中的
有界长度、头字段、值域或结构不合法输入，不包含故意崩溃、失活指针或故障注入。

一次 text-only source_text 已由独立准备请求计数并保留原命令、意图、终态和全部
99627B HIA文本；它不调用 assemble/verify/emit/reference/target。
功能worker消费该文本，source_text次数为0。生成费用单列，不写作零成本。
最终来源是原 Hepta a2bc7dd6d479ca667098b83bc4c9fcce87e92580 的99文件闭包，
全部2224700B与既有 inverse-add 原协议逐字相同；本轮不是旧FP研究编译器52文件。
原实际compiler implementation SHA固定为446868e3b5becd42493082d5965901f0349d9d34846bbf819ec80e6e80cf5a4d。

一次assemble、三次内部verify、两次emit（包括compile wrapper内独立再发射）、
一次compile wrapper、一个linker版本查询与一个shared link。整个实际ELF完整保留，
三public exports必须恰为 ip_bitlen64、wsp_midpoint_cut26、wsp_rank_aggregate。
仅调用后两个目标；不把内部helper或额外scalar export算作另一个实验入口。
新13个函数、普通 hepta.hia.program.v9 与借用字节ABI分别绑定。

本轮不重跑任何旧36/48/56/9093/18117/real319，不载入实际checkpoint或147状态，
也不做Actor、DP、训练、策略选择、候选选择或真实域扫描。函数资格与将来真实
suffix q范围准入仍分开；不能从 inverse-add 的输入范围推断其实际返回q已满足
新cut的严格 |t|<2^508 域。

## 二、完整字节和参考

每例一个独占readonly input，以及独立output/workspace映射；三个映射互不重叠。
input以mprotect只读，output以A5、workspace以5A初始化，每个映射其他字节都是CC。
从借用body前64字节到整个mapping尾均保留；变长aggregate最大三页输入/三页输出/
一页workspace。一个frame有128B固定头，包含完整长度与页长度，无裸地址。

39例每frame12416B，最大319-state例28800B；每条40-frame stream恰513024B。
完整INPUT、REFERENCE、NATIVE三流共1539072B。每次target返回后先保存全部实际
frame，再判断full-u64返回、high32=0、输出/workspace/readonly/canary全部字节，
保存CALL_RESULTS及durable after事件；不能仅保留成功点。

独立reference.py仍是原7773B/6d8da2f6d0004e1287102d2fb14b6c4b6d200c5b7e8648992a98f05bd4480b90，
不调用生成器helper。cut按Fraction实数中点定义，aggregate按直接区间/集合规则。
40次reference与40次target分别计数。ReferenceMeter只在明确helper入口转发恰一次；
不用全局逐事件profiler。每helper≤4096、合计≤8192，观察到的归一化Fraction
分子/分母及整数≤4096bits。这些观测不声称覆盖Fraction内部未约分临时整数。
实际helper计数、reference CPU/wall和生成器/fixture/编译/目标窗口费用分列。
字面期望另外绑定±0、subnormal、minnormal、二项幂、负H、bias、高位相加、
首次严格收紧witness、局部空、互相冲突和两个反集方向。
40例完整成功时聚合语义共338行，120个mapping全部关闭、40次readonly成功。

## 三、浮点环境与调用窗口

两目标只用整数/布尔/buffer原语，但host与完整MXCSR检查仍具体绑定x86_64 Linux、
little-endian、LP64、32B glibc fenv_t及MXCSR offset28。平台Python/libc/libm/fenv头
与动态依赖按实际来源uid/gid/mode/nlink分别固定，不套用任务文件必须由euid拥有的规则。
任务自身源/结果必须单链接、owned、0600。

宿主边界要求RNE、FTZ/DAZ关闭、全部异常masked。每例有四种有效MXCSR rounding模式轮换，
保持x87原masked/RNE状态；这不是对任意x87控制字的额外资格。所有durable事件、文件
元数据、计时、FFI参数对象构造都在 before/native/after 窗口之外。
窗口内只有已有fegetenv接口、整数记账和一次已构造的FFI调用。
target后完整MXCSR与before相同，最后恢复并核原MXCSR，32B fenv原字全部保留；
不把MXCSR相同说成整个fenv逐字相同。完整计数162 get/80 set。
目标计时包括环境观察与恢复，可能受计时粒度影响；测得0不能称零成本或加速。

## 四、资源与事务边界

固定CPU8、nice15；父与worker各CPU soft30/hard31秒、AS1GiB、CORE0、NOFILE64。
父在metadata preflight前设置自己的CPU限额，fork前hard31允许子继承30/31。
普通监督按跨session PPID闭包和(pid,start_ticks)跟踪；最多同时2个受管进程、
最多3个观察到的身份，对应worker与两个顺序linker子进程。
采样parent+descendant CPU≤30且终态parent实际CPU+wait4 child≤30。
wait4包含reaped compiler children；分阶段局部时间是嵌套费用，不能再相加到总CPU。

worker普通40秒alarm、父45秒child watchdog、最外层55秒timeout。
最终收集包含在实际父wall及外层55秒内；不另声称Python finally具备超时后的硬实时保证。
普通资源越界清理只针对这个新请求独占的子进程与已观测后代，完整动作照录。
本实验不主动制造中断，不涉及旧UNKNOWN、live MCP、安装profile或生产。

子单文件FSIZE4MiB。21个worker文件的固定上限和为7617536B<8MiB；
保留262144B给RESULT与PACK_MANIFEST，正常部分不能消费该保留。
三流原件不依赖压缩率。父FSIZE32MiB，整体实际输出≤32MiB，父元数据写入≤4MiB，
stdout/stderr各≤131072B。输出卷执行前至少64MiB，durable claim卷至少1MiB。
这些是本次独立封套，不降门，也不冒用旧协议的空间余量。

claim/output均create-only；preflight在它们创建前失败时只有原tool终态，不伪造child。
Library原件需从真实返回及archive原字/协议成员/xattrs闭合，不能填写推定成功。
失败保留原始前缀、意图、计数、trace与正常wait4，不重发同key。
只有完整40返回、全部参考/字面/整页/fenv门、输入末次全SHA、169事件、字节独立checker、
正常进程终态和完整收集同时通过才称本固定功能资格通过。
库保存、归档或父元数据失败另记，不将部分raw成功等同整体完成。

## 五、结论边界

本门不证明全输入机器refinement、通用26-limb算法全域正确、全147规划器、
NDU或部署质量，也未安装到live MCP。
aggregate只核声明的winning半线、mask包含、竞争者结构、区间与witness；
真实winning须在后继合同逐字绑定实际row/inverse/cut/H26结果。
原52个几何空族仍由上游来源保留，不以本入口的nonempty-domain合同抹去。
