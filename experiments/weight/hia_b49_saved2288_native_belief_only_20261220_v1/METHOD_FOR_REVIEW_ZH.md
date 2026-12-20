# 固定 BP4 / B49 的真实 2288 行原生 Belief-only 迁移合同

状态：源码及输入冻结准备；本合同不构成 native 执行准入。实际执行前须保全完整准备包并取得 root 对完整 worker、监督器、请求和 pins 的审阅。

## 1. 研究问题与固定边界

固定候选为原 b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb；原 BP4 为 1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134。原同平台 PAIRED2288 的完整结果是 BP4 2267/2288，候选2186/2288，5修复、86回退，SAME50子集46→50。该候选质量已被拒绝；上一 owner 续验已经用完整保存动作触发原生 inverse，恢复全部 BP4 文件字节。

本门研究计算迁移：对这两个固定模型的原 B49 参数和原2288 H，实际运行已资格的原生 B49→clip→sigmoid→两个terminal，并使用已有原生 first-legal argmax。两臂的非B分数 Q0..3 逐字从原 NumPy Q6 保存结果复制。因此名称明确为 Belief-only replacement；没有原生 Q147 计算，没有重新计算 body、X85、tanh、递归 posterior、mass、law 或 DP。

这里的 score Belief 是最后一层第四个输出，经 sigmoid 产生终端分数。它不能被等同于解析模型内部的 posterior 或 recursive mass 状态。固定 H 与保存 Q0..3 会保留原表示缺陷；本门不会把这种保留称为修复了整个状态表示或 NDU 控制。

## 2. 完整来源与顺序

H 使用本轮 PAIRED2288 实际输出 CURRENT_H48.f64le，878592B，SHA09503668f821fa85c051c132f5f508fdaf5c999c57f40fedc3c0e1d39f634c0f。它与此前当前H逐字相同，但仍绑定这次 paired 执行的结果、原协议、原 worker、profile 与 root 保存结果复核。它不是 R3/13452 输入，也不是旧 LP 的 design H。

保留原199502B ROW_IDENTITIES，前1387 design161四字段，后901fresh128六字段；后者的 policy/world 域沿用已修正 schema。严格保持原2288行序、完整mask、标签、保存actions/matches、保存OUT4/P/Q6，不做新的状态选择。原50位置直接从已钉定 paired 协议读取，数量与唯一性均为50，并含2131；没有另写可能漏项的独立列表。

safetensors严格解析原四张F32张量及完整不重叠数据范围。B49只有 w2 第四行48字和 b2 第四字；没有候选转换、舍入、参数重新选择。两个完整模型除这49字允许位置外全部相等。只用字节拼接给每个H48追加严格+1 F64字，并将原F32参数零扩到49个8B槽位，生成两个独立固定head wire。准备阶段这些字节操作不运行head或参考求值。

每个head header有六个完整SHA：模型、增广H49、完整有序身份、已资格数学profile、来源绑定对象、参数body。expected_header另提供独立只读256B缓冲区。来源owner字段用于可追溯绑定，不被当作真实MCP权限认证；本门owner/MCP调用为0。

## 3. 四次实际目标调用

已资格B49 head入口容纳2288行，原argmax实际源码容纳4096行；此前13452实验以2048拆批是受旧Q-head限制。本门两臂各一整批，不把旧批次限制误加到argmax。

| 顺序 | 目标 | 行数 | 输入 | 输出 |
|---|---|---:|---:|---:|
| 1 | BP4完整原生B49链 | 2288 | 897544B + 独立header256B | 164864B |
| 2 | BP4 Belief-only argmax | 2288 | 128176B | 2288B |
| 3 | b980完整原生B49链 | 2288 | 897544B + 独立header256B | 164864B |
| 4 | b980 Belief-only argmax | 2288 | 128176B | 2288B |

只加载原两个ELF：完整链50912B/ef57f123f94f2190f8715d7bb6b0266acb856e30a1c7d436c2d9aaaed3c02761，argmax26152B/d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24。两个完整镜像在执行前后核SHA，复用原资格和完整符号清单。链ELF有三个public exports，但只调用head；probe和scalar reciprocal外部调用均为0。argmax仅一个public export。

调用层按六或四个SysV指针/长度实参提供独立映射，并保存完整u64返回（高32 borrowed ABI、低32 Core）；只接受整字0。只读输入通过mprotect实施，不只依靠事后相等。共10匿名映射、6次mprotect、4次目标调用、12次fegetenv、4次fesetenv。每调用保存完整输入摘要、输出、canary、原MXCSR与恢复后字。完整32B fenv保留供调查，但准入只要求MXCSR相等；没有新的hostile-environment用例。

argmax输入逐行使用原合法mask、原Q0..3原字和本次native独立生成的两个terminal字。它按最小合法index处理数值相等，+0与-0视为相等。保存整个新Q6与argmax wire，核18304个原非B分数原字与9152个新terminal字来源，原terminal不作为新结果复制。

## 4. 两层有限数值验证

第一层复用已审 fp_word_oracle.head_row48：以任意精度整数独立实现IEEE RNE add/mul/widen，对本次两个真实head的全部4576行各做一次reference，要求native raw-logit字与其完全相同，包括signed zero/下溢语义。它不是 NumPy GEMV 的模拟，不产生新的权重或状态。精确保存全部4576个reference logit字。

源码固定head表达式为48次分别RN乘法与累加，最后独立加bias，共97个add/mul、49次精确F32提升。原METHOD已经证明有限F32与|H|<=1域无F64溢出，并给出 gamma97*S+97*eta/(1-97u) 理想dot误差界。这里引用该已审证明，不重推常量、不再执行同一dot误差界研究。实际字相等仍由本次4576个整数reference完成。

第二层复用 independent_sigmoid_interval.py，对每臂每行实际native logit原字做一次独立数学包围，共4576次。该reference不采用target的ln2 reduction或degree16多项式：先以 a/2048 的交错级数degree32/33给exp上下界，再在192位定点上做11次向外舍入平方，得到exp(-a)区间，再按单调变换得到p与两个terminal区间。

每行分别验证：

- native p 对 sigmoid(clip(native_z)) 的最大端点距离严格小于2^-47；
- native minus terminal 对 1-2*sigmoid(clip(native_z)) 的最大端点距离严格小于2^-46；
- native plus terminal 对 2*sigmoid(clip(native_z))-1 的最大端点距离严格小于2^-46。

三个测试各自完整执行，不能由p界省略terminal末次RN。共13728次精确有理误差上界比较。保存每行exp包围两个192位格点为两个u256字，总292864B；连同native z/p/terminal完整原字，可独立复核全部区间比较。每行一字节flags记录head bit相等、三个误差界、trace域，完整通过字为31。保存全部失败flags与首32位置；完整native输出与reference数据足以定位所有失败，不只留摘要。

原NumPy的z/p/双terminal单列实测字异和精确dyadic绝对差，各4576行四对数值，共18304对。没有为NumPy exp假设未经证实的全域ulp界。理论关系中的E_numpy若未独立证明，不能把理想sigmoid包围自动称为NumPy等价证明。动作全同是后续实际核验结果，不从“误差小”推定。

## 5. 行为及质量拒绝

每臂实际native argmax输出与原完整保存actions逐行比较，合计4576个相等判断。另各与原标签比较，合计4576个新action-label整数比较；保存完整新match字与完整actions。没有主机argmax，也没有通过参考选择一个更好的动作。

用实际新动作和match字计算完整、design/fresh和原SAME50子集计数。原固定期待仍为2267→2186、5/86、91动作变化。功能迁移通过要求：

1. 所有实际native调用、只读/canary/MXCSR与输入闭包通过；
2. 全部整数head reference和独立sigmoid/terminal界通过；
3. 两臂全部保存动作及match字同一；
4. 完整原质量统计同一，坏候选仍被原保护规则拒绝。

若出现有限数值或动作差异，它是完成的观察：只继续原先冻结的另一臂，不改候选、重排状态或重跑。内核非零返回、内存保护失败、异常信号等立即停止原次。任何结果都保留原PAIRED2288的86回退事实；若迁移不一致，本门拒绝，不能挑选有利的实现来改写候选质量。没有重新NDU、全DP或继承未核验价值的标志。

## 6. 资源、计数与失败保全

复用已qualified quantized13452监督器，仅修改任务身份、worker入口和本门结论字段；保留PPID闭包及PID/start身份采样、one-child约束、parent-death guard、wait4、create-only持久claim与未知终态规则。源diff完整发布。

worker CPU30s、AS512MiB、单CPU8、nice15、每文件FSIZE8MiB、无core；group wall45s、outer55s。launcher独立CPU10s/AS256MiB。CPU watchdog采样不是内核cgroup配额；pass还要求worker与wait4实际CPU均<=30s。内存报告分别保留wait4/rusage与采样RSS，不冒称cgroup全局峰值。

预计完整二进制science输出约1148928B；实际聚合输出上限8MiB，预留262144B给终态，每个终态文件<=131072B。所有target输入、输出、reference、质量结果、意图/返回及失败原件完整归档。原输入保留在准备原件；正常结束后立即Library保存全部新产物。大的完整ZIP放/tmp，源码和小持久claim保留workspace。

新预算明确包括4576次整数head reference与4576次独立sigmoid参考；它们不是免费、不记数的检查。source-defined计数为reference head add224224/mul219648/widen224224，native chain add/mul649792、widen224224；这些由冻结循环定义，不是假称硬件trace或runtime函数profiling。

只读准备、语法AST检查、文件SHA/字节身份和wire拼接不调用native/reference。真实执行计数以持久intent/return为准，intent不保证目标实际返回。失联或/tmp消失时只对同key/原产物只读对账，持久claim阻止改key或自动重试。完整准备Library保全、完整源/请求审阅和根节点一次准入之后才可执行。

## 7. 结论范围

本门可闭合固定真实H上原生完整score-Belief计算与原保存策略的有限迁移，以及坏候选的质量拒绝保持。它不会把源程序扩展成生产MCP planner，不修复隐藏表示，不重新解释First-Passage/Reset或recursive Belief，也不改变固定law。训练、参数搜索、body/nativeQ147/Actor/DP、新负例及旧14/27/59等资格重跑均为0。

## 8. 准备阶段已捕获的名称缺陷

首次字节准备在生成任何head wire之前抛出KeyError：helper误把Python变量名w2/b2用作safetensors原始key，实际原header严格为network.w1、network.b1、network.w2、network.b2。它尚未形成执行协议，没有import科学reference、加载ELF或调用模型/native。原helper、原binding源、工具退出1及已写的source-owner前缀全部保留；工具所报告wall为0.14646152秒，不假称取得CPU计量。

修正只使用原network前缀名称，不放宽dtype、形状或数据范围。准备续行先核原157B claim和992B source-owner的精确SHA，确认只有该原前缀且科学claim/output不存在，然后使用同scientific key创建一次reconciliation记录并继续byte freeze。原失败与完整diff纳入协议及Library；它不被归因于数据质量，也不被隐去为一次从未失败的准备。
