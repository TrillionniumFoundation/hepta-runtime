# old33/Q56 两套固定动作集合的精确舍入逆像资格

## 当前状态与有限目标

独立 key 为 `wsp601614-old33-q56-exact-rounding-preimages-20261221-v1`。准备阶段只有原字复制、hash 和 AST 核验；target import、边界向量、原Q数值绑定、compile_all、native、Actor、body、Belief forward、BFS、DP、训练及参数查询均为0。最终请求仅由根节点准入并唯一启动。

固定 case `old33_08_train_07`，ordinal8、319状态、root0。自由参数为原Q147的第56坐标，F32 rank `[1134692051,1134696389]`，原字 `bbddf92c` 至 `bbdde83a`，共4339字。其余字使用原e6；完整绑定它相对563a仅第56坐标不同，因此自由该坐标后的家族相同。本次不枚举4339点、不新建模型、不选择部署候选。

独立调用两次原 `compile_all`：`inner403` 使用已完成catalog的403个共同两law充分动作成员；`outer406` 使用已完成necessary outer的406个成员。外集仅多原 `(state,action)=(24,1),(33,1),(37,1)`。任何空状态区间或全局交集冲突都是数学结果，仍保留该臂所有319行并继续另一臂；只有源、资源、算术或保全失败才停止。外集非空不证明共同策略/检查点价值可行，两臂都不直接取得完整Actor/NDU/部署资格。

## 算法原字与数字语义

`exact_rounding.py` 5608B / `efdd76e5abdbc3e1d29eb542524c3dcc1845b72052bbe047965855e6d1441d7e`；`compile_preimage.py` 9625B / `b0c7422c1ec1e99b8f86b03150d0ea8f45eb2d35ae6876ba4af63ba8f7986ca9`。两件已审源码未改。

计算用整数/Fraction解码原F64字、实现RNE64，机器float不进入科学数字。OS rusage的浮点秒数仅为资源计量。保留±0乘加，数值不等式合并两零；按原顺序48乘49加、首合法动作tie规则反推。第56坐标对应action2/feature7。严格胜过更早动作时取数值successor；依次反推固定后缀加法、前缀加法、变量乘法，再精确投影到固定F32单binade。

软件固定Q1/Q3读出是本次真实新增科学运算，不能写成零readout成本。STOP/Call/Put取原forward50列0/4/5；H48取原同次e6 Actor，不重新body/Belief。原native ELF/source/profile只读绑定，绝不加载。

## 完整来源与新binder

59输入角色共 **3,645,400B**：原49件3,542,128B、原pin manifest25,746B、outer handoff及8原件77,526B。新来源模块使用真实新key，不导入/调用N的硬编码旧 `read_bound_inputs`，不伪造旧协议。

完整核对原full177独立parent/entry/result、manifest、同次H来源与原76984 Actor/H和354 DP完成计数；这些是旧计数，不记为本次科学。ordinal8完整H48/forward50/actions/world及H identity同时接原manifest与独立parent成员。e6、563a、原147 F32/精确lift、原family46686结果和既定坐标区间均绑定；旧27项head资格也接实际parent终态。

catalog接原parent/entry/result、638保存R3等式记录、原两law布尔资格和319行403成员，不重新解析Fraction值或计算优势。outer接实际parent/entry/result/protocol、完整输出manifest和319行page index、406集合及同一原R3 floor。其价值page主体不重新求值或回读；已有完整资格从冻结完成链承接。绝不把R3 floor替换成e6值。

模型非Q比较另用 `parse_int` 与 `parse_float` 保留全部原JSON number lexeme。e6/563a仅恢复56字段；e6/R3仅替换Q三行与bias，然后比较解析结构及原数值token。只有实际相等才报告通过，不声称整段原JSON的键顺序、空白、字符串转义拼写不变。

两模型Q147共294原数字用有理数解析后做RN64，分别与294次纯整数F32→F64提升核对；e6147字另与已有q147_lift全字相等。这是单独计费的数值绑定。没有重复4324全模型数值投影；非Q依靠原完整模型字节、原producer资格和保留数值词法的结构比较。

## 32固定边界向量

14个直接RNE、6加法、6乘法、4ceil、2inverse-add。期望是源码中预先明确写定的uint64字，不由目标实现生成，准备阶段没有求值。覆盖正负minsub半格及奇偶、minnormal交界、正负二项幂左右不等间距、±0乘加、相消、strict zero/negative-minsub ceil和偶/奇阈值逆像。

每条保留原输入/期望、实际返回或错误、前后API计数。普通向量失败仍记录其余固定向量；硬预算/系统中断只保实际前缀。任一向量不通过禁止实际Q数值绑定及两臂计算。这不是穷尽IEEE754资格；原声明域为绝对值<2^510，normalized numerator/denominator各≤8192bit。

## 运算上界与成本

Arithmetic.take层级：value1、neighbour2、rounded1、add/multiply4、ceil≤5、lower_rounding_cut5、inverse_add≤12。bounded不take，但保留normalized位长最大值。

|单状态部分|API上界|
|---|---:|
|state intent|1|
|48个H、150个固定系数/终端decode|198|
|两个固定dot，各388|776|
|最多5个竞争者的值/比较|9|
|严格阈值successor|2|
|feature7前缀7乘加|56|
|tail40固定乘|160|
|bias+tail40+prefix共42 inverse-add|504|
|H7 decode、乘法cut、逆乘intent、F32投影|8|
|合计|1714|

每臂319×1714=**546766**；两臂**1093532**。32向量API≤14+24+24+20+24=**106**；Q数字绑定294；总目标API≤**1093932**。两臂dot≤1276、软件乘≤91234、软件加≤66990、inverse-add≤26796、F32精确投影≤638。

每臂各自新建Arithmetic，记录完整intent/completed、primitive counts、最大位长、CPU ns/wall ns；无科学结果缓存共享。measurement只显式包装原full_dot/winning_interval/projected_cut，每次转发原函数一次并原样返回，不改原函数体、不使用sys.setprofile/trace。固定Q、变量prefix乘加、tail乘法、inverse bias/tail/prefix、最终F32投影分别计完成次数与CPU ns。dot/inverse总计时包含子项，不能把它们与子项相加冒充总CPU。测量不新增算术或参数查询。

## 记录和文件界

保留638行的状态、mask、原allowed、固定五分数原字、竞争者/tie方向、区间、完整inverse trace与exact weight cut、行后API计数。8192bit的分子/分母各最多2731十进制字符（保守用2³<10），一条16KiB已足且实际仍硬查。每臂按64行分5片，要求 `[64,64,64,64,63]`；每片≤1MiB，638行≤**10,452,992B**。32向量≤524288B；摘要/manifest各有固定cap。

20个科学输出固定白名单，worker总≤24MiB，预留512KiB给终态。写入/同步失败永久poison该流，不append/retry。完整文件不代表完整状态轴；失败保存实际prefix。父以ZIP_STORED收原输入/源码/协议/claim/日志及实际输出，不依赖压缩率；原字清单≤33292288B、≤128件，最终ZIP≤32MiB并全成员回读。最终COMPLETION和外层工具原始终态随后独立保全，不虚构已包含在更早ZIP。

## 独立父与失败语义

固定primary CPython3.12.16和13件关键runtime真实SHA/权限；Linux x86_64/64bit/little endian。父与child CPU均soft45/hard46，父hard不会阻止子建立45/46；各AS1GiB。父FSIZE32MiB、child4MiB；child nofile64/nproc0/单核/nice15，`-I -S -B -u`。

父完整byte preflight后create-only claim/output，记fork intent，仅fork/exec一次。child alarm60秒；父独立wait4，61秒仍未终态只终止原独占进程组/子PID。父active alarm80秒；取消后收集时间单独实测，**不冒称收集另有hard-wall保证**。前置byte preflight失败可仅有工具终态，没有claim/worker回执。父45/46和子45/46是每进程限额，不能声称同一cgroup合计45秒。

worker限制固定输入/源和固定输出路径，禁止子进程/网络/ctypes/mmap/未绑定新import或exec/删除覆盖；仅在全字验证后显式加载模块。这是Python审计，不称OS syscall sandbox。stdlib C实现不冒计为HIA科学调用。

父独立核stdout/stderr、wait4、完整文件清单、ending input/source/runtime和worker结果。只有父子及完整保全都成功才称完成。错误/超时/CPU信号/缺结果/部分归档均留下失败或未知前缀，不换key重试。原≤28 native查询及其结果不作为本任务输入或期望；完成后由root独立比较。现有single-transaction rollback和新文献中多编辑依赖撤回都不在本次范围。
