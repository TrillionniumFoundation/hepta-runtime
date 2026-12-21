# 原 Q147：固定安全见证、唯一可达目标的一次构造准备

**状态：PREPARED ONLY。** 本目录没有运行目标扫描、LP、参数构造、head/Actor 或价值DP。此次只准备单次受限实验；正式运行还需独立根审查、完整预包保存和冻结协议release。此前 F_B、C_B、fixed149 与 semantic 事件均原样保留。

## 原问题与本分支

输入完全固定为原 B177：old49以939b为baseline，已曝光Fresh6的128世界以576为baseline，共76522状态。上游、Belief49和所有非Q字段固定为R3，唯一编辑坐标仍是三行48维读出及各自偏置，共Q147。没有新增特征、参数或世界，没有世界ID特征，没有重训。

既有精确排除只针对固定baseline动作作为见证的C_B。S_B允许共同安全动作替换。本次从S_B中事先定义一个固定见证分支，若失败，只说明这个分支、数值构造或预算未成功；不排除S_B、更大的全状态价值族T_B或仅保护根的R_B。即使未来semantic扩展列打破旧dual，它也不进入本事件。

先选择0新增参数，理由是同一表征下的安全动作替换尚未被排除。本次不再求解已排除的F_B或C_B，也不按可行性重新选择见证。

## 已保存数学输入

原B完整包及其原manifest、548输入映射、已完成外层回执与RESULT绑定。利用原保存的573302个合法动作双law精确优势、153044个baseline零优势，以及47496个完整H49+mask组。共同安全集合记G_g；仅用于选见证的固定Belief可选子集记E_g。原B确认所有组E_g非空，且同组完整固定terminal/logit/Belief字和同baseline的q/action一致。

所有优势只解析原规范有理数，不重算Bellman优势或baseline DP。组身份由H49完整字与合法mask确定；世界/状态索引只用于证据定位和预定并列顺序，不进入模型输入或参数函数。原selector只依赖六个分数和完整mask，first-index规则保留。

## 固定见证与唯一目标规则

每个组对每个共同安全动作计算已有优势在所有成员、两law上的最小值。默认见证在E_g内最大化该最小值，并列取较小动作索引。其余安全动作允许超过见证，实际策略不被强制逐状态复制整个默认动作表。

每世界对原baseline动作做一次规范BFS：子节点索引升序，第一次发现固定路径。只对两law均为正概率的边建立共同路径；同一child的重复边概率相加，费用不乘入路径概率。原求值器保留所有零概率分支，本次没有删除原law的分支或终止动作。路径最大六边由原tick单调DAG保证。这不是最大概率路径搜索，未找到目标不能推出所有路径上没有机会。

目标必须是该组沿规范路径的首次进入，动作属于E_g，且原保存优势在两law都严格为正。排序分数为两law的“该规范路径概率×该目标优势”的较小值；取最大者，再以原world/state/action索引升序打破并列。规则不读取权重可达性、LP结果或新候选质量。只有一个目标，不轮换、不重试。

目标组强制该动作；路径各祖先组强制原baseline动作。相同组要求冲突则本分支停止，不选第二目标。最多七个强制组。路径和目标、全部默认见证在LP之前作为原始输出冻结。

## 线性分支与严格tie

理想continuation分数为q_a=theta_a·H49，a=1,2,3；terminal0/4/5用原保存的固定字。普通组只要求一个共同安全见证按first-index规则胜过每个不安全动作。强制组要求所选动作胜过所有其他合法动作。

对于desired=a、competitor=j，精确条件是q_a>q_j（j<a），否则q_a>=q_j。terminal-only行用原精确严格/非严格条件验收，不虚构epsilon。含Q变量的行采取事前固定的保守内收紧：数值构造q_a−q_j>=2^-20；唯一存储点的独立精确门要求>=2^-21。这是显式内分支，不能用于声称全部S_B不可行。

所有系数来自原binary64位字，在2^-1074整数网格流式表示；每行整体正的2次幂缩放后才转成数值CSR，包括常数和固定margin。不存在数百万Fraction对象矩阵。数值系数/RHS舍入只用于提案，不作为精确证明。

非强制组不安全行的并集计数不大于原每状态不安全行总数179162；额外强制至多35行，epigraph294行。总数上限179491，非零数上限17561894。恰有148个数值变量：物理Q147及s。目标为最小s，约束|Q_j−R3_j|<=s、0<=s<=1/8，并用向内舍入的R3±1/8 box。此坐标box是本构造的明示额外限制，不声称它等同于历史parent-radius4、旧固定见证trust系统或部署准入。既有被排除的固定见证比较没有偷换成安全并集必要条件。

最小s只为在满足严格正根目标的分支中控制编辑幅度；它不是本研究的收益指标。数值optimal状态不等于最优NDU、全局最优编辑或数学不可行证明。

## 唯一数值求解与参数门

唯一HiGHS dual simplex，无warm start，threads1、parallel=false、presolve=true、random_seed0、maxiter5000、time_limit60秒、primal/dual容差1e-9、devex。完整首个返回点即冻结；不续算、不调margin、不换目标、不重建支持。

只接受status0/success且148个有限F64字完整的首点，使用原147个Q字直接保存完整gzip JSON模型；偏置、行顺序和原Actor接受的schema/public_dimensions/head_dimensions显式核对。完整non-Q规范字节与R3一致，保存重载后147个Q字逐字一致。

独立精确检查再从原H49/固定terminal字重新生成该固定分支。Q×H乘积采用2^-2148整数网格，准确比较每行，无残差容差；实际保存Q必须在精确R3±1/8 box。首个违反即停止，保留候选和失败行。仅F64，不另作F32舍入或修复。

## 原数值环境与实际动作门

LP前，在原已绑定NumPy2.3.5/SciPy1.17.0、Python3.12.16、原BLAS字节和单线程/affinity[0,1]/FE_TONEAREST条件下，对各状态对应baseline做一次原tail复算。H48来自已资格H49捕获，执行原4×48矩阵乘加、原clip/exp sigmoid及原terminal表达式；不重算represent/tanh/hidden。76522次head、612176个q/Belief/logit字须与原完整forward NPZ逐字相同，原mask-first-index argmax须一致。任一不符停止，未调用LP。预定目标选择与矩阵constant门先进行，以免无目标仍浪费head调用。

候选先通过存储点精确门，再做一次相同tail，最多76522 head和76522 argmax。每状态q0/q4/q5/Belief/logit的五个固定字必须与原baseline一致。原始返回值先保留，失败prefix明确保存；成功世界保存完整q/Belief/logit/action NPZ。实际选中动作必须属于该完整H49组共同安全集合，强制组/目标/路径动作必须保留。全部状态通过后才进入任何新价值DP。

这两次tail资格计作新head运算，不能称零模型计算、完整Actor或原生HIA资格；原全模型上游不执行。

## 原两law价值验算及严格根保证

采用原fixed_value_core.py原字节的prepare_law/evaluate。baseline全值直接读取原结果，原已完成B的Bellman验证不重做。候选一次完整177×2=354个有理数backward DP，共153044状态更新。逐状态必须不低于该世界原baseline，全部354根不减，所选世界两law根必须严格增加且至少达到预先冻结的路径概率×优势下界。先保存每世界完整值与首个退化位置，再验收；首失败停止后续世界，不重跑。

有限DAG性能差恒等式给出：
Delta V(root)=sum_s d_new(s) A_baseline(s,a_new(s))。
所有被选动作共同安全时每项非负；所选原正概率路径上的动作保留，目标占用至少该路径概率，目标优势严格正，所以两law根分别严格提高。其余更大的安全族并不要求逐状态非负优势，本定理是充分保证，不是根改进的必要条件。

不自创一个均值称作“全局NDU”。全部原根不降、目标严格正才是本事件目标；成功只限定这个已曝光设计集合，production/新世界质量准入仍false。

## 冻结资源与计费口径

拟定一次worker CPU240/241秒、wall390秒、AS4GiB/RSS2GiB；一次solver CPU65/66秒、solver自身wall80秒、worker监督90秒、AS4GiB/RSS2GiB；owner CPU20/21秒、总wall480秒、child监督430秒、AS/RSS512MiB。SciPy内部time_limit60秒含在solver预算内。CPU上限为各进程限制，非整个编译树或cgroup限制；所有实际回收child CPU与owner自身CPU合并记录，solver成本不重复相加。

输入只读。worker由owner独立session启动；solver留在worker进程组并各自Linux parent-death绑定。owner先检查继承hard limits，再Popen worker，之后才降低自己的上限，避免继承hard-limit缺陷。超时只终止并回收本事件进程。4MiB每日志的运行中及最终门、终态hash后的wall/RSS门均保留。日志缺失或JSON截断不能推断0optimizer调用。

输出单文件192MiB，worker384MiB、solver16MiB、owner16MiB、整体448MiB固定上限。最终receipt序列化/fsync/print不包含在最后CPU/wall采样点；原owner会记录该边界。所有失效、异常和原返回点保留，不改变旧事件。

## 尚未完成与准入边界

本准备不是已得候选，没有新LP结果或收益。静态源码审查、完整源/运行时/原包输入绑定和Library预保全前不会运行。即使本事件全部通过，独立新数据、必要的原生head资格、owner发布与实际交易收益仍属不同后续门，不自动放行。

