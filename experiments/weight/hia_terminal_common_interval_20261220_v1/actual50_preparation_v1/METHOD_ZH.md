# 实际50行保存分数到已资格HIA区间核：单次数据绑定验证

本准备只连接已存在的两个结果：原50行保存分数的独立精确数学诊断，以及已完成24项合成资格门的HIA共同终值区间核。它不运行模型、不生成候选c、不修改权重、不重编译。实际原生执行仍须单独审阅冻结请求。

## 原始输入与期望

七份原始输入原字节全部保留：HEAD_PROTOCOL、HEAD_RESULT、HEAD_ROWS、LABEL、MASK、Q6、STATE_ROWS，共279035字节；原50行位置及次序不变。另绑定原精确诊断的4850字节协议和168097字节RESULT，后者SHA为2ffea49864e1e9cf504eafb31706b88ce7362609509cff1d23a7842a49aeead6。没有读取完整BP4权重或H；checkpoint身份只通过已保存的头部协议中BP4.safetensors的17592字节/SHA条目绑定。

目标分数族严格是q'_4=q_4-c、q'_5=q_5-c，q'_0..3=q_0..3。c为有符号实数，所有margin为数值0，明确tie ranks为[0,1,2,3,4,5]。原50行190个比较包含48条下界、70条上界和72条独立比较。重新检查比较的状态、目标、竞争动作、系数和tie元数据，不重新计算q差或做argmax。

主要期望直接反序列化旧RESULT：

| 字段 | 原始精确结果 |
| --- | --- |
| 下界L | 1334318863043599 / 72057594037927936，闭 |
| L来源 | 原position2117，目标2、竞争5；在50行中的ordinal36 |
| 上界U | -3204845984023333 / 18014398509481984，开 |
| U来源 | 原position2263，目标5、竞争2；在50行中的ordinal47 |
| 独立失败、非法目标 | 均0；完整50项failure map为0 |
| 实数共同偏移交集 | 空，L>U |

原行身份的128位wire字段编码原2288集合中的state_position，ordinal仍为0..49。该位置字段自身不是身份认证；完整ROW_IDENTITIES字节摘要、HEAD_ROWS、协议、checkpoint摘要及本合同一同形成owner custody描述。原domain/world/state等完整identity与原两个结果逐行相等。

## 执行前冻结的序列化

prepare_actual50_once.py仅复制原始u64分数字、检查既有元数据，并把旧有理端点无损编码到2^-1074整数格。它不重求区间，不调用common_reference，不加载目标ELF。准备阶段显式计1次pack_wire、1次额外pack_rows投影，总2次行序列化，1次主要期望字节编码；这些是已有数据的序列化，不隐去计数。

准备输出不可覆盖：8256字节WIRE.bin、256字节EXPECTED_HEADER.bin、21312字节PRIMARY_EXPECTED.bin。后者除F32报告的words24..28及检索步数word29未填为0外，所有字节均由旧精确RESULT和固定ABI决定，完整文件SHA进入冻结协议。五个输入绑定摘要和完整wire/body SHA均在准备时固定，运行时不重新编码wire。

运行时重新读取、核验全部原始输入和已冻结wire，用原字节验证所有50行及190比较的来源。另反序列化一次主要期望并与已冻结21312字节文件逐字相等，仍不重求q差或区间。

## 唯一新增参考及原生调用

独立F32部分明确计1次保留common_reference.f32_interval调用。它只接收旧L、U和开闭标志，以bit_length/指数舍入实现，与原生rank二分独立。完整compile_reference调用为0。仅将words24..28填入主要期望：空区间status=1、min/max word均0、两个finite-rank边界来自这一次参考。word29保持0。

完整期望、参考结果和绑定收据写盘并fsync后，才允许加载原ELF。原生目标ELF严格复用129576字节、SHA89add1cd5096646e00d2ec6a3b6ea22de3c463c36478e73623fa7bdfe2e34786；同时核对其原24项worker结果、正常launcher终态、build收据和原协议。没有编译器导入、汇编、emit、link或旧24/59/684重跑。

目标只调用一次hia_terminal_common_interval_v1，采用原三组pointer/u64-length、共六标量ABI，u64返回。期望返回0代表输入被正确处理；结果的real_contract_feasible必须为false、interval_empty为true。它不是“可行”成功或模型收益成功。

全部21312字节输出与完整期望比较，只把native实际word29归零；另独立断言该计数<=32*(L_present+U_present)，本数据上限64。完整failure map、端点整数、开闭、两个owner及echo header均不能忽略。输入/header字节、前后canary及输出canary保持不变。

glibc观察单独计3次fegetenv和1次fesetenv。保存3份完整32字节fenv供审计，资格断言是MXCSR前后及恢复后相等；不声称整个32字节结构逐字相等。没有自建浮点环境探针。记录显式process-global handle1次；Python运行库内部加载不冒称由本计数穷尽。

## 一次性进程与预算

新scientific key固定为wsp601614-hia-common-actual50-20261220-v1，run目录为actual50_run_v1。launcher在完整预检后create-only创建目录和CLAIM；目录存在便拒绝第二次启动，不更换key恢复未知科学效果。

仅一个worker进程。worker和launcher分别CPU soft5/hard6秒、AS256MiB、FSIZE4MiB、NOFILE64、CORE0、CPU8、nice15。worker wall15秒、外层timeout20秒。终态的完整wait4 worker CPU与launcher自身CPU分别必须<=5秒，不把二者或worker内报告的重叠观测混淆。RSS分别报告，不能写成cgroup峰值。

launcher显式获取一次全局libc handle，唯一worker的preexec最多调用一次prctl设置SIGKILL parent-death guard；这属于进程控制，单独列入预算。只有Popen成功返回才记guard完成，失败不能推断其调用数。worker审计禁止进程、socket、编译器和模型库；其ctypes仅允许精确ELF、全局句柄及目标/fenv三符号。没有linker或跨session计算子进程，因此不复用旧合成门的多子进程计数假设。

before_target_call日志只是“可能已分派”的持久意图。只有返回记录和完整输出验证能证明实际完成。正常失败或unknown均保留日志和同key状态，不自动重试。外层被杀时仅对原CLAIM、PID和输出做只读对账，不用目录存在或消失代替实际调用计数。

## 结论边界

预期通过将证明已资格HIA规划器在这50行真实保存分数上复现旧独立精确区间及来源，并完成一次F32区间报告的独立对照。它不证明任意输入的编译器refinement，不证明实际浮点加c重放或任意权重编辑不可行，不认证原saved-H与历史平台等价。当前原2288集合没有STOP目标且双terminal合法的行，不能写成修复了实际STOP缺陷。

NDU_quality_admission、production_admission、checkpoint_or_weight_created、candidate_c_selected均保持false。本任务与后续新的F64候选原生saved-head/事务编辑桥分开；没有将外部F64正收益候选静默转成现有BP4的F32参数。
