# Direct D 精确 KKT 的 HIA 整数验证入口：重建 v2

## 当前状态与历史

本目录是工作区重连后重新绑定的新源码版本，不能冒充已丢失的 /tmp v1 草稿。原真实 Direct D 见证及五份输入未变化。35 个 HIA 函数的文本生成已经完成；没有调用 HIA assembler、machine emitter、linker、native kernel、fixture oracle、优化器、Actor 或 DP。旧 4×4 Fraction 求解及独立复核只作为已存在证据引用，不重新求解。

原 v1 只读位宽 census 的数值转录见 WIDTH_CENSUS_RETAINED.json；该文件明确区分保留的工具输出事实与已经丢失的 census 原源码。草稿灾难保全曾推到 runtime commit 85d574b9609b9e1c1428d95f5eb3266fb5215768，状态明确 incomplete，不能当资格通过。

## 待验证的数学问题

令 p 是原 BP4 的 Q147，q 是原精确重构点，δ=q−p。原冻结内问题是：

    minimize  1/2 ||δ||²
    subject to A δ ≥ r,  lower ≤ q ≤ upper.

A 的每一行只由同一保存 H49 在 winner 与 loser 的 Q 通道中取正、负构成；固定动作 0、4、5 对 δ 的系数为零。147 变量对应 3 个可编辑 Q 行，每行 48 权重加独立 bias。原 RHS 已包含该实验预声明的数值余量与动作 margin，本验证器不重新挑选或放宽 RHS。

原四个活动行固定为 [966,1732,1909,2658]。本入口直接检查：

- 四个 λ 非负。
- 147 个坐标逐项满足 δ = A_activeᵀ λ。
- 四个活动行严格按有理数相等满足 A_i δ = r_i。
- 全部 3423 行满足 A_i δ ≥ r_i。
- 全部 294 个 box 不等式。
- 147 个精确 q 的 round-to-nearest, ties-to-even F32 words 等于原 17,592 B Direct D checkpoint 中的对应 words。
- 1138 个 fixed-to-fixed 比较保留原 F64 words，使用 first-legal-argmax 的严格/弱 tie 规则。

这些条件给出零 box 乘子下的完整 KKT 证书。目标 Hessian 是 I，故可推出原冻结连续内域的唯一最优点。无需再算 Gram 的 16 个元素或目标值；本入口不会声称新计算了这些量。不能推出 F32 网格全局最优、NDU 全局最优、原完整 Actor 字节一致，或模型质量普遍提升。

原 Direct D 的浮点规划 gate=false 永久保留。一个新的精确证书验证结果不覆写旧实验。quality_admission=false，production_admission=false。

## 五份原输入与编码职责

五个 SHA 绑定原 checkpoint、COMPILED_INNER.json.gz、EXACT_SOLUTION.private.json、ORIGINAL_KKT_RESULT.json 与 PROTECTED_INPUTS.private.npz。原 NPZ 十个成员按 NPY v1、精确 dtype/shape、C 布局读取，禁止 pickle、NumPy 和隐式 forward。host 只检查 schema、SHA、行索引/label/mask 对应以及两个既存 fixed gap 编码的一致性。host 不对真实 3423 行做可行性决定，不算 stationarity、不执行 RN32 证明或 Gram/目标/求解。

q、λ、RHS、BP4 base 与原 box 值的所有分母取一个精确 LCM D。既有 census 得到 D 为 1541 bits；全部规范化输入的 magnitude <2^1600。H 保留原 64-bit words，原最小精确二进制格为 2^-69，bias 必须 raw +1。

编码器的 D、规范化整数字节、每行原 H 字节与全部五份输入都写入冻结绑定；5 次真实调用共有同一个 prefix SHA，批范围覆盖 0..3422 且不重叠。这是 host provenance/coverage 的显式责任，kernel 本身不解析 safetensors/ZIP/JSON，也不声称自己做了 SHA 鉴权。

## ABI

函数名 hia_q147_exact_kkt_v1，program schema 保持 hepta.hia.program.v9，仅整数操作。复用原 52 文件编译闭包；没有改 production profile 或模型 incumbent。

每个有符号整数为 34×u64 little-endian magnitude（272 B）加 u64 sign（8 B）；zero 必须 sign=0。输入 top 9 limbs 必须为零，故输入严格小于 2^1600。λ sign 必须为 0；D 必须正且可被 2^150 整除。

Header 为 16×u64，精确固定版本、总行数、147 变量、49 features、4 活动行、280 B signed record、1600 位输入范围、51520 B scratch、1138 fixed rows、H scale 69；两个 reserved 必须为零。

共同 prefix 47424 B 包含 header、D、147 q、四个 147-word F32 数组（BP4 base、原候选、lower、upper）、4 λ、4 sorted unique active ids。

每个 A/r 行 704 B：global row id、legal mask、winner、loser，49 个原 F64 H words，规范化 RHS signed integer。mask 只能含 6 个动作、非空、winner/loser 均合法且不同，至少一个动作可编辑。

core 输入包含四活动行与 1138×40 B 固定比较，恰 95760 B。四个 batch 输入分别为 768320、768320、768320、294528 B，对应 1024、1024、1024、351 行。各次最大输入仍小于既有 1 MiB borrowed-buffer ABI 上限，没有扩大它。

输出恰 51584 B：64 B 完成标记与计数，之后 51520 B scratch。所有结构、全行 H、全部固定字段验证完成后才允许第一笔 output store。结构拒绝必须保持整个 output/canaries 不变。数学证明拒绝可以留下 scratch，但不得有成功 marker。成功时清零全部 scratch，返回完整计数。host 对任何 nonzero status 或不完整输出都拒绝。

## 真正的定宽整数运算与位宽证明

既有 limb add/sub/compare/left shift 直接由 HIA 整数指令实现，不调用 Python/Rust 大数算术。新代码添加 canonical sign、signed sum/compare、带丢失位检查的精确右移、32-bit digit 乘法与 F32/D 缩放。

记输入 magnitude 上界 M=2^1600。D<M，|Nq|<M，|Nλ|<M，|Nr|<M。|base|≤1，故 |Nbase|≤D<M；|Nδ|<2M=2^1601。一个动作差的 magnitude <2^1602。H×2^69 的 magnitude ≤2^69，因此每个 row product <2^1671，49 项绝对值和 <2^1677。四个 stationarity 项和 <2^1671；右侧 δ<<69 <2^1670，RHS<<69 <2^1669。

乘法不做 2176×2176 一般乘法：H69 最多 70 bits，拆成三个 32-bit digits。对任意 u64 limb x，x_lo*d+carry 与 x_hi*d+carry 都 <2^64，因为 d≤2^32−1、carry≤2^32−2。最后 carry 非零即拒绝。即便忽略 H 第三 digit 的更紧界，临时 product/shift/sum 仍 <2^1700，低于 2176 位容量；每一步复用 helper 仍显式检查 carry/borrow/左移丢失位。输入更窄不是只给最后答案的界，而覆盖所有中间量。

F64 magnitude 原 helper 以 2^-1074 为单位；|H|≤1 时 magnitude≤2^1074，可完整装入 34 limbs，精确右移 1005 得 H×2^69。H69 guard 从原 exponent 与低 fraction bits 验证整除性，不以浮点乘法作判定。±0 H 都接受，并在整数乘法后规范为无符号 zero。

F32 缩放只做 D×至多 24-bit mantissa，再按 exponent 精确右移；前者 <2^1624。D 可被 2^150 整除，所以每个 F32 邻点乘 D 是偶整数，RN32 midpoint 整数可再右移 1，绝不舍入。内部邻点 |x|≤2，包含 ±1 的相邻 float，但外部四组 F32 输入均限制 |x|≤1。

int.shl.checked 的已冻结 backend 语义仅检查 shift count，并按 u64 截断结果；跨 limb 拼接依赖这一既有语义。limb_shift_left34 自己先检查所有将丢失的 bits。源码位置/完整 SHA 另列在 COMPILER_CONTRACT.json；不能把 count-only 误写为整数整体溢出检查。

## RN32 与 tie

native 以原候选 F32 word 的 predecessor/current/successor 得两个精确 midpoint。当前尾位为偶数时两边可相等；为奇数时均必须严格。q 的符号必须匹配候选 word，包括负小数舍入到 -0 的情况。精确数学 zero 明确采用 +0，这一规范不声称保留任意无意义的原 rational zero 符号。原候选 words 本身完整保留，不由 host 重新 round。

fixed 比较将 +0、-0 视为相等；负数按 unsigned words 反向序。loser index < winner index 时必须严格 greater，否则允许 equality。这保持合法 STOP/tie，不会统一施加 positive margin。

## 最小资格计划

固定 54 个 synthetic control：10 个正例、35 个结构拒绝、9 个证明拒绝。包含宽整数 carry/borrow、负值/抵消、H69 边界、±0、subnormal half/odd midpoint、normal ties-to-even、四乘子变化、stationarity/RHS/box/rounding 错误、最后一行非法输入与 fixed strict tie。独立 synthetic oracle 使用 Fraction 和整数 quotient/remainder RN32，与 native 的 midpoint/34-limb 算法不同。oracle 仅执行这 54 个人工输入，不读取真实 proof 决定。

全部 54 controls 与 5 个原见证 wire 在任何 assembler/native 调用之前先冻结。仅一次 assembler、一次 emitter、一次 compile wrapper；linker --version 一次、实际 link 一次；native 最多 59 次。错误即停止，不修改 fixture、budget 或 key 重试。

拟在独立 /tmp 文件系统运行，保留持久 /workspace 源、functions store 精确 UTF-8 和预执行 Library/Git 包。当前原 52 编译器/三个 host 文件逐 SHA 与既有资格版本相同，整数合同不依赖原 Actor BLAS/libm。启动需 free≥64 MiB。

资源：child CPU hard 120 s，parent hard 10 s 在 Popen 后设置，单核 affinity，AS 512 MiB/进程，FSIZE 32 MiB/文件，总 wall 180 s + SIGKILL 收尾最多 5 s，外层 195 s。CPU hard 是每进程（linker 继承），不能把 120 s 写成累计 cgroup CPU 上限；单核+总 wall 给物理聚合界。parent/child rusage 分开报告，不能称 aggregate RSS peak。无 preexec_fn，child 先设置 PDEATHSIG 并检查父 PID，再设置 limits，之后 runpy；timeout 杀整个新 process group。

本计划不新增优化、Actor、DP、真实 dot oracle、权重写入、生产采用或旧 T/D 消费者重测。完整 pins、协议与请求仍需 root 审阅后才有首次资格执行。

