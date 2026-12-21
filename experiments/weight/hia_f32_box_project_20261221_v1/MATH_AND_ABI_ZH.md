# 原生 HIA 最近盒内 F32 规划器：冻结数学与 ABI v1

日期：2026-12-21（America/New_York）。本文件在新增 HIA 编译与功能执行前冻结。它定义纯存储规划，不运行模型，不修改 checkpoint，不重新训练，不搜索候选，不消费盲数据。旧 `hia_f32_patch_batch_v1` ABI、已有投影 helpers、旧科学 key 和失败记录均保持原样。

## 输入合同

每坐标输入一个原始有限 F32 父 word p、非负有限 F64 半宽 η、有限 F64 查询 θ。非负按数值判断，η 的 −0 与 +0 都接受。θ 必须处于有限 F32 数值范围 [−Fmax,Fmax]；即使一个 F64 有限，越出该范围也拒绝。因而本方法没有将 IEEE RN overflow→Inf 偷换成有限极值饱和。仅 +maxF64 可作 η，−maxF64 作为负η拒绝；±maxF64 作为 θ 均明确拒绝。

允许区间仅为 [p−η,p+η]，在精确实数上计算端点。p 本身是区间内有限 F32，故交集必非空。不提供任意 lower/upper 输入，不假装支持倒置或无格点区间；内部若观察到空交集则拒绝，不能 clamp 成通过。η=0 允许，查询可在盒外。

所有数值输入都传原始位模式，不通过十进制、宿主浮点加减或宿主 F32 cast。父原始 word 包括零符号完整保留，用于后续 expected-word 身份匹配。

## 确定算法与证明

设 F 为所有有限 F32 数值，±0 视为同一数值。求 L=ceil_F32(p−η)、U=floor_F32(p+η)、r=RN32(θ)，最后 q=clip(r,L,U)。L≤p≤U 保证可行。若 r 在盒内，则继承全域最近性；若 r<L，则 θ≤L，否则 L 比 r 更近，矛盾，故 L 是盒内最近点。r>U 对称。每坐标解最小化绝对误差，向量解最小化盒乘积格点中的欧氏距离。等距按最终 F32 word 的 bit0 为偶数决定，不能按数值 rank 的 parity 决定。

原生复用 common_f32 的唯一数值 rank（A=0x7f7fffff，N=2A+1=4278190079）和 34-limb 解码/和差/比较。两次最多32步二分找下界与上界排他 rank；第三次最多32步二分找 θ 的 ceil，比较该点与前一个不同数值格点的精确距离。每坐标至多96搜索步。不会调用旧共同终值 ELF 或 Q147 证明入口。

内部格点单位为 2^-1074，34×64=2176 位 magnitude 加 u64 sign。有限 F64 magnitude 小于2^2098；两个输入和差小于2^2099，宽度有余。F32 先按2^-149解码再左移925位。最近点比较只做整数加减和比较，不做平方或除法。所有辅助拒绝使完成 magic 缺失，调用者必须丢弃该输出。

## 零的逐字约定

严格匹配已审查 Python `f32_box_projection.py` 的存储语义：

- 数值为零的 L word 为0x80000000（−0），U word 为0（+0）。
- θ 的精确数值为零时 r=+0，包括原输入 −0。
- 负非零 θ 向零下溢取 −0；正非零 θ 向零下溢取 +0。
- 数值裁剪不会只因 ±0 的不同位而发生；若真正从盒外裁到零端点，则使用该端点规定的 word。
- 原 parent word 不被规范化。输出每行保留 parent 原字与 query 的 floor/ceil 字，便于独立核验。

## ABI 与容量

HIA program schema为hepta.hia.program.v9，导出`hia_f32_box_project_v1(g:readbuf,expected:readbuf,out:mutbuf)->u32`。使用既有Linux x86-64 borrowed-buffer wrapper，外部返回u64，高32为wrapper状态，低32为Core状态。三个buffer独立拥有且不可别名；host在调用前核全部字节SHA后保持输入不可变。原生逐字比较256B expected header，不宣称在原生内计算SHA或证明外部来源。

g为256+32n字节，1≤n≤1024，最大33024B。expected恰256B。out固定101312B：768B header、8×280B scratch、1024×96B结果行。borrowed-buffer export bound为1MiB。所有输入格式、finite、范围和ordinal检查在首次out写入前完成；格式拒绝必须保留整个sentinel输出。

输入头32×u64：0 magic=ASCII HBXP0001 little-endian；1 version=1；2 n；3 row_bytes=32；4 output_bytes=101312；5 zero_rule=1；6 binding_mode=1；7 reserved=0。其后六个32B身份字段依次为method、parent、query_eta、scope、owner、body SHA。宿主冻结完整wire SHA、body SHA及其来源manifest，不能把任意标签当作来源验证。

每输入行4×u64：ordinal（必须连续等于行号）、parent_f32_word（高32位零）、eta_f64_bits、query_f64_bits。

输出头word0为最后写入的ASCII BXP_DONE；word1 version；word2 n；word3 clipped_count；word4 zero_rule=1；word5 box_only=1；word6 search_calls=3n；word29为搜索实际步数。word64..95逐字回显输入头。其他头word和全部scratch在完成时归零。尾部未用结果行全零。

每输出行12×u64依次为ordinal、parent原word、L word、U word、r word、q word、clipped(0/1)、floor_F32(θ) word、ceil_F32(θ) word、两距离相等(0/1)、lower_rank、upper_exclusive_rank。相等标志也可能对应θ恰为格点，不把它一概称为非平凡midpoint tie。精确距离可从绑定θ与这两个word独立重算。

Core返回0仅表示格式正确且盒规划完成。1为schema/常量拒绝；2为shape/容量/ordinal拒绝；3为expected绑定拒绝；4为非有限、负η或θ越界拒绝；7为内部精确宽度/排序/辅助拒绝。内部失败可能改写scratch，但不写完成magic。无浮点fallback，无反复调整η。

## R4 与已有 owner 的边界

本导出只认证盒投影。它不认证球交集最近性，也不认证任何模型收益。已有cohort owner的member/global L2是相对patch parent；B49的R4是相对独立冻结R的完整196维平方范数≤16。两者必须独立记录，不能只检查49个B行或把中心替换为parent。

本次仅以两个196维人工例核对调用层范围：q=P且R仅在非编辑行相差5时，parent-L2平方为0而R4平方为25；q=R且P相差5时反之。已有49个θ64只作原生与既存修复words逐字兼容核验，读取范围限θ64、父/参考/既存结果必要参数及原几何证书。不运行head、Actor、DP、NDU或argmax。不创建第三个checkpoint候选。既存修复候选已质量拒绝；原生相等不能改变其拒绝状态。

## 验证及失败策略（执行前冻结）

先冻结合成输入、独立参考、完整预计输出、真实49字来源及所有源码/工具链SHA，再执行一个新key。合成包括正负零、η=±0、±minF64 query、±2^-150及相邻F64、normal/subnormal接缝、正负中点parity、F32极值及其内侧中点、最大η、通用连续可行/RN32越界反例、盒外裁剪、完整1024行容量及末行错误。每个数值字段分别覆盖NaN/±Inf；另外拒绝负η、±maxF64 query、错误容量/ordinal/header/绑定。只执行冻结列表，不根据结果增补或选择更好参数。

独立参考优先使用指数/整数整除求floor/ceil，与原生rank二分不同；已审查Fraction helper可作为第二逐字参考。检查整个输出而不只看q，唯一允许规范化的是有界搜索步数。输入、expected、输出边界canary与浮点环境前后状态需保留。错误输入要求输出原sentinel未变。原生source需通过真实assemble/emit/link并加载返回；Python参考通过不构成原生通过。

最终执行请求另列实际case总数、工具链文件/host pins、CPU/wall/内存预算和唯一claim。优先恢复已资格本地compiler closure；不使用desktop Rust gate资源。停止首次失败并保留源码、请求、原始stdout/stderr、原生bytes、计数和资源终态。未知执行状态只读核对同key，不重复调用。需要修改时保留原失败，新方法/新执行key及新增成本显式记账。

## 实现状态

本文件冻结时仅建立独立研究worktree并读取历史源码/身份；新增planner尚未编译或执行。后续实际结果必须由独立原生回执说明，不能把本计划写为已完成。
