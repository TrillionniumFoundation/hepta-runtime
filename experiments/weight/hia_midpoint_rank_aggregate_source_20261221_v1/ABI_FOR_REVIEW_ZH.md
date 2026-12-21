# HIA midpoint-cut / rank-aggregate ABI v1 — SOURCE_ONLY

本文件对应两个新入口，尚未生成 HIA 文本、解析、编译、链接、调用参考或执行原生代码。当前不是已资格接口；旧 inverse48 / H26 / real319 的实际结果保持各自身份。

## 1. 通用边界

两目标预计具有同一个 foreign-buffer C ABI：

`uint64_t entry(void *input, uint64_t input_bytes, void *output, uint64_t output_bytes, void *workspace, uint64_t workspace_bytes)`

Core 返回 u32；调用器必须检验完整 u64，要求 wrapper 高32位为0。本版限定64位 little-endian Linux 编译后端和已冻结 HIA integer/buffer 语义。三个缓冲区由调用器完整映射、互不重叠，input 只读，所有缓冲区在调用期间独占。地址/实际页所有权不由输入中的摘要字符串认证。

生成器预期13个函数定义、3个 ELF 可见导出：`ip_bitlen64`、`wsp_midpoint_cut26`、`wsp_rank_aggregate`。前者是内部依赖带来的 scalar 导出，不额外调用。实际完整导出表仍须未来编译结果核对；这里不声称已经观察到。两个目标的全部运算为整数、布尔和字节缓冲操作，无 F64 指令、libm、分数除法或模型调用。

每个入口在写 output/workspace 前检验全部对应输入。输入拒绝保留两者全部原字。发生合法域内不应出现的内部失败时 workspace 或之前已写的输出前缀可能存在，但 DONE 不置1；这不等于成功，可且只能保存实际前缀。正常有限测试需要完整输入、输出、workspace、外部 canary 和完整返回值。禁止把错误后的未知前缀自动重放。

数值结果不依赖 caller 的 RNE/FTZ/DAZ，因为本版只解释 IEEE 位字。历史 row/inverse 的 RNE 来源仍须单独绑定。未来宿主沿完整 MXCSR 保存/比较/恢复合同；durable I/O、时钟、参数和引用对象构造放在原生窗口外。

## 2. wsp_midpoint_cut26

三个 buffer 长度恰为64、544、1040 B。input 为8个 little-endian u64：

| offset | 含义 |
|---|---|
| 0 | magic 0x3156363254554348，ASCII HCUT26V1 |
| 8 | version=1 |
| 16 | input_bytes=64 |
| 24 | mode：0为 variable-product cut，1为 direct-bias cut |
| 32 | t：product 为已经返回的 product threshold；bias 为原 row threshold |
| 40 | aux：product 为 H 原 F64 字；bias 为 prefix48 原 F64 字 |
| 48,56 | 原非空 F32 数值 rank 域 lower、upper |

共同门：abs(t)<2^508，非有限位字因此拒绝；0≤lower≤upper≤0xFEFFFFFE。product 允许 abs(H)≤1，包括两种零。bias 要求 abs(prefix48)<2^508。输入没有 caller-asserted provenance/quality 布尔值。

### 算术输出类

output[0:64] 是8个 u64：

| offset | 含义 |
|---|---|
| 0,8,16 | magic 0x3152363254554348 / version1 / DONE1最后写 |
| 24 | class0=H26_READY，class1=ZERO_H_CONSTANT |
| 32 | class0 为 numeric predecessor(t) 原字；class1 为0 |
| 40 | class0 为 H26 control；class1 为完整 winning packed interval |
| 48,56 | class0 为 |N|、D 的 bit_length；class1 两者0 |

class0 的 output[64:544] 恰为已有 H26 480B 输入：
64B头、208B完整 |N|、208B完整 D，无截断。头中的 magic=0x0031563632504648、version1、bytes480、limbs26、control、原 lower、原 upper、reserved0。control bit0 为 N 的符号；**bit1 为 closed**；bit2 为 LE；其他位0。N=0时符号正规化为0。

class1 对应 H 的任一零字。RN64(w*H) 与0数值相同，故 t≤0 返回原域，t>0 返回空。packed=(upper<<32)|lower；唯一空哨兵为1，即 [1,0]。output[64:544] 和完整 workspace 都为0。调用器必须读 class；不可把 class1 的零区送入 H26，亦不构造 D=0 比值。

工作区五个208B无符号 magnitude槽：M、T、C、N、D，offset0/208/416/624/832。M=|I(prev(t))+I(t)|；T=|I(t)|；C 在bias为2|I(prefix48)|、product为0；N=最终 |N|；D=正分母。每个槽含全部26个u64，整体1040B均保留。signed integer 符号在header/control单独给出。

状态：0成功；1长度；2magic/version/size/mode；3threshold范围；4aux范围；5rank域；6内部carry/borrow/容量。拒绝优先序正是上述源顺序。1—5尚未写可变buffer。6若出现可留workspace，output仍未开始提交；不能提升为合格输出。

## 3. wsp_rank_aggregate

一个调用消费一个**原非空独立坐标族**的完整有序状态轴，1≤N≤319，0≤coordinate<147。input长度64+32N；output长度192+32N；workspace恰128B。最大分别10272、10400、128B。此前几何已空的52族不送入此函数，其原状态必须在上层结果中完整保留。

input头8个u64：magic0x3137343152474148、version1、实际input长度、N、coordinate、原lower、原upper、reserved0。target=coordinate//49+1（源码用两个比较实现）。

每态32B、4个u64：

1. canonical state index，须恰为0..N−1；
2. masks=legal | (inner<<8) | (outer<<16)，三个集合均非空、inner⊆outer⊆legal⊆六动作，其余位0；
3. fixed competitor，正常0..5且在legal中/不同target；仅没有其他合法动作时为255；
4. target winning packed interval，空为1，否则是原域内完整有向半线或全域。

target不合法时 winning须为空；target为唯一合法动作时winning须为全域；有竞争者时允许空/全域/与原域至少共享一个端点的区间。任意中间区间拒绝。此形状门不是胜者分数或原生投影的来源证明，未来 binder 必须从同一次已保全 row/inverse/H26 字节交接构造记录。

原 allowed-action 规则逐态同时作用于inner/outer：两动作均允许取原域，均不允许取空，仅target允许取winning，仅competitor允许取域内补集。非法target/唯一target另按实际唯一可变动作规则处理。输出逐态保存两完整局部区间，无“先空后跳过”。

output头24个u64：

| offset | 含义 |
|---|---|
| 0,8,16 | magic0x3152343152474148 / version1 / DONE1最后写 |
| 24,32,40 | N / coordinate / packed原域 |
| 48..96 | inner的 lower、upper、lower_witness、upper_witness、empty_count、first_empty、最终packed |
| 104..152 | outer的同七项 |
| 160 | completed_states=N |
| 168,176,184 | reserved0 |

两 witness 与 first_empty 无值时均 u64MAX。更新只在严格收紧时替换 witness，因此并列保留第一次原序位置。一个空局部区间使最终交集为空，但不冻结随后非空局部区间的 bounds/witness；这与原producer的 _absorb 一致。冲突下上界导致空时 empty_count仍可为0。

output[192:] 每态4u64：state、inner_packed、outer_packed、flags(bit0 inner空、bit1 outer空)。全部 empty_states 可从这个完整数组无损恢复。workspace前/后64B分别保存 lower、upper、lower_witness、upper_witness、empty_count、first_empty、0、0。

状态：0成功；1初始长度范围；2头/状态数/坐标/域；3依N的完整长度；4任一状态格式/集合/competitor/半线形状；5实现内部inner⊆outer矛盾。1—4完整预检，无output/workspace写入。5发生在计算阶段，须保留实际前缀且DONE为0。

## 4. 明确未闭合

本版不认证 full model、parent、H、law 或原执行终态；这些由未来完整原件 binder 逐字连接。它不选择候选、不应用147个同时编辑、不计算DP/NDU、不提供 live MCP 或生产许可。
