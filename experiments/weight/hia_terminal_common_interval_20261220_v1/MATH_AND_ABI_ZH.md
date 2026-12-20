# 原生 HIA 终端共同分量的一维精确动作合同编译器

日期：2026-12-20（America/New_York）。状态：**完整源码准备，未运行 HIA 编译器、原生核或任何 fixture**。本目录增加独立结构消融的规划器 ABI，不修改已资格 Q147 核、原 196 头参数或生产模型。

数学依据为 Hepta_Terminal_Common_Component_And_Exact_Interval_20261220_ZH.md，10,626 B，SHA-256 85d82c4ff9214358781f1af44eb6fe8decf4f8e3b80ba6c4b49234652e5a8195。仅对冻结保存分数的理想加性读出合同求精确区间；没有 Actor、NDU 或模型质量结论。

## 1. 输入与输出到底表示什么

六动作索引保持为 0=STOP、1..3=continuation、4/5=两终端。输入包含六项已经保存的原始 binary64 位模式，避免重新调用 sigmoid 或近似 tanh。要求 STOP 数值为零、q4 与 q5 数值互反且 |q5|≤1；±0 的原始位保留于输入，整数计算将其规范为零。两个终端的实际业务名称由冻结 owner/schema 合同给出，本模块不重新解释为真实 BUY/SELL。

新的读出为 q'_a=q_a−t_a c，其中 t0..3=0、t4=t5=1。这是新增结构的共同标量；原 checkpoint 没有这项参数。程序仅输出约束区间、来源与可表示性，不选取或创建 c 权重，更不把它写进旧 checkpoint。

每个状态提供合法 mask、合法目标动作的意图、六动作完整 tie 优先序和逐竞争动作非负 margin。若目标不合法，输出独立失败；不通过改变 mask 令其变为合法。未参与比较的 margin 必须为数值零。合法目标对最多五个其他合法动作产生比较。

输出同时给出：

- L/U 精确 dyadic 端点、是否有限以及开闭标记；
- 最紧下界和上界的状态 ordinal、原 128 位 state ID、目标/竞争动作和来源类别；
- 每状态全部与 c 无关的失败比较位图、非法目标标记及首个失败来源；
- 完整实数合同可行性；
- 单独的有限 F32 数值集合与区间的交集状态、极端可表示值与序秩；
- 完整输入 metadata/commitment 回显。

即使 F32 区间交集非空，独立比较仍可能失败。完整参数合同至少要求 real_feasible=true 且 F32_interval_status=2。即便两项都通过，也没有证明实际浮点减法、Actor、NDU 或生产采用正确。

## 2. 完全整数的精确数学

所有有限 binary64 都能精确写成整数 n 乘 2^-1074：

- subnormal：n 的绝对值为 fraction；
- normal：绝对值为 (2^52+fraction)×2^(exponent_field−1)；
- 符号单独记录，零规范为正零。

最大有限数在此格上的整数是 M=2^2098−2^2045。任意三项分数/margin 的和差绝对值不超过 3M<2^2100。这里复用既有 34×64=2176 位 magnitude 和一枚 u64 sign，共 280 B；有 76 位余量。没有通过缩窄指数范围或舍弃小数位获得精确性。

对每个合法比较，计算 d=q_y−q_j−m，k=t_j−t_y：

| k | 必要充分合同 | 输出 |
|---|---|---|
| +1 | c≥−d | 下界 |
| −1 | c≤d | 上界 |
| 0 | d≥0 | 与 c 无关的比较 |

当 m=0 且竞争动作在实际 tie 优先序中排在目标之前时，对应比较为严格 >，端点变开；其他比较保持非严格。优先顺序来自显式 permutation，不假定动作 index 即实际优先级。m>0 的等 margin 边界仍已给出正动作差，不需要额外开端点。

聚合 L 为最大下界、U 为最小上界。等值端点只有在新增严格条件更强时替换 provenance，因此一个达到端点的严格来源不会被后续弱闭约束覆盖。无界端点通过 present=0 表示，不使用浮点无穷。L>U 或 L=U 且任一有效端点开时，区间为空。

输入 flags=1 才额外加入 c≥0。该下界来源 kind=2，row/target/competitor 使用 NO_SOURCE；不得将其伪装成某个状态。默认 flags=0，允许有符号的读出校正，不虚构环境费用。

非法目标和所有独立失败均保留，不在首次失败时提前结束扫描。每个非法目标行不生成动作比较；其他合法行仍完整编译，用于定位全部已定义合同中的冲突。

任何非有限输入、错误字段或容量不足均拒绝。所有底层 carry、shift 或辅助函数异常都不能产生完成 magic；没有普通浮点 fallback。

## 3. 原语复用与代码范围

逐字复用原 research 分支的四个生成模块：hia_builder.py、limb_primitives.py、kkt_primitives.py、kkt_layout.py。来源 commit 0b2508a937dcd5245c4401eb1f7d074599268c20，原路径 experiments/weight/hia_q147_exact_kkt_20261218/repair_reuse_v3/source/。保留完整源文件便于逐字比较。

生成时只调用 emit_primitives 与 emit_copy_and_sign。后者仅产生有符号 limb 拷贝、零检查、符号规范化、比较及和差辅助函数；**不调用 emit_kkt_primitives、不生成 Q147 entry、不调用既有 ELF**。旧 kkt_ 前缀只是被复用函数名，不表示重新执行了 KKT 资格。

新模块各自负责：

| 文件 | 责任 |
|---|---|
| common_validation.py | 完整字段/finite/permutation 验证，全部在输出写入前完成 |
| common_math.py | exact 解码、d 与边界、强端点 provenance、独立失败位图 |
| common_f32.py | 有限 F32 序秩的 exact 32 步上限二分 |
| common_entry.py | 三 buffer ABI、预绑定检查、有界扫描、完成回显 |
| common_codec.py | 原始字节打包、源列投影 hash、frozen wire 核验和结果解码 |
| common_reference.py | 无界 Python 整数规格；F32 直接按 bit_length 取整，独立于原生二分 |
| common_cases.py | 24 个明确有限功能 case，当前仅定义 |
| generate_common.py | 纯符号文本生成，未解析或编译 HIA |

已生成 terminal_common_interval.hepta：106,063 B，SHA-256 fbef73cd431a93547b81621374f562a7daa6a9c3188b5bf559bb986f4aafc0ed，27 个函数、2,278 行、3,059 个 SSA 值。生成模块运行一次；没有执行 reference 或 cases。13 个 Python 文件通过 AST 语法解析，不能将其称为 HIA 编译或功能测试通过。

## 4. 精确 ABI

导出：hia_terminal_common_interval_v1(g: readbuf, expected: readbuf, out: mutbuf) -> u32。HIA program schema 为 hepta.hia.program.v9。目标 ABI 为既有 x86-64 64 位 usize，全部字段 little endian。

三个 buffer 必须由调用者分配为彼此不重叠的完整存储。输入在 hash 核验后复制为稳定只读快照，进入原生调用期间不得修改；out 为唯一可写区。最终执行前还须用实际编译器核验该三 buffer 导出签名，当前不假定新 ELF 已存在。

g 长度精确等于 256+n×160；0≤n≤2288，因此最大 366,336 B。expected 恰为 256 B。out 恰为 21,312 B。

### 4.1 输入头部：32×u64，共 256 B

| 字节偏移 | 字段 |
|---:|---|
| 0 | magic：ASCII HCTC0001 的 little-endian u64 |
| 8 | version=1 |
| 16 | 状态数 n |
| 24 | row_bytes=160 |
| 32 | output_bytes=21312 |
| 40 | flags：0 或 1；bit0 表示显式非负 c 域 |
| 48 | binding_mode=1 |
| 56 | reserved=0 |
| 64..95 | 冻结 contract SHA-256 原始 32 字节 |
| 96..127 | canonical saved-score columns SHA-256 |
| 128..159 | canonical action/mask/target/margin/tie columns SHA-256 |
| 160..191 | owner/schema/source manifest SHA-256 |
| 192..223 | 原 checkpoint commitment；纯功能 fixture 明确使用合成来源 manifest |
| 224..255 | 完整 row body SHA-256 |

程序逐 u64 比较 g 的全部头部与 independently owned expected。该检查不是原生 SHA 计算，也不是来源真实性证明。宿主 common_codec.verify_frozen_wire 必须先核对完整 wire SHA、row-body SHA 和两列投影 SHA，再把稳定字节交给原生入口。owner/source manifest 仍须记录实际保存文件、数学稿、动作语义、冻结标签来源和数据曝光范围；只回显 hash 无法自行证明这些外部事实。

score columns 的规范投影为每行前 24 B ordinal/state-ID 加上六个分数的 48 B。action columns 为同一身份 24 B，加 mask/target/ranks 24 B，再加六个 margin 的 48 B。编码器要求传入的两个冻结 projection hashes 与实际字节相符，防止只把任意标签贴到新行数据上。

### 4.2 每行：20×u64，共 160 B

| word index | 字段 |
|---:|---|
| 0 | ordinal，必须等于实际行序号 |
| 1..2 | 原 state ID 的 low/high 64 位 |
| 3 | legal_mask，仅低六位 |
| 4 | target index，0..5 |
| 5 | 六个 rank，每动作占三位；必须是 0..5 的 permutation，高位为零 |
| 6..7 | reserved=0 |
| 8..13 | q0..q5 的原始 F64 bits |
| 14..19 | 对竞争动作 0..5 的 margin F64 bits |

state ID 是透明的 provenance 标签，允许同一状态出现多个约束记录；唯一 ordinal 负责区分记录。source manifest 承担其与原世界状态的映射。非法 target index 是格式拒绝；index 合法但 mask 不包含目标则是语义失败。

### 4.3 输出布局

前 768 B 是 96 个 u64 头部；字段常量完整列在 common_layout.py，禁止消费者猜偏移。其后：

| 槽 | 字节偏移 | 内容 |
|---|---:|---|
| L | 768 | 34 个 little-endian magnitude limb + sign u64 |
| U | 1048 | 同上 |
| Y/J/M/D/F/ZERO 临时槽 | 1328..3007 | 完成前清零 |
| failure_map | 3008..21311 | 每状态一 u64，固定容量 2288 |

数值为 signed magnitude ×2^-1074。sign 必须为 0/1，零的 sign 必须为 0。未出现的 L/U 槽内容为零但不能解释为真实零端点，应读取 present。

输出头 word 0 为最后才写入的 CTC_DONE magic。word 1..7 是版本、状态数、实际比较数、独立失败数、非法目标数、完整实数可行标记、区间空标记。word 8..19 是 L/U 的 presence、open、row、target、competitor、kind。word 20..23 为首个失败来源。word 24..29 是 F32 区间状态、两端位模式、lower rank、upper-exclusive rank、二分实际步数。word 30=exact_dyadic=1；word31 回显域 flags。word32..37 是两个边界和首失败的 128 位 state ID。word38..63 为零，word64..95 完整回显输入头。

failure_map 的 bit0..5 对应失败的 c 无关比较竞争动作，bit6 表示目标非法；其余 bit 和 n 之后的整个尾部为零。目标非法单独计数，不冒称做过五个动作比较。冲突区间的两个最紧来源即为 witness；独立失败可由全位图逐项定位。

返回值 0 表示成功编译一个有效格式的合同，**不等于合同可行**。1=schema/常量错误，2=shape/预算/行元数据错误，3=预期绑定错误，4=非有限/负 margin/原分数结构错误，7=内部 exact/宽度/辅助调用拒绝。辅助二分计数超限的内部 code 6 在入口按辅助拒绝转换为 7。所有输入验证错误均发生于第一次 out 写入前；后续内部失败允许部分 scratch 已写，但 magic 保持零，消费者必须丢弃该输出。

## 5. 有限 F32 可表示性

令 A=0x7f7fffff，有限数值序秩为 r∈[0,2A]，总数 N=2A+1=4,278,190,079。−0 与 +0 在数值合同中只保留 canonical +0：

- r<A 时，word=0x80000000|(A−r)；
- r≥A 时，word=r−A。

没有 NaN 或无穷，也没有将越出 finite 范围的端点 clamp 成通过。F32 先按 2^-149 精确解码，再左移 925 位，与 F64 格点一致。

对 L 找最小满足 value≥L（开时 >L）的 rank。对 U 找首个不允许的 value>U（开时 ≥U）rank；两次半开区间搜索最多各 32 步。若 lower_rank<upper_exclusive_rank，则区间中存在 F32；两端 word 是最小和最大可表示值，不是最优编辑选择。

O_F32_INTERVAL_STATUS：1=区间交集空，2=非空；0 在完成输出中不允许。即使独立比较失败，也仍可报告其余边界区间的 grid 交集，必须结合 real_feasible 读取。实数可行但 F32 为空与实数不可行是不同原因。

reference 的 F32 路径使用 bit_length 和整数截取直接计算正值 floor，再按符号对称得到 ceil/floor；不复制原生二分，因此可检查搜索边界错误。所有比较仍为 exact integer，没有 Fraction→float、float round 或 decimal 近似。

## 6. 有界功能验证计划（未执行）

common_cases.py 定义 24 次有限 fixture：19 个有效格式语义 case 和 5 个输入拒绝 case。覆盖闭上下界、闭单点、开单点空集、零的严格两侧、c 无关 tie 失败、正 margin、终端方向错误、非法目标、非负域冲突、实数非空/F32 空、±0、三项 maxfinite 的 2100 位和差、越出 F32 两侧、F64 最小 subnormal、仅目标合法，以及 inactive NaN、负 margin、重复 tie rank、绑定不符和 n=2289。

其中两个端点 helper 使用 34-limb exact comparison；功能结果将与无界整数 reference 及 hand-specified expected facts 交叉核对。拒绝 case 要求输出全部原 sentinel 未改，所有 case 要求输入字节、边界 canary 和浮点控制字保持原值。浮点控制字只观察不参与算法。

提出的后续上限是：一个新 kernel 编译、一个 ELF load、24 次原生 fixture 调用；fixture 最大每例 2 行，总行数不超过 32、总合法比较不超过 160。禁止顺手扩成旧 59 或 684-source build，也没有真实 2288 行数据评估、模型前向、参数选择或 NDU。若任一项失败，停止并保存失败；不自动换 key 或重跑科学效果。

拟优先在当前可用的 HeptaCompute Colab/Kaggle 路由执行，冻结执行前以实际 readiness 和已读资源合同决定；本准备包没有启动云任务。建议新编译+这 24 个小 fixture 合计 child CPU≤30秒、wall≤45秒、AS≤1GiB，上层仍受路由原限制。若现有 compiler closure 或三 buffer ABI 不可用，先明确拒绝/修订来源，不扩大预算偷渡执行。最终执行请求、所有 runtime/compiler pins 和原生 driver 必须另行完整冻结供 root 审阅。

## 7. 当前完成度与下一门

已经完成完整源码、精确 ABI、宽度推导、有限 fixture 定义、独立 reference 和有界验证计划。只有一次纯符号文本生成和 Python AST 语法检查实际发生。未生成 ELF、未加载 native、未评估任何 fixture、未读真实模型数据或修改 checkpoint。

下一门是 root 对本准备包逐字审阅后冻结新编译/功能执行请求。即使未来 24 次功能验证全通过，也仅建立该新 planner 的函数正确性；真实保存分数来源、结构消融、完整 Actor 重放、价值闭包、训练对照和 NDU 质量均是后续独立门。
