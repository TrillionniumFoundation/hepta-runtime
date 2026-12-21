# 原生有限 DAG F64 成对支配门：源码 ABI v1

当前仅源码准备。四个 integer helper 原字复用；新组合尚未编译或 native 资格。本文不把旧59/32项资格继承为新目标通过。

## 目标、语义与来源

唯一准入目标名 hia_finite_dag_secant_pair_v1；数值模式严格为 F64_PAIR_DOMINANCE：全部数值是有限 IEEE binary64 原始 u64 字。原177状态的非二进有理 Fraction 不属于本模式，不能先舍入再称 exact 原件验收。

输入保存 V0、V1、F0(V0)、F1 对旧后继值的 y0、F1 对新后继值的 yd，以及固定次序的完整相邻 hybrid 输出。core 检查每边 ΔF/ΔV 非负（不执行除法），ΔV=0 时 ΔF也必须0；完整 forcing f=y0+V1−yd−V0 非负；严格DAG；反向拓扑的严格改善可达性与实际保存ΔV原字符号一致。f等于 b+e1−e0，b=y0−F0，e0=V0−F0，e1=V1−yd，部署残差没有被删去。

这只是两个完整保存FP向量的代数充分验收条件。输出 source_qualified、NDU_admitted、production 恒为0。值来源、真实模型/算子、实际hybrid输入、law、全局单调性、weighted objective、理想实数误差仍须外层资格。相同law不推出F相同，C0=C1也不使部署修正消失。原46686结构门结果独立保留；不能被本门覆盖。

root_count=0合法，只表示全节点成对比较，不声明指定根目标；root_kind=2明确要求严格改善。若整体有坏secant或forcing，局部 strict_reach 只是诊断，不能从部分有效边宣称全门通过。

## 机器和地址合同

本版 usize=64，目标包装器采用 Linux x86_64 LP64 little endian。算术全部整数，不依赖调用方RNE，也不改变MXCSR；未来资格仍须核实际完整u64返回及环境保存。

三个缓冲区 graph readbuf / expected_header readbuf / output mutbuf。host必须保持输入不可变、执行前后完整同字，且均不与output重叠。expected_header来自独立已绑定合同，不能拿graph自己的header作为来源证明。实际ELF全部符号表须编译后冻结；一个准入target不意味着只有一个ELF导出，helper不作为额外实验入口。

n≤4096，E≤16384。graph最大917888 B，output最大428304 B，均低于旧1 MiB cap。偏移用checked整数操作，输出恰640+40n+16E+1680 B。

## 输入布局

graph=384 B header + n×96 B node + E×32 B edge。expected_header恰384 B并逐u64相等。

| header word | 含义 | 值 |
|---|---|---|
| 0、1 | magic / version | little-endian HNDS0001 / 1 |
| 2、3 | n / E | 1..4096 / 0..16384 |
| 4、5 | node / edge bytes | 96 / 32 |
| 6 | output extent | 640+40n+16E+1680 |
| 7 | root_count | 0..n，等于nonzero root-kind数量 |
| 8、9 | numeric mode / law scope | 1 / 1 |
| 10 | DAG H bound | n |
| 11、12 | flags / binding version | 0 / 1 |
| 13..15 | reserved | 0 |

header byte128..383为8个opaque SHA256 commitments，依序：model/head/dtype pair；完整state/mask/DAG/root映射；operator/aggregator/law源；numeric profile；完整values/hybrid transcript；objective；run protocol/owner generation；先前结构/质量门。core只比较/回显，不认证来源。typed host必须对完整node/edge payload及这些真实来源做完整绑定。

node 12 words：local_index、semantic_id_lo、semantic_id_hi、first_edge、degree、root_kind、V0 bits、V1 bits、F0 bits、y0 bits、yd bits、reserved0。local_index等于位置；semantic id唯一性和真实state全字映射属于host。root_kind=0无指定根，1弱根，2严格根。

每edge四words：child、local_ordinal、before_bits、after_bits。CSR连续且完整覆盖E；child>parent且child<n；同父child严格升序、ordinal从0连续。首before原字等于y0，中间after原字连接下一before，末after原字等于yd。degree0要求y0原字等于yd。+0/−0数值相等，但chain连接仍严格按原字。

完整preflight在任何output store之前。拒绝按header/尺寸/binding以及逐node、逐edge字序；不是所有nonfinite一定优先于图错误。

## 输出与终态

output header640 B：前32个u64控制字；byte256..639完整回显输入header。每node5 words、每edge2 words；最后6个280 B signed槽，完整完成时清零。

控制word0..23依次：
DONE magic、version、n、E、nodes_done、edges_done、negative_forcing_count、bad_secant_count、delta_consistency_failures、strict_root_failures、pair_passed、roots_seen、source_qualified=0、NDU_admitted=0、production=0、magnitude_limbs=34、first_failure_node、first_failure_edge、zero_denominator_edges、numeric_zero_child_delta_but_raw_changed_edges、positive_forcing_nodes、positive_secant_edges、strict_roots、strict_roots_passed。word24..31为0。

first_failure按实际阶段顺序发现（先全部forcing，再全部edge，最后逆序consistency），不是全局最小索引。无失败用UINT64_MAX，node级失败的edge也用UINT64_MAX。

node words：failure_bits、Δcompare、forcing_compare、strict_reach、packed(b,e0,e1) signs。compare 0/1/2为零/负/正。packed=bcode | e0code<<2 | e1code<<4。failure bits：1 forcing<0；2有坏secant；4 Δ为负或与严格可达性不符；8 strict root不满足。

edge words：failure_bits、positive_secant。bit1表示ΔV=0且ΔF非0；bit2表示二者非0且反号。positive仅当二者非0且同号为1。

返回码：
- 0完整处理，DONE已写；**不等于pair_passed=1**。数学拒绝仍返回0并完整报告失败。
- 1 unsupported magic/version/fixed header；2尺寸/数量/extent；3expected header不符；
- 4遇到nonfinite；5CSR/DAG/hybrid/root count；7内部精确helper拒绝。

preflight拒绝输出原字不变。初始化后helper拒绝可能留下前缀，但不会写DONE或标pair_passed，调用者必须保留失败并拒绝。

## 位宽和原语

每个有限F64原字精确转为2^-1074格点整数。最大 U=(2^53−1)2^2045<2^2098；差<2^2099，四词forcing绝对值<2^2100。复用34×64=2176 magnitude bits+独立sign，足够全部中间项。没有一般乘法、ratio或cross product；不把需要4224/4225位的扩展放入现有workspace。

slot0..3装y0,V1,yd,V0；slot4原位加减；slot5恒规范化0。旧kkt_signed_sum逐limb先读再写，原kkt_set_sign规范化零sign；输入及回显±0原字保留。

复用hia_builder.py、limb_primitives.py、kkt_layout.py、kkt_primitives.py完整原字。仅发射emit_primitives与emit_copy_and_sign整数函数，不发射旧Q147入口。未来新native资格须覆盖真实新组合、包装ABI、只读/canary和完整拒绝路径，不重跑旧科学门。

