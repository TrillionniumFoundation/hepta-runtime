# 已保存原字到 N/D 与全局 rank 交集：两个最小 HIA 接口

状态：SOURCE_ONLY。已写整数 HIA 生成器、明确缓冲 ABI 和独立参考；尚0 generator/source_text、0 parse/verify/emit/link、0 reference/fixture/native、0新数据扫描或模型计算。旧48、56、9093、18117、36和real319均不重跑。

## 1. 此次补的数学缺口

原563a的 Q147、同保存 H48 和完整六动作/合法集合已用于 real319：一次实际行构造器返回319×3个完整 products/prefixes/competitor threshold，actual/expected全974912B相同；与此前18117 inverse-add及9093 H26实际记录完成原字join。这一成果不等于剩余宿主算术已经原生。

原 all147 的 shared147_inverse.py 仍在宿主形成 N/D，并由 _allowed_interval / _absorb 聚合局部F32区间。本版只迁移这两个算术组件。上层 source/data 资格、调度、证据收集、旧几何空族以及候选/价值合同继续独立。

## 2. 精确 midpoint cut

令 I(x)=x·2^1074，x为有限binary64的数值，正负零都映为整数0。令 p是t的严格数值前驱：t为任一零字时p=−2^-1074；正t按原字减1；负t按原字加1。

RNE64(x)≥t 等价于 x≥m 或x>m，其中 m=(p+t)/2；t的最低有效bit为0时closed，否则open。这包含正负subnormal、minnormal交界和负幂次左右间距，比较中的±0合并，存储位字仍保留。

由于 m·2^1075=I(p)+I(t)，定义整数 M=I(p)+I(t)。

### 2.1 Variable product

上游已完成有序 suffix 逆穿及 prefix inverse-add，返回 product threshold q。这里 t=q，不重复任一 inverse-add。条件为 RN64(wH)≥q。

H>0时，N=M，D=2I(H)，方向GE。H<0时，N=−M，D=−2I(H)>0，方向LE。**只在本新N生成点做一次负H反号**；若比较先前已保存N，则它本来已反号，不能再反号。closed由q的bit parity独立继承。

H=±0时结果常量：t≤0胜域为原域，t>0胜域为空，不构造D0，也不调用H26。当前真实9093集合没有此常量投影调用；新增接口将其作为明示语义，不谎称它来自旧实际计数。

### 2.2 Direct bias

变动bias的最后一步是 RN64(prefix48+b)≥t。因此 N=M−2I(prefix48)，D=2^1075，方向GE。

这是原producer的直接实数半空间。不能先把m−prefix48 ceil到F64再投影F32，因为那会改变开放边界与可表示bias集合。原inverse-add64已资格的signed26-limb加减仅复用其源码数学结构，本新入口停止在N/D并不运行原ceil64尾部。

### 2.3 完整容量与实现

输入严格满足 |t|,|prefix|<2^508，|H|≤1。|I(t)|<2^1582；前驱在边缘可恰为−2^508，所以 |I(p)|≤2^1582。由此 |M|<2^1583，|2I(prefix)|<2^1583，|N|<2^1584；bit_length≤1584。D≤2^1075，D的bit_length最多1076。五个26×u64槽各1664bits，留有明确余量。

源先完成所有输入拒绝门再清零workspace；从IEEE mantissa/exponent直接定位两limb，不经过机器float。全26-word add的carry及subtract的borrow保留并检查；符号由实数加减规则单独保存。相等差的符号正规化为0；合法F64中点与F64 bias之差通常不能为0，但保留防御分支，不伪造有效fixture以覆盖不可达分支。

class0 output[64:544]直接是完整旧H26 wire，含原domain、完整208B N及208B D。输出不是略写的商或按零填补的未知尾部。完整workspace由未来资格逐字保存。class1零H仅给常量packed interval。

本容量是源级整数推导；不是编译后全输入机器refinement。新程序显然超出live64-op无环scalar独立证明轮廓；不改live服务，也不援引该轮廓宣称已证明。

## 3. Local allowed set 与全局交集

固定一个coordinate，每态至多一个可变分数，其他legal动作的first-legal固定competitor已由rowconstructor确定。目标和competitor均在allowed时局部全域，均不在时局部空，仅目标在时取winning，仅competitor在时取winning在原域内的补集。target不合法或为唯一legal动作分别取对应常量规则。

winning必须为空、全域或有向半线与原域的交。这样补集仍为单一区间，不能拿任意中间区间的补集冒充一个区间。内集⊆外集使每态inner⊆outer；新目标保留这项内部一致性检查，不把它作为外部科学来源的替代品。

对所有非空局部区间取 max(lower)、min(upper)。只要出现局部空区间，或max下界>min上界，则最终空。原producer的空列表与bounds/witness是两套并行信息：空出现后仍处理后续非空区间。新目标正是这样实现，保存每态两个区间，因此 empty_states 完整列表可逆恢复；并列边界仅首次严格收紧触发witness更新。

先遍历所有原顺序状态验证header/masks/shape，再写任何output/workspace。最大319行，每行输入32B，输出32B，完全定长，无压缩率假设。complete_states/DONE只在整轮结束后置位。合法来源中的某些最终空结果为正常科学结果，而非工具失败。

## 4. 来源和后续最小实际接合

只读原源锚点为 shared147_inverse.py fcf41149…ed4、software_backend.py 原整字、f32_direct_projection.py fa1f679f…ac28，以及原563a/H/geometry身份；它们的全部小源将在SOURCE包随同保全。real319 V3 actual为80f65b14…7852d，runtime e96704e0de51df0eaaba0cda6de7935071136dc8。

若后续资格与根准入完成，最小真实数据步骤拟仅新增原9093个N构造和95个全319-state聚合入口：前者的整个480B输出须与旧H26实际输入逐字同一，后者消费旧实际winning与同原masks/geometry，并比较旧全族聚合原件。新入口的threshold范围必须在完整保存原字上先行核对；不能由inverse64的输入范围直接推断其全部输出也满足相同范围。此处尚未扫描旧q字以完成这一新准入前提。无需为接口证明再调用旧row、inverse-add、H26或宿主参考算术。此处只是接口/候选预算，不是已冻结执行请求；全部source/header/实际终态和每次唯一身份仍要另行审核。

原52个几何空族原样保留，不遗漏到“只95族”陈述中。95个有效族也不保证三行均有可变坐标；当前确切轴是range(98)去25、29、78，行数47、48、0。本模块只验证单坐标0..146通用域，上层实际使用须固定原完整轴，不能加入未证明的行覆盖假设。

## 5. 有限资格计划边界

新增计划为24个cut案例与16个aggregation案例，共40个新target/reference；旧目标0。预定 literal 覆盖负/正零、subnormal/minnormal、幂次邻接、parity、负H、direct-bias相消和26limb高端；聚合覆盖并列witness、局部空后继续、冲突上下界、非法/唯一target、双向补集、319上界和预检无写。

尚未编写或批准实际host/launcher/fixture工厂，也没有执行源码生成。下一阶段先完整静审本文及两个generator；若进入资格，必须冻结case原字、完整compiler/host/导出符号集合、调用器fenv窗口、全部5类buffers、资源封套和失败保全。每个输出都有完整参考，所有拒绝case也保留原完整canary，不用更多同义重复实验解释未知前缀。

任何通过都仅支持新固定资格域的数值/结构实现，不给出F32候选、全局NDU最优、177-world价值提升、同时147编辑或production资格。
