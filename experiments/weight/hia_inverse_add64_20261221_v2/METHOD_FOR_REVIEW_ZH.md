# HIA 有界 IEEE64 逆加法：SOURCE_ONLY 数学与实现合同

## 1. 实际缺口与本次范围

已完成 all147 producer 有 18,117 次宿主 inverse-add；真实 9,093 次 H26 门仅覆盖之后的有限 F32 投影。新入口 `wsp_inverse_add64` 承接原 `Arithmetic.inverse_add(threshold, constant)` 的一个步骤。它不重新计算 all147，不选择候选，不声称前后缀或完整 planner 已原生。

输入是有限 binary64 字 t,c，并明确要求 |t|<2^508、|c|<2^508。这是比全 binary64 更窄的域。原宿主参考使用 RANGE_EXPONENT=510；本域保证中点差绝对值<2^509，投影和所需邻点都严格在其安全范围内。超域先拒绝且不写 output/workspace，不靠截断取得成功。

此处是新组件的源码与证明，未生成 HIA 文本、未 parse、emit、link、加载 ELF、运行参考或目标。既有 56/9093 的资格不自动继承到新组件。

## 2. 与原舍入语义相同的逆像

令 p 是 t 的前一个不同数值 binary64，±0 合并为数值零；t=±0 时 p 为负最小 subnormal。令 m=(p+t)/2，closed 当且仅当 t 的最低有效字位为偶数。IEEE64 round-to-nearest ties-to-even 的数值半线满足 RN64(x)≥t 当且仅当 x≥m（closed）或 x>m（open）。负数、最小 normal 的邻接、二次幂处非对称间距均直接由真正相邻字构造，不假定统一 ULP。

所以 RN64(q+c)≥t 的最小 binary64 数值 q 是对 m−c 的严格/非严格向上投影。本模块只返回这个阈值，±0 输出统一为 +0，与原 `ceil64` 相同。它不声称任意实际 FP 环境自动符合 RNE；本入口自身全是整数，而将它用于实际 head 的调用方仍须绑定原数值 profile、浮点操作次序和首合法动作 tie 规则。

令 I(w)=value(w)·2^1074，为带符号整数。保存完整

N=I(p)+I(t)−2I(c)，m−c=N·2^-1075。

输入域给 |N|<2^1584。26×64=1664 位 magnitude 加独立符号足够；所有 carry/borrow 都按完整 26 字传播，无被丢弃的高字。负 t 与其前驱同号；t=±0 时中点为负。先把两个幅值相加构成 |I(p)+I(t)|，再按 c 符号完整做幅值加减，并在结果为零时把整数 sign 规范为 0。

## 3. 无除法的精确 binary64 投影

对 |N|>0，令 b=bit_length(|N|)，k=max(b−53,1)，q=floor(|N|/2^k)，sticky 表示全部低 k 位是否非零。q 最多 53 位；读取两字窗口取得 q，同时完整扫描低位构造 sticky。不能只检查被截断窗口的一部分。

若 k=1 且 q<2^52，正幅值 floor 的 binary64 字是 q（subnormal）。否则 2^52≤q<2^53，其 biased exponent 恰为 k，因此字为 (k<<52)|(q−2^52)。数值是 q·2^(k−1075)。当 N 跨越二次幂、normal/subnormal 边界时，这个表达式仍成立；最终 next 数值字会正确处理进位。

正 cut 在 sticky=true 或 open 时取 floor 的下一个数值字；否则保留 floor。负 cut 的闭向上投影为 −floor：仅 exact 且 open 时再取一个数值邻点；inexact 不再多走一格。N=0 时 closed 返回 +0，open 返回最小正 subnormal。负零数值结果统一为 +0。这里从未把负数的 floor 与 ceil 混同。

## 4. 有界接口与事务写入

三个独立 borrowed byte buffers：input=64 B、output=64 B、workspace=832 B，host ABI 六个指针/长度值及完整 u64 返回。前置长度、header/reserved 和两输入域门都在首次 store 前执行。workspace 的四个 208 B 槽依次为中点分子幅值 M、|I(t)|、2|I(c)| 和最终 |N|。全部清零后写入，完整 workspace 可被独立参考检查。

成功才写 output，DONE 字最后写。前置拒绝保持 output/workspace 原字不动。初始化后的内部算术拒绝可能留下部分 workspace，但 output 未写、没有 DONE；状态码不能被当作成功阈值。不存在自动重试、候选选择或失败后继续链。

调用方须保证三个区间独立且不重叠，输入不可变，长度是当前 64-bit 小端 Linux direct borrowed-buffer 研究 profile 的真实长度。header 常数只标识算术 ABI，不认证模型、状态或 law；这些必须由后继完整 host binder 绑定，不能拿任意字当已资格模型值。

## 5. 与已保存 planner 的连接及尚缺证明

原 shared147 中 suffix 逆序穿过固定 bias 与 products，prefix 再做一次逆加法；这个单步入口可为两者共用。原 parent 权重界≤2^500、|H|≤1 及 48 项 sequential RNE 结构给固定分数/前缀保守界<2^506；48 次固定 suffix 去加后阈值保守<2^507，再穿过 prefix 仍<2^508。这个结构推导是源合同前提，不替代对实际链中每个 t,c 字的范围准入；未来真实接入若发现超域必须明确拒绝。

后继资格需独立全秩整数二分参考，覆盖 ±0、半个 subnormal、minnormal 邻接、正负二次幂两侧、奇偶 tie、相消、最高准入幅值、超域/NaN/Inf/坏 header/坏长度。必须完整比较返回、output、workspace、输入不变和 canary；只调用目标入口，不能用额外 helper 实验冒充同次数。

本版保持源准备阶段。完整 parser/compiler/host 闭包与具体固定案例/预算将在源码审查后单独冻结；不直接使用 live integer scalar 的≤64 ops 无环 refinement 口径。本函数包含循环和 borrowed buffers，有限资格即使通过也不是全输入机器证明。
