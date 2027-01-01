# 未来准入专用：完整 F32 有效矩阵的精确 dyadic 范数附加门

## 1. 范围与原门关系

本包实现一个新的 **FUTURE_ADMISSION_ONLY** 算术附加门。未来研究候选必须同时通过原字不变的 `norm_report` 与本附加门。原 r5 已执行结果、原 whole-A 合法域及历史准入不因本包而补资格。纯算术返回 `exact_gate_pass`，不授予模型采用、原生执行或交易权限。

实际原源 `TradingDecisionCell.norm_report` 针对 `scorer.1`、`scorer.3`、`act_head.2` 的完整有效矩阵。它先对 `full_effective_weight()` 与存储的 `parent_effective` 转 double，然后差、square、sum，再用Python `(n/d)**.5`。本包没有替换这段代码。新增门另从实际完整F32词图像计算精确数学平方和，消除了“新增门自身及其给出的精确范数域”对libm pow误差合同的依赖；这不意味着原门不再调用pow。

原源的有效权重是实际F32 `base.weight.index_add(0,row_index,B@A)`；前向是原嵌套 `base(x)+F.linear(F.linear(x,A),B)`。输入必须是与原门实际消费身份相同的完整F32有效矩阵与固定原parent图像，不能用LoRA因子范数、理想实数合并、Q32整数近似或只读编辑行来代替。

三层形状分别为(768,768)、(1,768)、(2,256)，总词数
$
N=589824+768+512=591104<2^{20}.
$
原parent锚不因从child继续编辑而重新归零。每层parent平方和必须严格正。

## 2. 有限 F32 到整数的精确映射

令raw u32词的sign为s，指数域e、fraction域f。拒绝全部e=255，包括正负无穷、quiet/signaling NaN。定义
$
I(w)=
\begin{cases}
(-1)^s f,&e=0,\\
(-1)^s(2^{23}+f)2^{e-1},&1\le e\le254.
\end{cases}
$
于是每个有限F32值恰为 `I·2^-149`。正负零都给整数0；负零原词仍可由输入身份保留，数学范数无区别。次正规不是FTZ，也不受宿主FPU舍入模式影响。

最大绝对整数为 `(2^24-1)<<253`，严格小于 `2^277`；任意两个有限词之差严格小于 `2^278`。令
$
S=\sum_i (I(E_i)-I(P_i))^2,\qquad D=\sum_i I(P_i)^2.
$
则
$
0\le S<2^{576},\qquad0\le D<2^{574}.
$
这些界使用完整总维数，不是r5某条ray或只编辑768个A因子的半径。

## 3. 精确阈值与有限整数比较

阈值取原Python binary64字节，不取理想十进制：
- 每层0.005：bits `3f747ae147ae147b`，恰为 `5764607523034235/2^60`。
- 全局0.0025：bits `3f647ae147ae147b`，恰为 `5764607523034235/2^61`。

写k=5764607523034235、q=60或61，且D>0，则
$
\sqrt{S/D}\le k/2^q
\quad\Longleftrightarrow\quad
S2^{2q}\le Dk^2.
$
共同的 `2^-298`尺度完全消去。比较保留等号，因此真实阈值边界接纳，不引入人为epsilon。
$
S2^{2q}<2^{698},\qquad Dk^2<2^{680}.
$
S和D各用9个u64，比较左右各用12个u64，空间足够且保留严格溢出拒绝。k小于 `2^53`。

## 4. 不依赖大整数opcode的原生算法

固定研究SDK为Hepta `329f2fa161091262ae6f24bff91256a66047e4f5`。构造源只使用实际Core v9目录中的无符号整数、checked/wrap算术、比较、select、call、CFG和u64 little-endian buffer读写，不假造float、mulhi或多精度opcode。

每个F32绝对值写成24位以内mantissa m与非负位移t。次正规t=0；正规t=e−1。对一个词对，先向S加E²、P²，再按符号同异减或加2|EP|；D加P²。mantissa平方小于 `2^48`，二倍交叉积小于 `2^49`，都在u64内完成，然后插入9limb累加器。

同号情况下减法不会借出最高位，因为
$
S_{prev}+E^2+P^2\ge2|EP|.
$
中间“先加两平方”也有足够空间：
$
S_{prev}+E^2+P^2<(4N-2)2^{554}<2^{576}.
$
异号只加，单调受最终S界控制。carry/borrow通过无符号比较产生，不假设宿主有128位乘法。

比较右侧的D·k²以base `2^32` schoolbook实现。18个D digits乘4个常数digits；每次
$
a_i b_j+digit+carry\le(2^{32}-1)^2+2(2^{32}-1)=2^{64}-1.
$
每个内步骤可用checked u64乘加；高32位作为carry。零初始化与i递增保证第i+4个尾carry位置在该次写入前为零。比较左侧S移120或122位，使用不重叠的低高片段合并到12limb。最后从最高limb向下做无符号比较。

两个模块分别处理至多1024词的page和至多578个page输出的merge。page在写输出前先检查所有原词finite；merge先核全部header和总词数。格式/非有限拒绝保留输出原字；后续累加溢出或D=0可留下临时scratch，调用者必须丢弃全部非零status输出，不能把其当证书。

## 5. 输入、来源与可信边界

算术模块不能证明调用者交来的page确实来源于Pocket模型，也不能阻止调用者伪造一组自洽S、D。正式未来owner必须绑定：

1. 原parent完整图像身份及三层形状，当前候选与固定其余因子身份。
2. 实际有效F32图像的获取调用、完整长度、顺序和不可变性；原门消费同一候选/图像的可信证据。
3. 578页的完整无缺漏、无重复、有序覆盖；每个page返回值是实际通过审查的native来源。
4. 3个每层merge与1个全局merge，阈值模式及真实返回状态。
5. 原字不变的原门真实成功，以及失败时恢复/不采用规则。
6. 精确Core、编译器/产物/loader、borrowed ABI、调用内存不别名及实际退出记录。

调用者自报 `old_gate_pass=true`、裸hash或host重新拼出的page结果均不能替代这些可信上下文。目前未实现/签发该模型级issuer，因此参考API始终返回 `model_admission=false`。

## 6. 验证范围

本包固定20个有限scalar/小向量例（最大8词），含±0、次正规、normal边界、最大有限数、符号翻转、指数跨度、原阈值相邻F32值。另有NaN/Inf、格式、输入类型、D=0与累加溢出拒绝例，以及精确阈值的整数aggregate等号/两侧例。最后一类仅核比较器，不声称该S、D一定由真实F32向量共同实现。

独立oracle通过 `struct.unpack('<f')` 精确提升到Python float，再 `as_integer_ratio` 与Fraction算平方和；实现主参考则直接解码bit到整数。生成的Core在一个明确非权威的标准库子集解释器中对照固定oracle。该解释器不是Hepta VM/编译器/证明器；通过固定例不授予Core admission或native执行资格。

生成源当前page为3函数/20block/223操作，merge为8函数/40block/329操作；这只表明源码规模，不是执行成本。全模型计划578 page+4 merge=582次原生入口调用，尚未执行，也不能由小例耗时外推其性能。既有有限直线SMT profile不覆盖这些loan/loop程序，不能套用其已通过的receipt。

## 7. 仍未解决的事项

本门没有给嵌套F32 matmul、原有效merge、softmax、消费者或forward误差提供统一后端证书；没有把固定输出/Brier差转换成完整收益coupling；没有证明NDU、交易动作或收益改善。它仅为未来研究提供一个精确、保守收窄的完整有效权重范数门。若把该精确域再投影为A因子的whole-domain半径，仍需单独处理有效merge与因子之间的舍入联系，不能直接宣布旧whole-A已成为ACTUAL_DOMAIN。
