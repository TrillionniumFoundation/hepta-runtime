# 固定 Q147/H48 行构造器独立静审

结论：12源及METHOD/ABI完整静读，V2仅fixture差异和其余11源逐字对照后，未发现剩余数值或结构阻塞。此为源码/数学审阅，不是实际36项资格。没有import、fixture/reference求值、HIA生成、编译、native、Actor、DP或旧48/9093/18117重放。原52件compiler和原shared147_inverse全文未在本次重复审阅。

## 发现并已修正的覆盖缺口

V1 p14_bias_last_half只有一个非零product=1、bias=2^-53。bias提前或最后相加都得到RN(1+2^-53)=1，不能区分所宣称bias-last。本审提出同一例内改成前两product(+1,-1)、bias2^-53，正确结果prefix48=+0、score=2^-53；错误bias-first则先把1+2^-53舍入成1，再减1得到0。

H已保留V1并建立V2。完整845B diff SHA 7b7ea5839fc799644e8afd8a8d249f4856ac768bd5cc2d40afb8706e2d2c1ef3仅改上述输入与两个期望字。新row_cases.py7823B/6e0dee662786338fb5c6369a4b814983de2d5b3e983c272be42f1fda787e08e3；独立逐字核其余11源未变。仍为18正常+18拒绝，同一预算，不新增case/调用。这里的期望来自纯手推，未执行factory。

## 布局与完整验证

入口先验证header可读长度、schema、N/axis、精确输入输出长度、32个header字、147参数和全部状态，才出现首笔output store。per-state validator只读；末状态NaN因此不能导致前面状态已写出的正常拒绝。异常发生在写阶段仍需后继host保留未知前缀，不能把此静审当异常终态保证。

每行48次独立mul、以+0开始48次逐项add，最后另加bias，严格48mul/49add，无FMA。products64..447，prefixes49在448..839，bias840..847；状态2608B，N319最大输出832016B。first/total/done位置与ABI相符，done=1为最后store。所有字都有定义，内部competitor helper在已验证域上仅返回0。

参数和terminal绝对值<2^500，|H|≤1。RN单调及可表示端点k·2^500保证products与prefix/score有限，score≤49·2^500<2^506。此论证仍以前述原研究lowerer的逐步RNE、渐进下溢和禁止FMA为前提；有限资格不能替代一般机器精化证明。

## first-legal、负数、signed zero

numeric_key先合并±0的数值key，再按负数反转bit、非负数翻转sign，保留原score/product字。按0..5仅在严格更大时更新，正确保持最早合法竞争动作。target较小允许相等；较大要求next_distinct。±0上邻均为正最小subnormal，负最小subnormal上邻为规范+0；非strict −0原字保留。

next_numeric提前把0代入1，未选择的checked减法也不会下溢；给定score界，两checked加减分支均不会达到u64溢出。非法target仍记录固定竞争者但无threshold；sole-legal target为NONE。构造器没有allowed-set、inverse或投影输入，不能单独称为全147价值规划器。

## 独立参考与计数

参考以2^-1074有符号整数格比较分数，未复制目标key排序；乘加由Fraction/RN64实现，零符号、subnormal/normal、parity和相消规则与所需RNE一致。逐项手推现有字面期望未见错误。p13先RN乘积再加−1得到+0，能区别FMA。

17单状态+319状态=336状态，1008行，48,384mul及49,392add。每个参考mul/add含intent、两个decode、round共4次take，合计391104；最多1008次neighbour各再2次take，所列393120上限一致。18拒绝的码与入口顺序相符，含末状态错误、短trusted/output、STOP−0和完整u64高mask。以上仅源码计数，不是实测完成数。

## 来源边界

五commitments相等只是target对trusted header的字节门，实际caller仍须从完整工件构造并绑定。host还须保证buffer不重叠、输入不变、完整u64返回、fenv平台与MXCSR恢复；本次没有审最终host封套。

decoder单独不是算术验证器。connect_saved_inverse额外逐字核完整319状态、6Q/mask及三行cache，再核192 bias、9024 suffix-product、8901 prefix共18117旧请求的加数来源。后继阈值仍由旧ChainProgress消费此前实际native返回；本模块不重新计算它。合成36例不替代未来真实563a/cache来源迁移。

SOURCE_PINS.json保留本次全部已读V1文件及V2全源对照；没有改写H的任何文件。
