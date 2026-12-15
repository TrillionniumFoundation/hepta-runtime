# 可直接实现的证书流程（伪代码，未执行）

使用Fraction/有界整数。不是新runner或调度请求。K=2^32，S=16；原图、policy、scale和同一镜像在任何调用前冻结。

## 准备：所有源行，不止被选中的行

1. 按完整成员manifest核原A/INPUTS及所需标签/候选档；逐世界保持全部状态、原边序和动作映射。raw恰含edges、terminal_rewards、posterior、probability_sum_error_max。
2. 核n/A/E、mask、source-action、child前向、tick0..6且child.tick=tick+1；若Reset打破层条件，不准仍用h=6-tick。
3. continuation的每条边取Fraction(stored p/fee)，以原p的精确和归一化。b=-sum(P*fee)。零边STOP/submit b=stored reward。原费用与posterior不可替换。
4. assert abs(b)<=4；R=nearest_even(K*b/16)；assert abs(R)<=2^30。g=floor(K*P)，逐行assert0<=g<=K、sum(g)<=K和0<=P-g/K；保留重复/零权边。
5. nearest_even的纯整数定义：q,r=divmod(X.numerator,X.denominator)；当2r>d或2r==d且q奇数时q+=1。这个定义同样处理负数。
6. 所有原合法action行保留；每个fixed-policy state恰一个legal=1。编码后核完整flat row映射、packet extent、SHA；先验证全部packet再加载原绑定镜像。

## 192路线：A/LP/PG保留完整V

每个(world,law,arm)：
- 逐行核原Bellman residual=0；如采用occupancy根界，逐行核自己的保留d流方程。
- u=V/16；δ=R/K+sum(g*u_child/K)-u_i，全为Fraction。
- 七层统计min(0,δ)、max(0,δ)和ν=m_inexact/(2K)；以数学报告第5节形成L/U/κ。不调用value-DP。
- 需要时仅加总旧d得到根界，记录根区间交集；不算量化occupancy。
- 唯一native evaluate(Graph)，保留input、output、status、call intent/returned计数及所有buffer/choice检查。
- 对全部原状态核V落入16*(W/K-[U+κ,L-κ])，不只核root。
- 192个回执齐备后才聚合四组/每根1/64；候选对A的delta区间逐状态单列。区间跨0保持UNRESOLVED。

## 66路线：A64 + 单类标签2个改变图

先核冻结标签仅改变一个world内指定antichain；其它31world的policy和源图逐字不变。64 A图可以做完整保留V残差。候选没有完整V，不为它造V输入或重新求V。

对62个未变候选图，源P/b、policy、映射和最终packet必须与其A一致；alias原A回执，记reused62，而不是新增调用。
对2个改变图，只准对应两行legal word翻转，其余packet字节不变。两者照常进入固定测量，不改标签或S。

A返回后，用其child整数词计算改变行的新RN和，减baseline W_i，形成local_integer_advantage；每改变行最多64乘积，计为独立局部算术。
两候选实际返回后：
- choice映射、完整原state extent和逐字不变条件必须通过。
- 改变状态的差必须等于local_integer_advantage；antichain后继输出应逐字等于A。
- 若局部≥0，所有整数输出必须≥A；否则保持native非降未认证/失败，不伪造定理。
- 各状态给统一B_h(S16,M64)区间。缺完整candidate V时，不输出“全candidate exact containment已检查”。
- 候选root仅用原A root加已核antichain sum(dA*adv)得到exact scalar，可核两个root区间；这不是新DP。
- 其它状态保护分别报告原优势定理和整数单调证书；风险、F64 head实现与production均NOT_EVALUATED。

## 必须分开记账

数据byte/member核验；原Bellman残差行；原flow残差行；δ行；floor边；reward rounding行；层统计；可选root加乘；local_integer_advantage乘积；packet数；native attempted/returned；重用图数；所有状态区间；root scalar加法；错误/partial记录。
api.evaluate自身会encode/validate；若先预编码再evaluate，必须计两次encoder。也可预先冻结raw+decode路径，使用已核packet并完整检查status/extent/choice；不能为了少记一次编码省略核验。
新model、H、solver、full value DP、training、build、parameter edit均0。若另加误差E递推或reference-DP，必须变更已审预算，不能藏入“证书只读”。
