# 原始质量与 F64 值势的一步 Bellman 精确 HIA 验证器

本目录是新的 source-only 实现，不改已合格的 finite-DAG secant32。它不读模型或177世界保存值，不构造新W/U。编译、功能资格与实际问题接入尚未完成。

## 精确合同

原 producer frozen_value_core.py（4912 B，b98f3c44bbb181f348d9e25e593ad2d160afbfb6a9ccd1af3d6e3c328e4e1314）把每条保存F64质量m精确解释成Fraction，归一化为P_j=m_j/M，再计算sum P_j*(W_child-fee_j)。费用逐边不同。终端动作0/4/5返回原selected reward。

给定完整严格DAG及有限F64值势W，内核检查所有质量/fee非负，continuation每行至少一个严格正质量，因此M>0。它使用精确等价：
W_s<=T(W)_s iff sum m_j*W_child-sum m_j*fee_j-sum m_j*W_s>=0。
upper模式反向检查同一表达式<=0。W可以负，原P和V不被舍入。child字直接来自同一个完整W向量，不接受各边独立的child值。

令I(x)=2^1074*x。continuation输出Z=sum[I(m)I(W_child)-I(m)I(fee)-I(m)I(W_s)]，
所以Z/2^2148=M*(T(W)-W)。终端输出Z=(I(reward)-I(W_s))*2^1074。continuation输出不是normalized residual。
在真实来源、完整固定DAG上，全部lower行通过推出W<=V；upper推出U>=V。保护根比较、权重目标、旧46686与生产准入仍独立。一个值势失败不证明真实策略退化。

## 新算术原语

有限F64解码成至多53bit整数mantissa与grid shift：normal为exponent_field-1，subnormal为0。单乘积由106bit精确mantissa乘积与0..4090的左移得到，无FP乘除或FMA。
a=a0+2^32*a1，b=b0+2^32*b1；
p00=a0*b0，p01=a0*b1，p10=a1*b0，p11=a1*b1；
t=p10+(p00>>32)，middle=(t mod2^32)+p01；
lo=((middle mod2^32)<<32)|(p00 mod2^32)；
hi=p11+(t>>32)+(middle>>32)。
a0/b0<2^32，a1/b1<2^21，所有中间乘加严格在u64内，源码使用checked操作。lo/hi写到已清零mag，执行完整66-limb左移，再设两因子符号xor，零符号规范为0。进位与移位边界仍须实际资格。

有限F64的grid整数绝对值<2^2098，单乘积<2^4196。degree<=64的3d<=192项使任何部分和<2^4204；66个u64=4224 magnitude bits加独立sign足够。旧34-limb只作为算法来源复制为明确新66-limb源；旧机器码资格不继承。

## 完整图与存储界

本版MAX_N=1536、MAX_EDGES=16384、degree<=64、tick0..6、child>parent且child_tick=parent_tick+1。现成诊断实际最大单world1035是范围选择依据，不代表本核已消费真实数据。
最大input=384+64*1536+24*16384=491904B；
最大output=256+576*1536+4*536=887136B。
都低于原1MiB借用buffer cap。每call是一张完整图；多world/law/模型来源由未来typed host完整绑定。

## 已实现与未实现范围

只有3个buffer（graph、expected384、out）的新目标 hia_bellman_rawmass_f64_potential_v1。
独立 rational_bellman_bridge_design_v1 的完整Fraction/common-D与4-buffer草案不属于本实现；其中的精确Fraction floor比较也未冒领为本核功能。
本核支持lower/upper；不计算eta、floor/ceil、rho、高度、参考V或根间目标。未来值势准备必须核原Fraction到指定F64值势的精确可表示性，不能普通RN后沿用原网格证明。

root主定理8924 B /5755eeb93465414e5ca4d373d1b71b2218932c407b73dae0d32b3e45aae19a4b已独立静审。非dyadic零真实差可能不能由两侧包络证明，不能误判为真实损失。
新的36个固定case/36独立bigint reference资格计划另列。源码准备不等于native通过；source/whole-DAG/NDU/production输出仍全部固定0。
