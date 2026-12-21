# 原始质量乘 F64 势函数：53×53 位乘积生成器独立静审

审阅范围仅为现有源码，不 import 生成器，不 emit/编译/native/reference，不读取或执行新模型数据。
目标原件 rawmass_product.py：2515 B，SHA256 e914c511bf2a70afa6eac1cad0fc34ff621508765cf196edf7c849f17a7a5f13。
同时静读 rawmass_layout.py、rawmass_support.py、rawmass_signed66.py、limb_primitives66.py 及 builder 的 checked add/mul 映射。
结论：在输入两个有限 F64 原字、caller保证独立合法输出槽/缓冲区的前提下，
该生成器的数学分解、u64 中间界、移位范围和符号零处理未发现阻塞。
这是源码与算术证明，不是运行资格；完整行/entry/来源/资源仍须其各自审阅。

## 精确53×53乘法

设两个非负有效数 a=a0+2^32 a1，b=b0+2^32 b1，
0<=a0,b0<=2^32-1，0<=a1,b1<=2^21-1。
四项 p00=a0b0<2^64；p01,p10<2^53；p11<2^42。
t=p10+(p00>>32) 的最大值不超过2^53-2^21-1，故严格小于2^53；
middle=(t mod2^32)+p01 不超过2^53-2^21，亦小于2^53。
high=p11+(t>>32)+(middle>>32)<=2^42-1，完全在u64内。
low=((middle mod2^32)<<32) OR (p00 mod2^32) 的两段位互不重叠，
前者不超过2^64-2^32，因而该显式移位本身也不丢位。

把 p00 的高32位并入 p10，再把 t 的低32位与 p01 合并，
精确恒等式为 a*b = low+2^64 high。不存在遗漏进位或double counting。
builder.add/mul使用checked操作，这些上界保证合法输入不因算术溢出失败。

## binary64统一整数格与容量

有限原字指数域E∈[0,2046]。E=0取m=fraction、shift=0；
E>0取m=2^52+fraction、shift=E-1∈[0,2045]。
其精确实数为 sign*m*2^(shift-1074)。
非正规分支的E-1采用wrap但被select丢弃，不以这个暂存下溢数作为移位量。

乘积在2^-2148格上的非负整数是 (a*b)<< (shift_a+shift_b)。
有效数乘积位长至多106，shift至多4090，因此完整幅值位长至多4196。
66×64=4224是幅值容量，符号另用8字节，不能把符号位扣入幅值。
最小subnormal乘最小subnormal对应整数1，不发生硬件F64下溢；
最大有限数对也完全落在4224幅值位内。
移位 helper 的高整limb与余数位检查可拒绝真实越界；本乘积域给出其不会越界的上界。

## 符号、零和调用前提

原两个sign bit异或只为0/1。bellman_set_sign检查完整66limb幅值，
若幅值为0则强制整数符号0，否则使用异或符号。
因此正负浮点零都表示同一个精确整数零；这是精确实数算术身份，
不声称保留硬件F64乘积的零符号或复现其舍入结果。
输入非有限值先由finite guard拒绝。输出必须由caller保证在缓冲区边界内，
两个初始limb写入与全66limb原地左移的dst别名规则需由完整ABI负责。

本审阅未证明整行Bellman语义、原始质量归一化条件、全DAG闭包、
源绑定、失败行持久化、CPU界或部署/NDU资格。
更不能以该有限dyadic乘积模块直接代替固定177中的任意非dyadic Fraction值。
