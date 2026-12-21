# HIA 整数小商与受限有理数 F32 投影：源码和证明边界

本版交付两个真实 HIA 入口的源码，不调用 Rust `weight_linear_forward` 代替
HIA。现有 Python `f32_direct_projection.py` 已通过21组资格；其1664位容量
说明没有附带已执行的26-limb原生实现。本版先完成128位小商及64位有理数乘
显式二进制尺度的投影核心。它是一条有用但较窄的移植接缝，不能声称全部147族
的1617位分子/1075位分母已经原生化。

本阶段只有源码作者脚本的一次文本生成和 Python AST 语法读取。没有 import
参考程序，没有 HIA parse/verify/emit/link，没有 fixture 求值、目标调用、
模型、Actor、DP、BFS、梯度或新候选。52项有限资格矩阵是待审的下一合同。

## 1. 两个 limb 上的精确小商

记B=2^64，N=nh·B+nl，D=dh·B+dl。先拒绝D=0。算法从k=24到0考察D·2^k。
若它超出128位，则它必大于N，直接跳过。否则按高字、再低字进行无符号比较。
在k=24时发现N≥D·2^24立即拒绝商容量；通过这一关后，只对k=23..0做减法。

当本轮余数R不小于待减量T，低字用显式模2^64减法，借位为原低字Rlo<Tlo；
高字计算Rhi−Thi−borrow并用同一模语义存储。整体R−T非负且小于2^128，因此
这个二字结果是精确的整体减法，不是有符号饱和或舍入。置位的商位每个最多一次。
结束后有N=qD+r、0≤r<D；对有效入口q<2^24。输出只需要q和r是否为零，正好
支持向上/向下的F32格点投影，不需要向宿主回传任意大整数。

高字移位溢出的判断发生在使用移位结果前。所有实际位移计数都在0..63内；k=0
专门直通原D，避免求shift64。循环参数left严格从25降至0，最多25个商位检查。
这给出源级终止论证；它不是目前live的acyclic机器证明。

## 2. 受限输入仍覆盖完整 F32 指数范围

输入阈值为v=(−1)^s(N/D)2^e，0≤N<2^64，1≤D<2^64，−512≤e≤512。
e来自11位字段的明确有界编码，而不是宿主浮点或默认解析。N=0单独处理，符号
位不改变数值零。N>0时，用最多两个64步整数bit-length循环和一次精确同长度
比较求t=floor(log2(N/D))，所以−64≤t≤63。

实现保存t+64，再与e+512相加；其code值恰等于t+e+576。code<427意味着
0<|v|<2^−149，code>703意味着|v|处于最大有限F32以上的binade。两者在任何
放大操作前分别进入零/最小subnormal或范围外支路。code=703仍需检查该binade
末尾，不能把所有指数127值都当有限可投影值。

其余情形设格点指数g=max(t+e−23,−149)，需要求
q=floor((N/D)2^(e−g))及精确余数是否为零。令a=e−g。有：

- a≤23−t≤87；
- 如果a<0，则−a≤t≤63；
- 如果a≥0，则N·2^a<D·2^24<2^88；
- 如果a<0，则D·2^(−a)≤D·2^t≤N<2^64。

因此两个待除整数均可放入128位，真实商小于2^24，不需要26个limb。放大后的
分子最多88位，绝不是把一个任意64位数无条件左移87位后截断。源码按s=0、
1..63、64..87三种情况构造两个字；证明与显式checked/wrap指令共同限制语义。

## 3. 严格端点、范围外和零

正幅值的下格点为pack(q,g)，上格点为pack(q+[r≠0],g)。subnormal、最小normal、
2^24商进位和binade跳变在同一pack函数中显式处理。若最高binade中的q=2^24−1
且r≠0，则真实值超过maxF32，先走范围外分支，不能把向上进位打包成Inf。

对正阈值，GE闭端点取正幅值上格点；对负阈值，取负的幅值下格点。r=0等价于
阈值恰落在所选有限格点，所以GE开端点仅在此时把numeric rank增加1。N=0另有
明确闭/开分支。LE由rank的数值反射得到：floor_rank(v,c)=M−ceil_rank(−v,c)。
零仅有一个numeric rank，因此反射、strict比较不会产生正负零两个相邻格点。
这里只返回区间，保留原parent的−0存储字需要另一个存储选择层，本版没有实现它。

最终区间与原输入[lo,hi]相交。空集有唯一专门编码；输入非法、范围外阈值导致
空集和内部不变量拒绝是三种不同结果。native返回u64全字，不允许ctypes默认
i32截断，更不能只检查“非零就是成功”。

## 4. 与已资格 Python 算法的关系

W的原算法面对大整数N/D，先做精确全范围门，再选binade、小商和格点。本版保留
这个数学分解及开闭端点语义，但输入是显式较窄的N/D·2^e，二字小商用新的有限
移位/借位实现，不能继承21项Python资格。新的独立参考使用完整Python整数，
通过numeric rank二分及精确交叉乘法比较阈值；它不复用native的binade选择、
小商或pack算法。两种算法的数学结果必须与52个预先固定的字面边界分别一致。

原输入若不能无损表示为两个64位量加尺度，则未来adapter必须拒绝。本版没有
实现因子约分/宽分子解析、26-limb ABI、所有147族metadata admission或原位参数
编辑。这里没有声明真实Hepta的逆像已通过本入口。

## 5. 实际语言与执行接缝

固定主线为Hepta@a2bc7dd6d479ca667098b83bc4c9fcce87e92580。已读其assembly
frontend、v9 catalog、program的closed SSA/export规则和direct emitter的
scalar wrapper。源码使用其v8可表达的整数/布尔子集，写明两个public exports。
六个函数、55个block、242个typed operations均来自文本清单，未通过HIA verifier。

live profile读回是v8，external scalar integer/bool、至多一个结果；internal
call/buffer可用，通用浮点不在该profile。本版不用浮点或指针，public形状与scalar
ABI一致。但是目前live后端describe原绑定任务曾明确缺解释器退出127，不能把可读
profile叫作当前可执行服务。后续只能冻结隔离研究编译闭包、当前host/linker及原
源码后申请一次有限资格，不更新安装、权限、生产pointer或Pocket4。

独立机器refinement的现有profile仅1个无符号acyclic函数、6参数、64ops、16blocks。
本版有loop与call，超出该证明域。finite-case agreement不能升级为all-input
机器正确、语言整体正确或资源常数时间证明。源码整数正确性与ELF功能证据必须分列。

## 6. 下一有限资格与完整证据

计划是16个小商case加36个投影case（含5个真实输入拒绝），每项一次独立参考、
一次目标调用，总52/52；不直接调用4个内部helper。拒绝与成功都保存完整u64。
case包括128位借位、移位溢出比较、商bit24、正负零、subnormal半格、minnormal、
binade进位、maxF32两侧、严格端点、窄原域和metadata拒绝。内部不变量错误不靠
篡改私有helper来“覆盖”。

待冻结构建为1次assembly/Core准入、1次显式emit及compile内部1次重emit、1次link。
每次调用前保存durable intent，调用后保存全返回与独立期望；若未知则保留前缀，
不自动重跑。完整编译/ELF/case/request/资源合同未冻结，本版没有可执行请求。

拟维持CPU45/46秒、wall60秒、AS1GiB，证据不超过8MiB，单文件不超过4MiB。
这个资源封套是下一版计划，不保证尚未读齐的编译闭包一定完成；准确host、工具、
源闭包、link计数、实际文件界限及控制层artifact上限须在准入前固定。当前全部
模型质量、NDU收益、部署准入和通用权重空间规划完成标志均为false。
