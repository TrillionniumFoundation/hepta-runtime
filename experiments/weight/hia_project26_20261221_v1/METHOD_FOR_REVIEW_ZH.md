# HIA 26-limb 精确 F32 投影：实现与有限资格准备

## 1. 这一步实现什么

上一轮52项实际通过的两个scalar入口只接受128位小商和N64/D64乘二项幂。all147解析逆像的一般分子最高1617位、正分母上界2^1075，不能截去高位放进旧入口。本版以26个u64 limb保留完整1664位幅值，sign独立，直接计算有理半线与有限F32秩域的精确交集。它提供参数域操作，不选择一个权重，不计算模型、DP或NDU，不接生产owner。

代码在HIA中完成位长、移位、比较、借位、小商和秩映射。Python只编写文本、未来负责字节绑定/独立bigint参考；不能把宿主参考的输出当作原生实现。本阶段仅源码准备和AST语法读取，实际HIA解析、机器emit/link、reference、target均为0。后续文本生成单独记录为source generation，不能计成机器发射。

## 2. 容量证明与必须先做的范围门

设N为非负幅值，D为正分母，输入满足N<2^1617、D≤2^1075。D包含端点时有1076个有效位。F32最大有限实数为F=(2^24−1)2^104=2^128−2^104。

先在临时槽中形成D2^128和D2^104，再做完整limb减法得到M=DF。前一个临时量最多等于2^1203，需1204位；相减后的M严格小于2^1203。若N>M，直接返回对应符号的外域边界，不对这个可能1617位的N继续左移149位。

通过此范围门后N<2^1203，故N2^149<2^1352，最多1352位。26×64=1664位有明确余量。用N2^149与D比较即可判断是否严格小于最小正subnormal；N=0在此之前单独处理，不进入log2。

位长差对齐只把较短整数移到较长整数的最高bit位置。若较长位长是L，对齐后整数仍少于2^L，不会因为移位量大而丢高位。shift helper仍在首个store之前验证 `bit_length(source)+shift <=1664`，且要求不同槽；零源单独允许移位后保持零。实现没有先wrap大整数再比较的路径。

## 3. 精确binade与24位商

范围内且不小于2^-149时，e=floor(log2(N/D))∈[-149,127]。先取bit_length差，再比较一次对齐整数，必要时减1。用无符号编码e+1664传递，合法范围1515..1791，不依赖机器有符号右移。

取g=max(e−23,−149)∈[-149,104]。若g≥0，dividend=N、divisor=D2^g；否则dividend=N2^-g、divisor=D。这是对同一精确商按F32栅格换尺度，没有舍入。由e定义及subnormal分支得0≤floor(dividend/divisor)<2^24。

restoring division固定考察k=24,23,…,0，共25步。bit24只检测商容量错误，正常商位只在23..0设置。每步完整形成divisor2^k、从高limb比较，满足时从低limb执行两段借位减法。最终余数全部26字参与sticky判断，不截断为低字。最大比较临时量D2^(g+24)≤2^1203，可能需要1204位，仍低于1664位。

逐字减法使用 `t=(a-b) mod2^64`、`v=(t-borrow) mod2^64`，下一借位为 `(a<b) OR (t<borrow)`。这是一bit借位；两个条件不会造成需要两bit的借位。caller只在完整比较a≥b后调用，最终借位应为0，否则显式内部拒绝。

正阈值ceiling取q+sticky，负阈值ceiling取负的magnitude-floor q。只有余数为0且开端点时，再将**数值秩**增加1。LE/LT由M_rank−ceil(−threshold)得到。±0合并只属于数值域，不选择后续checkpoint里存储的零字。

## 4. HIA实现与字节事务

主入口是3个borrowed buffers、6个native u64参数、完整u64返回：input480B、output64B、workspace1040B。新程序使用固定Hepta主源a2bc7dd6…的primitive v9 u64 LE load/store，以及独立opt-in direct borrowed-byte wrapper。它没有改live scalar profile，也没有进入live的64ops/无环单函数refinement范围。

input先检查实际长度、固定header、control、rank域、N/D完整容量。N和D均为26个低limb在先的u64。所有preflight失败发生在任何mutable store之前。之后清零workspace并复制输入，固定五槽彼此分离。范围/除法的scratch全部原样保留；没有借调用者布尔字段判数学成功。

正常完成时output写完整8字，DONE最后写。内部算术拒绝只留下partial workspace、不写output。ABI的地址范围/别名检查不证明任意指针有效，host仍承担分配活性、不可变input、精确size和不重叠责任。本轮不设计或执行进程异常/故障注入实验。

两个旧scalar helper的生成函数全文原字复用：ip_bitlen64与ip_pack_positive_grid。由于没有nominal exports声明，固定编译器会把它们也导出；完整预期ELF是这两个scalar symbols加wsp_f32_project26，共3个。有限门只外部调用后者。不能把“一个目标入口”写成“一个ELF export”。

## 5. 独立参考和新56项有限门

独立数值参考不复用binade/limb除法，直接对完整F32秩用最多32次二分，并以Python bigint交叉乘积比较精确N/D；这里大整数可以超过1664位，它是独立参考，不偷换HIA容量。workspace期望另用闭式整数式计算最终N/D/T/U/R，grid情形一次bigint divmod，不逐limb模拟目标carry/borrow。将分别记录这两类参考成本。

固定56项：16条跨1..16个limb的“略低于1”比值、24条宽端点/符号/零/subnormal/maxfinite/外域情况、16条preflight拒绝。原始wire、字面rank期望、reference完整output/workspace、native完整output/workspace、canary和每次durable intent都要保留。输入及target参数不由前面结果挑选。成功、空集和拒绝分别解释。

这些是新ABI的有限功能用例，不重复旧52请求，不是全输入机器证明。输入/输出的全部bytes与canary比较、实际三符号集合、完整wrapper u64返回和原件终态都需在具体driver合同中绑定。尚未执行cases()、reference()、HIA parser或native，因此目前不能报告56通过。

## 6. 资源与下一准入

拟延续单次资格上限：CPU45/46秒、子alarm55秒、wall60秒验收、AS1GiB、单文件4MiB、完整原件8MiB；具体父worker/host/compiler闭包和请求未冻结，不在此启动。仅1次文本assembly、2次机器emit（compile内部1次）、1次shared链接和56次reference/56次target；scalar helper外部调用、旧资格、模型/Actor/DP/训练皆0。ld版本查询与shared link分别记录，完整imports/exports和真正CPU以实际结果为准。

输入/预期/输出/workspace原字的固定主体小于192KiB；编译源、Core、ELF及日志另占独立预算，不能因主体小就省略上界。每个shift最多26次位长扫描和26次写入；division固定25轮，不存在由数据控制无界搜索。全输入普遍正确性仍需形式化证明/机器refinement，有限case不替代它。

本版先提交完整源/ABI/参考/字面例供静审；再冻结一次有界文本生成、完整compiler/host与实际driver。当前无须占用Colab做数值试探，也不更改既有科学请求或UNKNOWN前缀。
