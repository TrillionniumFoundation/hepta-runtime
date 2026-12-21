# 固定 Q147/H48 行构造器：源码与有限资格方法

## 本轮闭合什么

已完成的18117目标调用闭合了既定 inverse-add 阈值逆穿；9093调用闭合了保存半线的26-limb F32投影。其原 products、prefixes 和竞争阈值仍由原宿主生产器提供。本版拟用新的 HIA 行构造器产生这些缓存，把该依赖明确移到研究原生路径。

本轮只有源码、ABI和有限资格准备。原48、9093、18117均不重复；不读取模型body、不调用Actor、DP、梯度、投影或inverse kernel，不选择新部署候选。完整147族的聚合/allowed-set处理、生产owner/当前live profile支持和全输入机器证明不由本版自动获得。

## 一、来源和复用

原参考语义来自 shared147_inverse.py，SHA fcf41149a2abd946816a1e94f6cb3283c12ea2d77b5081538bbe0fb559c89ed4。顺序链是48个产品、以+0开始的48次逐项加法和末尾1次bias加法。

原研究F64编译器52件来自完整Library原包：
HeptaRuntime_Q147_F64_Functional_Gate_Execution_Preparation_20261220_v1.private.zip，
307195B / 8dc498739b1d857abd4af3fe2911cefdb2f5831ef2258a0a89fb86570f5bb6f7。
implementation SHA 1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275。
原88载荷已全SHA/CRC恢复；未导入编译器。
hiasse backend安装并恢复MXCSR的字节来自原机器lowerer；新源没有改动它。

独立参考复用已保留 exact_rounding.py：
5608B / efdd76e5abdbc3e1d29eb542524c3dcc1845b72052bbe047965855e6d1441d7e。
它以整数/Fraction计算RN64，保留运算零符号。参考的竞争比较直接比较2^-1074格上的有符号整数，未复制目标的按位排序key。此时未调用参考，也未实例化新fixture。

恢复期间Library helper首调用因绝对destination不符合文档在传输前拒绝；原错误已留存，随后仅改为文档规定的相对路径并正常恢复。其后环境offline发生在纯文本读取，不存在新的未知目标进程。

## 二、顺序算术与范围证明

设B=2^500。参数和固定终端绝对值严格小于B，|H|≤1。精确乘积的绝对值≤|w|。RN单调且w本身可表示，所以RN(wH)的绝对值≤|w|<B；负数按对称舍入同理。这个结论包含subnormal和signed zero。

prefix[0]=+0。归纳假设|prefix[k]|≤kB，则精确下一和在[−(k+1)B,(k+1)B]。0≤k+1≤49，每个(k+1)B恰可表示，RN单调保证舍入后仍在此闭区间。末尾bias也使用同一归纳。因此全部score绝对值≤49B<2^506。该范围完全有限，没有中间overflow。产品和累加在极小时照常使用渐进下溢。

每一个不同数值后继的步长远小于B，所以strict threshold也严格位于(−2^506,2^506)。该边界足以接到原inverse输入要求的|t|,|c|<2^508；但后续链自身的逐次来源/范围校验仍保留，不能仅凭本证明免除。

每一步独立mul再add禁止FMA。新有限矩阵包含(1+2^-52)(1−2^-52)先舍入1、再与−1相加得+0的例子，以区分融合运算。固定bias必须最后加，不能放在初始acc或变成49项不同归约。

## 三、竞争动作与阈值证明

移除target后只比较其余合法动作。按动作编号升序，仅遇严格更大的分数才替换，得到原first-legal argmax下的固定winner。±0数值相等，所以key比较先将两零合并；保存的word不被统一改写。

当target编号小于competitor，等分时target获胜，要求target_score≥competitor_score。当target编号较大，必须严格超过竞争分数；由于目标分数为binary64，严格超过等价于≥next_distinct(competitor_score)。此变换依赖完整合法mask和全部其他5分数，不能只拿Q1/Q2作局部比较。

非法target与sole-legal target走无阈值分支。该构造没有输入inner/outer allowed sets，因此不会错误宣称已完成allowed-set聚合或价值规划。

## 四、事务和接口

所有schema、binding、参数、全部状态检查在第一笔输出前完成。任何正常拒绝返回原始output全字不变。成功只在最后写done=1并返回0后成立；宿主还必须核全u64和完整页。异常前缀留作未知，不覆盖重试。

输出包括每状态完整6Q和三行各48产品、49前缀、bias和阈值元数据。原32-byte commitments由宿主从完整原件构造，目标仅比对trustedheader，不能鉴别caller自己伪造的header。来源、complete-checkpoint与generation绑定必须在外层执行协议中完成。

source-only连接器仅逐原字检查新cache与原保存cache，并返回原18117请求tuple。它不执行任何inverse，也不把保存的q当新native返回；原ChainProgress的实际suffix依赖机制保留不变。将来若新真实cache全同，才可在这一特定来源上复用既有下游证据。当前36合成门不完成该真实数据迁移。

## 五、拟一次36项有限资格

18语义例：零/tie、三个sole-target、先合法固定并列、非strict−0、strict±0、signed-zero产品、最小subnormal、正负半格even0/even2、加法parity、相消、非FMA、bias-last、48项±1、参数域边缘、N=319。

18拒绝例：magic、stride、N=0/320、短input/trusted/output、commitment/generation不符、reserved、NaN参数、参数达到严格上界、H>1、末状态末H为NaN、STOP−0、terminalInf、mask0/64。每个拒绝检查完整初始output不变；最后状态错误尤其验证没有先写前面状态。

仅36个新target调用与36个新独立reference。18正常例共336状态、1008行，恰48,384个mul及49,392个add；参考和目标各做这些新运算。阈值next_distinct最多1008次，参考Arithmetic.take总上限393,120；实际每个阶段另计。新factory1次。构造器内部helper不是额外宿主native调用。

全部输出与独立reference逐字比较，预定的关键word还和手写字面期望比较。最大N319例output832016B，仍小于foreign1MiB。新资格不执行源连接器的18117实际数据绑定，不新增旧inverse/projection调用。

数值环境：前后profile核x86_64、64bit、little-endian、glibc32B fenv以及MXCSR偏移28。保留默认和预先冻结非默认MXCSR初态下的实际前后比较；只设置本任务线程并完整恢复，禁止额外故障/进程异常路线。每例完整input/trusted/output/canary都保留，返回使用完整u64。

## 六、编译及成本准备边界

后继执行封套计划绑定原52 compiler完整原字、当前解释器/动态库/linker身份，1次assemble、2次emit（含compile内部第二次）、1次compile wrapper、1次linker版本读取和1次实际link。唯一source_text文本生成要先获单独准入或明确计入新合同，不能把草稿当已经生成。

初步资源保持有界：worker CPU45/46秒、父子CPU终门46秒、worker alarm55秒、parent wall60秒、AS1GiB；worker每文件4MiB，父归档每文件32MiB，总输出32MiB。具体绝对路径、文件逐项上限、完整所有源/host pins和唯一claim/request仍待正常环境恢复后冻结。当前没有可执行的已准入请求，不以这份方法替代根审。

instrumented reference/target局部计时、wholeworker与父wait4分别记录；重叠的成本不相加，低分辨率零不代表无成本。输入恢复、编译、参考、目标、全页I/O和父收集都要分别保留，不能只报目标循环时间。
