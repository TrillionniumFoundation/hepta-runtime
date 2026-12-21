# 固定149行见证对真实语义特征的敏感性：完整准备合同

当前仅准备，不执行任何真实特征数值、对偶列求和、LP、MILP、模型、Actor、argmax或DP。旧结果不重跑。177世界全部已经曝光；这不是盲预注册。

## 1. 精确问题与已有结论

本线固定R3表示和Belief，旧49世界保护939b31f355c84f9ec7ab25ab64572f0f62a2737e6295526b6e59968f9ef00aff，已曝光Fresh6的128世界保护57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156。总76,522状态、47,496个原H49加mask组；不要与另一研究线177世界/76,984状态混用。

B诊断已证明这47,496组的共同安全交集非空，原组仅属于单个baseline。原固定动作F_B与baseline压过不安全动作的C_B均已在理想共享Q147族中被精确排除。C_B固定149支持的新Bareiss事件已经完整成功；旧C_B数值事件的UNDECIDED及45秒未完成记录保持。

这些结论没有排除S_B的其他安全见证，也没有排除额外语义特征的扩展族。本文分别写C_B(Phi)和S_B(Phi)以避免混淆模型族。此诊断保留旧C_B的全部原比较、baseline见证、strict tie标记和原乘子，仅追加可编辑特征列。

## 2. 已核实的真实可观测量

原source joint_deploy.py，4,445B，SHA c91ef40c484000e2a2b923425467c03fbbfb4e15a1f54856f6c850f9242c8e26，来自B完整私包并与旧输入清单一致。三个模型的metadata都是joint-policy-v1、family=renewal、n_grid=31、public_dimensions=43、head_dimensions=[85,48,4]。原输入85维由public43、mass33、bank9组成，H49是48个tanh隐藏值加单位偏置。

原predict输出三个continuation分数以及固定终止分数[0,1-2p,2p-1]。动作1/2/3对应三行可编辑Q，0/4/5固定。p来自独立固定Belief输出经sigmoid；Q编辑不会改变它。此诊断直接使用已保存q[5]的F64词，不将理想2p-1冒充原舍入结果。

renewal分支bank按三个horizon拼接，每个horizon有阈值(-0.5,0,0.5)的越阈质量。horizon为min(tick+1,6)、min(tick+2,6)、6。因此bank[1]是下一步的零阈值越阈预测，bank[7]是终点的零阈值越阈预测。state.tick和固定6步终点可直接由原源码确认。tick计数不是物理时长；public.duration可变，本文不把它称作六个时间单位。

未确认本合成任务有实际bid/ask spread字段，所以不引入“价格spread×时间”来冒充已有特征。也不把本线renewal bank与另一HCSN八cell的年龄队列布局混为一谈。

## 3. 一次固定特征目录

所有feature函数只接收tick、原q[5]、原bank[1]、原bank[7]，不接收world ID、state ID、old/new标签、baseline名称、action标签、价值或优势。身份字段只用于证据定位，不能进入候选的运行时输入。

固定六列是：

| 列 | 定义 | 地位 |
|---|---|---|
| 1 | 1 | 已存在H49偏置的重复负对照，不计新表达能力 |
| b | 原q[5] F64词 | 固定Belief决定的有符号终止分数 |
| tau | (6-tick)/8 | 剩余决策步数，使用精确二进制缩放 |
| d | RN64(bank[7]-bank[1]) | 终点与下一步预测的差 |
| bt | RN64(b*tau) | Belief与剩余决策机会的二阶交互 |
| dt | RN64(d*tau) | 未来预测变化与剩余决策机会的二阶交互 |

每个乘法/减法在明确的CPython binary64、FE_TONEAREST profile中单独执行，结果立即保存原F64词。随后用这些已产生词的精确有理数解释构成E；对偶求和无浮点容差。整数tick除8准确。它不是未舍入理想实数乘积的证明，也不是HIA/不同BLAS前向的资格。

不先假定bank落在[0,1]，只要求原词及新增列有限。是否落在概率语义范围作为描述字段保留，不据此变更特征或放宽门。E的精确必要界无需该概率范围假设。零的符号对有理数列无影响；原word仍保留。

预定只报告五个目录子集：重复偏置、b/tau/d三个一阶列、bt、dt、五个新列合并。一次计算得到全部结果，不据结果增加列、变换尺度或重选支持。每个实际新feature对三个continuation通道各一列；两种交互合计6个额外系数，全部五列合计15个。没有证明这两个交互是全局最少或必要特征。

## 4. 对偶方向、物理参数与预算

原未缩放系统为D x<=b，x=(z,t,eta)，t>0，真实原Q=z/t。既有固定y满足y>=0、y^T D=e_eta^T、y^T b=0。扩展同一比较系统为D x+E v<=b，则

eta+(E^T y)^T v<=0。

令c=E^T y。若v=t theta，则

eta/t<=-c^T theta<=rho*||c||_*，当||theta||<=rho。

因此真正的原分数严格间距是eta/t，不能把归一化eta或者v的球半径混作实际新权重预算。逐坐标预算|theta_j|<=rho_j给上界sum rho_j|c_j|。统一L-infinity参数预算的对偶是L1；Frobenius/向量L2预算的对偶是L2。

为新feature f及continuation通道a，原row比较desired与other的系数是
E_i,(a,f)=(1[other=a]-1[desired=a])*phi_f(s_i)。
原row方向是score_other-score_desired；此处没有换号或引入新的rhs。

若某固定列集c全为精确零，则这份既有y直接排除该扩展C_B的任何正严格间距，不需要新LP。若c非零，只说明旧见证对新列敏感；不保证扩展系统有解、预算内有解、S_B可实现或根价值提高。非零说明这些列至少在该支持上不全落在原Q及t列所张成的空间；不要把包含eta列的满矩阵列空间用于此解释。

重复偏置控制的三个c必须全为精确零，因为H49已有单位列且旧y消去对应原Q列。这是原已验证恒等式的一个派生核对，不是重求原y。

L2上界用128位dyadic向上平方根：k=ceil(2^128 sqrt(q))，报告k/2^128。实现以整数isqrt与原有理数平方不等式核验。参考实际间距固定为2^-20，仅用于把必要参数下界写成m/||c||_*；它不选择未来训练阈值或NDU目标。L2使用分母的向上界，得到保守的参数范数下界。所有精确量存hex分子/正分母，显示近似不参与门。

## 5. 本次唯一计算与输入

输入仅两份已经成功保存的完整旧归档：

- B完整证据48,108,256B，SHA00853c68d03d866aeae01e63a5fab2f7b3ec6d28dd9235368f45a1703809bd35，1002成员。
- fixed149完整证据1,066,251B，SHAc24eff863db2c1805478e903a3f54d4505433585f47cbcccd741e2faca6a5ecb，62成员。

原fixed149 RESULT、owner、proof、149权重和原未缩放row绑定全部沿用，完整archive及成员清单SHA验证。不会重做Bareiss、旧179461矩阵或149坐标原恒等式；旧完整证明作为已验证输入引用。所有原149行与乘子保留，零乘子也不删除。只对其中涉及的至多149个state读取原tick/q/bank；按world逐个缓存，避免常驻全部世界或Fraction矩阵。

最多149次特征计算、149次减法、447次binary64乘法（含tau缩放）、固定2682个通道×feature乘子项。0新H49/head/Actor，0argmax，0优势代入，0value/occupancy DP，0LP/MILP/支持搜索，0新model/candidate，0RNG/world。读取q仅提取固定q5，未计算学习到的Q分数或策略。

全部E^Ty、原支持定位、feature原词和逐state证据保留私有；公开仅目录定义、各固定子集的必要界、成本和结论范围。不得发布模型/原状态/乘子数组。

## 6. 资源、持久化与失败

一个本地CPU，预定worker60/61 CPU秒、90wall、1GiB AS、512MiB RSS；owner15/16 CPU秒、120wall、512MiB AS、128MiB RSS；子等待105秒，最终可相加CPU<=75秒。owner只在Popen成功后降低自己的CPU/AS上限，先验证子进程继承硬限足够。worker在任何特征算术前设自身限制和父死亡信号。它是受控进程组加pdeath，不伪称有总CPU cgroup。

单文件4MiB、worker总输出12MiB、每日志1MiB、free至少128MiB。必须保存最终ROOT_RELEASE与prelaunch包后才执行。最后日志长度、完整source/runtime/input身份以及实际CPU/wall/RSS验收保留；失败不换key、不重放、不换支持或特征。恢复旧archive是纯I/O，单独计费。原C_B未定和fixed149成功均不回写。

## 7. 下一构造的边界

这一小诊断回答“这些真实状态信息能否触动既有baseline-witness冲突”。它不会自动触发候选求解。另一个准备文件规定S_B安全见证替换及原Q147一次构造，并说明若未来增加2个或5个特征，模型族分别变为Q153或Q162；这属于结构扩展，现有Joint196 owner/native身份不能直接沿用。所有质量准入仍要求原两law完整根值与旧49收益保留，不把margin或范数改善当NDU。

