# PRICE 上游几何审计：两个明确研究族（待批准，尚未执行）

## 范围与输入

只使用原32个PRICE训练行和原40个ACT保护行的 PRICE scorer.1 输入 X，每行[1,7,768] F32。ACT40保护矩阵必须含全部40×7个PRICE选项输入列，再追加训练七选项均值的总体平均 mu_bar，形成768×281矩阵A；**它不是ACT0的772维输入**。ACT通过 PRICE→softmax的4个统计→ACT0间接依赖评分头，pooled部分另行冻结。

原源：scorer=LayerNorm768→RowLoRALinear(768,768)→GELU none→RowLoRALinear(768,1)。保存X已是LayerNorm输出。原LoRA forward没有额外scale参数，本协议scale固定为1。原W1只开放输出行0..3、A_lora[2,768]、B0[4,2]。

本事件不运行任何Linear/GELU/完整head/encoder，不读取480激活或标签，不生成候选checkpoint，不拟合标签，不选alpha/半径/梯度步数。4个微型人工几何事实和真实几何分别计数，不能把本事件称作模型质量实验。

输入155文件、6,706,223字节；包含72个X、原receipt/清单、原完整parent W1、逐字恢复的base W1、bias、原9988字节adapter与源码见证。标签仅存在原receipt，不由计算路径提取或优化。原base来自完整parent的不可编辑行与独立保存的0..3 base行字节拼接，未减BA反推。

## 理想图与数值表示

原F32存储字精确提升为F64；W0定义为base + E B0 A0的F64计算，K=E B0。这里是理想因子图的F64几何，不是把NumPy矩阵乘法冒充原Torch F32合并矩阵或未合并前向。原F32effective准入门不在本次执行。

训练32的第j选项均值为mu_j，总平均mu_bar。C的7列为mu_j−mu_bar。理想实数中rank(C)≤6。A为上述保护列；P_A为其列空间投影，R=(I−P_A)C，T=W0 C。偏置固定，因此在理想零和对比中不进入T。

## 家族A：保留原4行/rank2、固定B0

只允许A_lora改变，B0/scale均固定。设P_K=K K^+，则受保护最小残差、最小A增量范数的代表为：

    ΔA_lora = −K^+ T R^+
    ΔW_A = K ΔA_lora = −P_K T R^+
    残差 = T − P_K T R^+ R

这是有限输出列空间与受保护输入子空间的双侧最小二乘。不是全层选项偏置必然消除。保存输出不含候选A0+alphaΔA，只含单位方向与几何诊断。

对于输入方向r=rank(R)≤6，A_lora系数维数2r；如果K降秩，实际有效维数为rank(K)×r。将来梯度对照必须使用同一输入基/固定B0/半径，不能改变B来扩大训练方的空间。

原rank2指实数因子表达：B0(A0+alphaΔA)代数秩≤2。舍入后的F32effective矩阵不一定有exact algebraic rank≤2；实际准入要靠原schema、原因子图、effective norm与输出保护，不能用无容差秩检查替代。

## 家族B：独立完整W1低秩增量研究族

允许所有768输出行修改，取

    ΔW_B = −T R^+
    残差 = T − T R^+ R。

若T=T R^+R，在理想实数中可完全消除训练选项预激活均值差；否则只给最小残差。增量rank≤6，不是说整个候选W1只有rank6。这个家族必须有独立研究artifact/profile，不能继承原4行/rank2、旧9988字节结构、原4096 native-delta约束或生产准入。

保存低秩左因子与R的保留U基，便于后续冻结单一候选；本次不写任何新的模型权重文件。

## 固定SVD与浮点限定

真实审计恰好4次thin SVD：A[768,281]、C[768,7]、R[768,7]、K[768,2]。全部singular values保留。阈值为

    128 × eps64 × max(matrix.shape) × reference_scale

A/C/K的reference_scale为其最大奇异值；R取max(smax(R),smax(C))，避免把大投影相减后的机器残差当成可放大方向。C/R若该阈值给出超过6的数值秩，保留失败并停止，不事后改阈值。这个选择会截断弱方向；结果仅关于固定数值子空间，不能据此宣称精确实数不可行。C列和残差、R对A基的残差、R基对A基的残差和投影公式/显式乘法差都单独报告。

不执行默认pinv的隐藏SVD，不执行matrix_rank，不对768×768增量再作SVD。4个人工事实各调用同一核心4次SVD，总16个小SVD；真实4次另计。人工例覆盖可达、输出不在K空间、输入完全被保护、B0列相关时最小A范数。未使用随机输入，尚未执行这些人工例。

矩阵乘法以源码wrapper记录started/completed；范数、mean和elementwise运算不假称为native kernel精确调用计数。显式算法RNG调用为0；NumPy导入内部初始化的native RNG不做动态计数，也不夸称框架所有初始化都为0。

## 范数中心与应报告内容

最小增量||Δ||与部署parent中心预算不同。令E0=W0−Wp；报告每家族：

    ||Δ||F
    ||E0+alphaΔ||F² = a alpha² + b alpha + c

其中a=||Δ||F²，b=2<E0,Δ>，c=||E0||F²。Wp来自原实际parent F32 snapshot。另保留原三层norm来源，说明其它两层已有差量；不在本次执行原Torch norm，也不把F64代理值宣布为准入通过。

还报告目标剩余量、完整ACT40 X及mu_bar保护残差、家族A输出不可达项与输入不可达项、正交分解数值误差、单位方向范数、全部谱和截断阈值。没有训练/480命中数、CE/Brier、收益或p值；单纯消除选项均值不保证GELU后均值、分类或NDU改善。

## 运行入口、资源和身份

准备的是原本地Python3.12.16 / NumPy2.3.5数值文件身份。203项文件、65,674,079字节按实际文件体预先哈希；含全部安装NumPy .py/.so与numpy.libs、threadpoolctl源码、Python ELF和libc/libm。并非完整OS/硬件闭包。运行时两遍完整文件体hash，要求单核affinity、全部BLAS线程1、FE_TONEAREST、NumPy映像都属于清单、无Torch模块或GPU设备描述符。

建议合同CPU30/31秒、完整owner墙钟60秒、AS1GiB、RSS512MiB、输出4MiB/单文件2MiB、启动空闲256MiB。当前协议无release，0导入资格/人工数值/真实SVD。当前cloud GPU在其它已授权工作中；这份准备不假称在Colab/Kaggle执行。私输入原始大小低于此前CPU私输入8MiB限额，但cloud的Python/NumPy镜像不同，不能直接借用本地profile，若迁移须独立冻结其实际数值环境。

owner继承已完成保存概率事件的进程组/CPU/输出/身份监督，改为唯一新geometry key。失败/UNKNOWN不自动重发；完整保留已开始/完成计数与阶段。只有root单次release、最终source/input/profile/协议及Library冻结完成后才能首次启动。

之后由root按几何结果冻结半径、alpha和同参数空间梯度预算，才进入真正的原图前向对照。480仅作为已经曝光的固定历史描述域，不因本次未读而恢复成fresh holdout。
