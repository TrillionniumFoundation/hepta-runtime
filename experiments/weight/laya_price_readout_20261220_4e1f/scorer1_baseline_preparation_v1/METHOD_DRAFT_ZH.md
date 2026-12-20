# scorer.1 原路径 CPU NOOP 资格与下一步可达性设计

## 当前状态

本包只有准备与只读身份核对，0次新增模型/head/GELU前向、0次拟合、0次encoder、0次远端启动。协议将为DRAFT_AWAITING_ROOT_REVIEW；没有ROOT_RELEASE，也不能由本包自行授权运行。此前PRICE Phase A的24臂和全部失败历史保持不变。本次是新的基线资格事件，不是旧Phase A或GPU480捕获的重试。

唯一拟议key为wsp4e1f-price-scorer1-baseline-qualification-v1。实际执行前需root审阅合同、源与身份，再冻结独立release、Library、create-only staging与逐字回读；失败后不重试、不改容差、不更换数值影像白名单。

## 原输入与参数绑定

使用原72行固定捕获的scorer.1输入，每行1×7×768。该输入已是原LayerNorm输出；不重跑encoder、Transformer、LayerNorm，不反推GELU，不构建完整模型。32 PRICE行与40 ACT保护行的顺序、身份及7个有效marker仍由原固定72 loader验证。

原504必要张量已逐字核验：每行scorer1_input、scorer3_input、PRICE logits、ACT input、ACT2 input、ACT logits与marker mask。原捕获保存GELU后的scorer3_input，未保存旧pre-GELU；新事件会真实运行原层得到并保存此次pre-GELU值，不伪称旧捕获。

沿用原973项输入manifest和完整9张量head snapshot。完整768×768基座重建只做字节拼接：原parent effective矩阵中，RowLoRA不能改变的764行就是原frozen base；editable0..3四行替换为独立保存的原base四行。不得从parent减去浮点BA、零填充未读取行或用4行假造全矩阵分母。FULL_BASE_RECONSTRUCTION.json将以纯字节拼接独立给出完整base和bias SHA。实际构造后必须逐字匹配。

原adapter全部六个A/B张量恢复到原wrapper。构造器原有随机初始化仍按R7顺序发生，随后由冻结权重完全覆盖；原CPU默认seed、前后state SHA与原源码3个局部Generator seeds均记录，动态native RNG调用数明确null/unobserved。没有Kineto，不关闭GPU FD。

## 唯一执行图

逐行执行原RowLoRALinear.forward的scorer.1：base linear加原两层A/B linear，经原index_add写入4行；接原common.py中DecisionModel.__init__的nn.GELU()；再接原scorer.3未合并路径、原squeeze/float及7真marker mask。

准备代码只静态抽取GELU AST；执行时确认整个原scorer定义恰为LayerNorm、Linear、GELU、Linear，再编译原GELU表达式。实际类必须是Torch GELU，approximate为none。原始源码与已绑定Torch GELU Python来源均受SHA合同约束。

仅对原40 ACT保护行，用新NOOP PRICE logits和原保存pooled输入运行已有ACT tail，保留原softmax/statistics/ACT0/GELU/ACT2和v2研究门。

不执行merged effective-weight路径、不重算norm、不创建新adapter、不拟合calibrator，不比较新训练loss或宣称能力改善。原head参数前后逐字hash相同是成功必要条件。

## 固定兼容门

全部72行GELU后表示和原始PRICE logits使用：
abs(new_word-saved_word) <= 32 × 2^-23 × max(1,abs(saved_word))。

全部72行原始PRICE argmax必须相同。原40 ACT行的两个logit使用同一容差，原v2研究recommendation必须相同。保存所有行明细；普通兼容失败仍完成预定72行，再整体拒绝。身份、CPU边界、未知映射、非有限值或资源失败立即停止并保存部分，不补样本。

这是经验CPU/旧ROCm兼容门，不是逐字相等或全设备形式浮点误差界。有限点margin证书只作诊断，不另加未经批准的新门。不能直接把跨设备误差写成权重缺陷。

原始head与校准分开：旧manifest已保留train-only calibrated9/32、prior9/32、raw1/32；本资格没有校准调用，也不声称latest是当前部署incumbent。

## 资源和计数

拟议CPU45/46秒、owner墙钟75秒、AS4GiB、RSS1GiB、输出8MiB、启动空闲至少1GiB；外层需100%CPU、1GiB整体进程组、nice15及有界超时。原Torch2.13.0+rocm7.14.0、NumPy2.4.1、Python3.14.4和R7已资格123项影像逐字绑定；不提前宣称新大矩阵路径已通过。

成功路径72次scorer1、72次scorer GELU、72次scorer3、40次ACT tail、40次保存ACT logits的v2门；分别记录started/completed。72次逐行映射成员检查不读库文件体。0拟合/梯度/encoder/native owner/历史480输出读取/新adapter。

完整123影像加额外Python ELF执行4遍hash：导入前、构造前、构造后第一次head前、全部head后。每遍3,152,326,292逻辑字节，合计12,609,305,168逻辑字节，全部计入同一资源合同；不能当实际磁盘物理I/O。源/973输入前后各验一次，原loader另读必要输入，额外I/O也纳入整体CPU/wall。

保存72份pre-GELU、72份post-GELU、72份PRICE logits和40份ACT logits，原始输出约3.10MiB，其余逐行/身份/资源回执受8MiB总门约束。周期RSS和worker ru_maxrss分别报告，外层cgroup负责整体兜底。owner复核最终manifest全部成员和完整计数，最后receipt成本边界如实声明。

## 下一步解析上界：方法准备，未运行数值

固定scorer1之前的x，理想实数函数f(W,v;x)=vᵀGELU(Wx+b)+β，仅W的S={0,1,2,3}行可变，b和β固定。

scorer1的原LoRA rank2是实际限制；必要条件可先放宽到任意4×768行块，但放宽解不自动是实际factor可实现。scorer3有效行1×768的rank1并非额外矩阵秩限制。

精确GELU的g'(x)=Φ(x)+xφ(x)。0≤Φ≤1，max|x|φ(x)=1/√(2πe)<1/4，所以全局保守L=5/4成立；这是实数解析界，不是F32执行误差界。

Wp、vp为原完整parent范数中心，ΔW仅支撑S行，s=||ΔW||F，t=||Δv||2。真类y与竞争类k令a=||x_y||2+||x_k||2、h_p,j=GELU(Wp x_j+b)、d_p=vpᵀ(h_p,y−h_p,k)。三角不等式和Lipschitz性给出：
d_new <= d_p + Ls||vp,S||2 a + t||h_p,y−h_p,k||2 + Lst a。

可先用每层半径组成更宽盒子的上界；也可另冻结有证界的一维/区间方法，利用s²+t²不超过原全局剩余预算。固定ACT最新有效层后，必须扣除其相对parent的平方距离。若只改W、固定最新v，则需以这个固定v重写参考margin，并扣除原scorer3已耗用的全局预算。

若某样本的一个竞争类在保守误差处理后，上界仍严格负，则该放宽数学族不能修复其原始head分类。上界非负只是不排除，不证明可实现/满足保护/泛化。还需区分精确1/200等名义预算与原F32 norm_report具体字义。

Wp x+b由保存F32字的理想实数乘加定义；GELU包含erf。以后若声称严格数值证书，必须用可靠有向区间或可证明误差界包住它。一次CPU重放经验误差不能代替全域证书，保存F32 GELU输出也不能直接充当精确实数值。当前未计算上述新margin、半径、矩阵范数、SVD或任何新可达性数值。

## 数据范围

原32是已曝光拟合行，原40是既有筛选保护行，历史512也已曝光。现存数据足以准备固定上游输入的结构与可达性诊断，没有未泄露真实标签支持新的独立泛化结论；这不表示外部永远不存在新数据。因果输入/原标签定义核验与fresh holdout是不同问题。后续训练或编辑必须另立合同，本资格不自动授权。
