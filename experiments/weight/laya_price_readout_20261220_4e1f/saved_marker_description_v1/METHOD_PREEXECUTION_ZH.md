# 原 PRICE marker 表示的描述性诊断：执行前方法

状态：输入与方法已固定，尚未执行。新 owner、worker 仅完成 AST 语法读取；NumPy import、SVD、head/encoder、拟合、梯度、权重修改和显式随机采样均为 0。等待 root 对最终合同与环境的审阅，不能把本准备当成结果。

## 问题与数据

原 CPU 基线已通过 72 行的容差兼容资格。旧 PRICE32 的 raw 分类仍为 1/32，20 行选择 class0，而该 32 行没有 class0 真值；原 train-only 校准为 9/32，不能用 raw 阴性覆盖校准事实。本次只解释保存表示和分数的结构，不创建候选。

同一个原 ROCm 捕获包含 X、H、L：

| 输入 | 完整形状 | 字节 |
|---|---:|---:|
| scorer1 的输入，即原 LayerNorm 输出 X | 72×7×768 F32 | 1,548,288 |
| scorer3 的输入，即原 GELU 输出 H | 72×7×768 F32 | 1,548,288 |
| 原 raw PRICE logits L | 72×7 F32 | 2,016 |

捕获 manifest SHA256 为 275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180；对应 latest adapter 为 94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0。首 32 行是原训练 PRICE；后 40 行是经 parent 正误选择的 ACT 保护样本，不能当成自然 PRICE 分布或新 holdout。两组分别分析，不把 504 个 marker 当作 504 个独立样本。ACT40 不进行 PRICE 标签质量推断。

508 个所需原文件已逐大小/SHA 复制，合计 3,668,239 B。新清单保留来源路径；执行只读当前独立目录中的固定副本。主要 X/H/L 全取同一个原 ROCm 运行，后续 CPU replay 的 pre-GELU/H 不混入。没有 GELU 逆推，没有重跑 tokenizer 或 encoder。

## 固定双向分解

对每组 n∈{32,40}、每种表示 U∈{X,H}，定义

μ=mean(i,k) U(i,k)，
a(i)=mean(k) U(i,k)−μ，
b(k)=mean(i) U(i,k)−μ，
R(i,k)=U(i,k)−μ−a(i)−b(k)。

同时 C(i,k)=U(i,k)−mean(k)U(i,k)=b(k)+R(i,k)。

a 是每样本对七个选项共同的成分；b 是固定 option/template 成分；R 是样本条件下的 option 差分。平衡矩形数据使这些项在理想算术下正交。报告中心化总能量、三项能量/比例及 F64 闭合残差；容差固定为 4096·eps64·max(1,total_energy)，仅为此次数值实现检查，不是形式实数证明。

**固定 option 的文字、顺序和位置始终绑定。** b 不能被单独命名为“位置偏置”或“prompt 因果作用”。已知首 150 个 token 相同也不说明 bidirectional contextual embedding 相同。没有重新编码选项置换或状态替换，本次不能因果分离文字与位置。结果只帮助选择后续真正需要的干预。

H 上共同的 a(i) 经过共享 scorer3 线性行，会给七个类别相同平移，因此不改变该行的 argmax。X 上的共同项则可能经 scorer1 和 GELU 转成 H 的交互项，**不能据此说 X 的样本共同成分无用**。

## 谱与数值秩

每组、每种 U 固定计算三次 SVD：C.reshape(n·7,768)、R.reshape(n·7,768)、b[7,768]。共 12 次，无试后追加。大矩阵分别为 224×768、280×768；没有求解 768×768 的新权重矩阵。

完整保存奇异值，报告稳定秩 sum(s²)/s₀²，以及预定相对阈值 10⁻³、10⁻⁵、10⁻⁷ 和 max(m,n)·eps64·s₀ 的数值秩。零矩阵显式返回 0。这里没有 exact algebraic rank 证明。理论上 C 的行约束给出秩≤6n，R≤6(n−1)，b≤6；有限精度中心化会留下小尾部，因此不据极小非零奇异值夸大维数。

## 原分数与唯一共享 scorer3 行

原 scorer3 是同一个 1×768 行对七个 marker 打分，不是七行独立分类器。对保存 L 做完全相同的样本/option/交互分解，报告固定 option logit、实际 raw argmax 频数、PRICE32 的 raw correct 和直接由保存 logits 计算的 F64 CE。没有重建或再次调用这个 linear，也没有重新校准。

L 的分解直接描述**现有共享行实际读取了多少固定 option 成分和样本条件残差**，补足“高维表示方差大，但已学读出没有使用”的可能性。X/H 的谱好坏都不直接等价于收益；共享 scorer3 的 rank1 LoRA 对一行矩阵本身不额外限制理想实数表达维度，不能把此前不可达性简单归因于 rank1。

## 固定标签负对照

只对 PRICE32，固定 32 个排列 y_shift[i]=y[(i+shift) mod32]，shift=0..31。shift0 为原标签，其余31为保频数循环置乱；同一组标签排列供 X/H 与 L 使用，绝不按结果挑一个排列。

X/H 每排列报告 ||mean_i R(i,y_shift[i],:)||²；L 每排列报告 target-vs-option-mean 的固定 option、交互和总贡献。保频数使固定 option 项相同，而样本条件项随配对变化。这是一个定位用的负对照分布。

**循环移位并非独立随机置换，尤其在时间有序数据中，不构成有效随机化检验。** 不计算 permutation p 值、置信区间或新泛化显著性。32 个排列、64 个特征对照摘要和32个 logit 对照摘要都不是新的独立样本。

## 执行与数值身份

固定 45 秒 combined CPU、60 秒 owner 墙钟、worker AS1GiB、观测 RSS512MiB、单线程、输出2MiB；外部启动上限75秒用于收尾。owner 与 worker 的硬 AS/CPU 继承上限一致，避免父进程降低 hard limit 导致子进程无法设置合同。owner 仅监控/终止自己创建的进程组；不触碰其他进程。每次 SVD 前后落 durable journal，失败保留真实 started/completed 数。

当前准备绑定了原已完成 Fresh6 所用的本地 Python3.12.16/NumPy2.3.5 数值身份，并补全实际 NumPy linalg 扩展、_linalg.py 和 threadpoolctl，8 个命名文件共52,576,295 B；执行前后全 SHA，运行时检查真实 core/linalg 路径、单 BLAS 线程、架构与 FE_TONEAREST。该清单不是完整 OS/硬件闭包。本次不导入 SciPy、Torch 或业务模型。

私输入 3.67MB 落既有 HeptaRuntime 私有 CPU 输入 8MiB 上限内，因此云资源仍是可优先评估的路线。但是本地路径和 SHA **不是 Colab 身份**；若 root 选择云执行，应先绑定真实 NumPy/linalg profile 并冻结新协议，不能把私数据塞进 public source，也不能假称已跑云。当前无 allocation、无实际诊断。

完整计数：12 SVD、6 分解、32 个固定标签排列、64 特征对照、32 logit 对照；head/encoder/fit/gradient/权重写入/显式 RNG 全为0。框架 import 的内部行为不被宣称为全进程熵调用0。所有质量与生产准入字段固定 false。

## 解释边界

本轮是已经曝光数据的 retrospective 描述性研究。即便 R 很小也只描述当前保存点，不是对所有允许上游编辑的全域不可能证明；即便 R 或标签对齐较大也不证明有一个守住 ACT 保护和全局范数门的有效修复。后续编辑必须另行推导、冻结、验证，不能把本次均值中心化直接应用到部署模型。

