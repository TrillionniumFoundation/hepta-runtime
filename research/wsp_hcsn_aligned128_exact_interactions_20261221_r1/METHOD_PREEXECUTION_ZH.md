# HCSN 七组全 128 格：已保存正确数的精确交互分析（仅准备）

## 1. 当前状态与固定问题

这是一个独立的后续统计事件。当前只冻结代码、数学定义、原生产器 schema 和资源预算；没有读取新 128 格的 RESULT/OWNER，没有计算任何新格的成绩，也没有获得执行授权。原 128 格的实验身份为 `wsp4e1f-hcsn-aligned128-factorial-20261221-v2`。本事件身份为 `wsp-hcsn-aligned128-exact-interactions-20261221-r1`。

只有原事件完整终态成功、全部 128 个固定模型身份与原 roster 对上，才可填入其实际 RESULT 和 OWNER 的完整字节数、SHA256 和只读路径。随后形成 READY 草案，由 root 审阅，保存最终预启动包到 Library，才允许一个 owner 启动一个 worker。准备稿中两个输入为 null，状态为 PREPARED_INPUTS_PENDING，因此不能执行。最终 release 只允许改变 status、scientific_execution_authorized、draft_pin、root_release_pin 四字段。

研究问题是：在同一已曝光的 1495 行开发集上，七组原始/对齐 teacher 参数的全部组合，其**已保存正确数**如何分解为低阶与高阶性能交互。它不产生新候选、不按最大成绩选部署模型，不读取官方 TEST，不拟合标签，不提供置信区间或 p 值。128 格共享同一批样本，不能把这些格当成 128 个独立样本。

## 2. 输入与组语义

唯一科学输入是三个冻结 JSON：完整原 RESULT、完整原 OWNER，以及原 ARM_ROSTER。JSON 解码器会解析容器，但进入成绩算术的字段严格只有每格的 `name`、`rows`、`correct`。不打开原始 feature、logit、label 文件或模型权重文件；不消费 accuracy 浮点数、CE、Brier、混淆矩阵、预测计数或配对胜负表。参数 SHA 和原 owner 的候选文件身份仅用于 provenance 检查，不用于数值分析。

七个 bit 从低到高固定为：

| bit | 组 | 原 166 个 F64 参数字中的半开区间 |
| --- | --- | --- |
| 0 | input | [0,20) |
| 1 | cell_bias | [20,28) |
| 2 | gain_logits | [28,44) |
| 3 | links | [44,68) |
| 4 | initial | [68,76) |
| 5 | readout | [76,156) |
| 6 | offset | [156,166) |

bit=0 取原 raw，bit=1 取**已经固定且只对其功能做过资格的对齐 teacher**。mask0 是 raw；mask127 是该对齐 teacher。这里不重新选择排列，也不声称此前权重距离上枚举 576 个排列等于对全部 576 个模型做过任务质量评价。

生产器 RESULT 的 `results` 必须恰好按 mask0…127 排序，名称为 `mask_000`…`mask_127`，每行 rows 必须是整数 1495，correct 必须为整数且在 [0,1495]。布尔值不能冒充整数。每格名称与 roster 的 mask、七 bit、完整模型 SHA 一一绑定。原 OWNER 必须 COMPLETE，原五项资源终态门全部 true，其 scientific_result 必须逐字绑定输入 RESULT，terminal identity checks 必须包含相同 roster 的 identity；128 个实际候选文件回执必须与 roster 一致。失败或缺少终态不会被降级为“可用部分表”。

## 3. 精确 Möbius 分解

设全集 N={0,…,6}，v(S) 是集合 S 对应 mask 的整数正确数。定义

\[
m(T)=\sum_{U\subseteq T}(-1)^{|T|-|U|}v(U),\qquad
v(S)=\sum_{T\subseteq S}m(T).
\]

代码用原位子集 Möbius 变换计算全部 128 个系数，再用直接子集求和独立核对每一个系数，并用逆 zeta 变换恢复全部 128 个原始正确数。空集项 m(∅)=v(∅) 作为基线单列；order1…7 分别报告该阶所有系数之和、正/负/零项数。所有非空项之和必须严格等于 v(N)−v(∅)。所有运算为 Python 整数，不经过浮点化。

完整输出保留每个 mask 的 name、rows、correct、阶数和 Möbius 系数。另报告完整正确数直方图和每阶 coalition 分布的计数、最小、最大、整数和及有理均值；这些都是固定开发集的描述，不是候选筛选步骤。

## 4. 七个 Shapley 值和独立核验

用 dividend 形式定义

\[
\phi_i=\sum_{T\ni i}\frac{m(T)}{|T|}.
\]

再用**独立的排列加权边际形式**计算一次：

\[
\phi_i=\sum_{S\subseteq N\setminus\{i\}}
\frac{|S|!(6-|S|)!}{7!}\,[v(S\cup\{i\})-v(S)].
\]

两式必须对每个 i 逐个 Fraction 相等，且效率式 `sum(phi)==v127-v0` 必须成立。输出同时给正确数单位和除以 1495 的 accuracy 单位，都保存规范化的分子/分母，绝不将小浮点差称为精确相等。

证明要点：将 v 的 Möbius 展开代入边际式，一个固定 T 中的贡献只在 i 是随机排列中 T 的最后一个加入因素时出现；每个 i∈T 的概率为 1/|T|，因此得到 dividend 式。对 i 求和，每个非空 T 恰好贡献一次 m(T)，效率式随即由 Möbius 反演成立。这是有限表上的代数恒等式，不依赖大型模型训练、额外数据或近似求解器。

## 5. 21 个 pair 的均匀背景二阶差分

对每对 i<j，严格枚举其他五个因素的全部 32 个背景 S，保存

\[
\Delta_{ij}v(S)=v(S\cup\{i,j\})-v(S\cup\{i\})-v(S\cup\{j\})+v(S).
\]

报告每对的 `sum(delta)/32` 精确 Fraction、最小/最大差、正/负/零背景数及全部 32 个带 mask 的差分。总共 21×32=672 个背景，固定全部保留。

这个统计量的权重是**背景均匀权重**；它不冒称具有另一套按集合大小加权约定的 Shapley interaction index。七个 Shapley 值与这 21 个统计量回答不同的问题，也不把它们相加成新的“总交互”分数。

## 6. 性能交互的解释边界

因素替换是完整参数块替换，其结果是在固定开发表上的干预性性能描述。非零 m(T) 或二阶差分说明相应正确数不能由所考虑的低阶表完全重建，不能单凭它断言某个物理状态算子、因果机制或生物机制被识别。原 teacher 曾经训练，本次零训练并不抹除 teacher 的历史成本。

固定 body 特征 h 时，理想实数 logits 为 hW+b。readout 和 offset 分别替换时，logit 的二阶混合差为零；但 `1[argmax(hW+b)=label]` 是不连续的非线性函数，正确数仍可出现非零二阶差。实际 F64 计算还可能有求和舍入。本分析仅使用原本已保存的正确数，不把实数 logit 加性当作 F64 逐字等价证明，也不把 accuracy 的非加性误称为动力学缺陷。

## 7. 预声明计数与资源

| 项目 | 完整一次事件计数 |
| --- | ---: |
| 输入正确数 | 128 |
| 快速 Möbius 减法更新 | 448 |
| 独立直接子集带符号项 | 2187=3^7 |
| 逆 zeta 加法更新 | 448 |
| Shapley dividend 项 | 448 |
| 独立加权边际项 | 448 |
| pair 背景 | 672 |
| pair 的表项读取 | 2688 |
| 新 full/head forward、law/DP、优化器、梯度、RNG、TEST、候选写出 | 全部 0 |

这些是所标操作的逻辑计数，不冒称包括序列化、资源观测、哈希及所有 Python 算术。失败时保留已执行的计数前缀，不把未达到完整数额视为零计算。

一个 owner 只启动一个已审计 worker：整事件接受门为 owner 自身 CPU 加已回收 child CPU≤10s，owner 模块入口至最终哈希/输出枚举≤20s；child 单独保留 CPU9s soft/10s hard、从 Popen 前到真实 reap≤17s，为终态保留尾部空间。地址空间每进程256MiB，单输出文件2MiB，总输出8MiB。没有声称 owner/child 的每进程 AS 相加等于一个 cgroup 内存硬界。所有 rlimit 只降低，继承更严格的有限门不抬高。

输入/源码用有界、非符号链接、前后稳定 stat 的完整字节读取。执行前后核同一 SHA，实际 Python 可执行文件和关键整数/Fraction/JSON 模块也固定并复核；该 profile 明确是关键算术与解析镜像身份，不是整个操作系统或全部动态映像的证明。`-I -B` 真实生效，不宣称被 `-I` 忽略的环境变量固定了哈希种子。

输出目录与所有文件 create-only。原 claim 一旦创建，不重试、不覆盖；资源失败/输入失配保留原始输出和失败终态。若 OS 硬杀导致没有终态，则保留 UNKNOWN 与已有前缀，不推断为零，也不自动启动第二次。CPU 最终样本包含已回收 worker 和 owner 最终输入/源码/profile 哈希；有界 owner JSON 最终写出和外部 launcher 的成本明确另计，worker 内部时间不再叠加。

## 8. 执行前待闭合项

原 RESULT/OWNER 的实际身份仍为 null；没有读取其成绩。完成后只追加三个输入的真实 pin（roster 已冻结），保留本准备稿，再形成 READY 版本。root 必须审阅该实际输入版本并 release，最终完整预包保存 Library 后方可唯一启动。源码如有实质修改须保留原准备版本并重新静审，不能看成绩后改变分解/权重/端点/报告子集。
