# CCF 核心数学复现与 Pocket4 适配边界

## 结果与范围

本轮完成固定官方源码审阅，以及独立 NumPy 实现的 34 项检查：12 项源码身份/静态检查，22 组数学与负例检查。正式进程成功、exit 0、输出持久化。31 次小矩阵算子调用包含 5 次非法输入负例；模型 forward、梯度更新、云科学作业和生产参数写入均为 0。

**这是核心算法的独立数学验证。官方 PyTorch 路径及官方 pytest 未执行；没有复现论文的 LLM 指标，也没有测得 Pocket4 的 CCF 收益。** 已检查的 ROG 系统 Python、现成 Python 3.11 和本地 primary Python 没有 Torch/pytest，因此使用已有 NumPy，未安装大型依赖或下载模型。结果中的布尔字段明确保留这一范围。

## 固定的一手来源

- 论文：[From Weight-Space Surgery to Contrastive Filtering: Post-Hoc Repair of LoRA Fine-Tuning Drift, arXiv:2612.31817v1](https://arxiv.org/abs/2612.31817v1)。
- 官方仓库：[SoheylM/ccf-lora](https://github.com/SoheylM/ccf-lora)。
- 固定 commit：ee379b9b6b6df4d8bc97606008e8b8ae14998131，2026-12-22T21:05:27Z。
- [核心源](https://github.com/SoheylM/ccf-lora/blob/ee379b9b6b6df4d8bc97606008e8b8ae14998131/ccf_lora/core.py)与 [数学测试](https://github.com/SoheylM/ccf-lora/blob/ee379b9b6b6df4d8bc97606008e8b8ae14998131/tests/test_math.py)均按固定 commit 读取。
- 10 份原始文件共 65,190 字节，逐 Git blob 身份核验后原样保存在 upstream/；独立 SHA-256 清单位于 UPSTREAM_SOURCE_IDENTITY.json。官方代码未修改。
- 项目 pyproject.toml 声明 Apache-2.0，LICENSE 以 Apache License 2.0 为标题；GitHub API 的许可证识别结果为 NOASSERTION。本包完整保留仓库原始 LICENSE 与作者归属，没有用另一份标准模板替换。许可证声明与自动识别结果分别记录。

官方核心源 SHA-256：e8b209e8b00f9f9c05b5f99be0d71349251d7c046bf260ca5767983ebb2c9042。

## 求解方向、目标与条件

给定 \(A\in\mathbb R^{r\times d}\)，令 \(C=S_c+\varepsilon I\)、\(M=C+\mu S_g\)。在 \(S_c,S_g\) 对称半正定、\(\mu\ge0\)、\(\varepsilon>0\) 的条件下，\(M\) 正定。固定二次目标为

\[
J(Z)=\operatorname{tr}[(Z-A)C(Z-A)^T]
      +\mu\operatorname{tr}[ZS_gZ^T].
\]

驻点满足 \(ZM=AC\)，唯一最小点为 \(A'=ACM^{-1}\)。直接展开可得

\[
J(A'+E)-J(A')=\operatorname{tr}(EME^T)\ge0.
\]

这是给定协方差与冻结参考的单层二次目标结论。该式不包含 First-Passage、Reset、停止规则、Call/Put 非线性选择、完整 NDU 或尾部分布目标，不能当作这些端到端目标的最优性证明。

若 \(M=LL^T\)，正确顺序是构造 \(R=CA^T\)，先解 \(LY=R\)，再解 \(L^TX=Y\)，最后返回 \(X^T\)。官方源码使用 torch.cholesky_solve(rhs, chol)，方向正确。\(AM^{-1}C\) 通常与正确结果不同，交换两次三角求解顺序也不正确；本轮同时验证了这两个负例。

实际低层源码采用

\[
\varepsilon=\mathrm{eps\_rel}\,
\frac{\operatorname{tr}(S_c)\ \text{若为正，否则 }1}{d}.
\]

只有正常的 trace-normalized \(S_c\) 才简化为论文默认的 \(0.1/d\)。低层零 trace 回退与上层 collector 不同：collector 会拒绝零 trace 探针统计。官方 \(\mu=0\) 分支直接 clone。本轮独立实现的 float16/float32/float64 输出，包括负零，均逐字节等于输入且不共享存储。非零 \(\mu\) 在 FP64 求解后恢复输入 dtype，不能把 FP64 公式直接当作最终低精度参数的精确性质。

## 数值结果与负例

完整数值及检查条件见 NUMPY_CORE_VALIDATION_RESULT.json。下表针对本包独立实现；相对误差为最大绝对差除以两结果最大绝对值与 1 的最大值，不是模型质量指标。

| 检查 | 结果 |
| --- | ---: |
| 正确 Cholesky 与独立显式公式 | 相对误差 \(2.03\times10^{-16}\) |
| 错误矩阵乘法顺序 | 最大绝对差 0.0257898 |
| 错误三角求解顺序 | 最大绝对差 0.0486568 |
| 驻点 \(A'M-AC\) | 最大绝对残差 \(4.44\times10^{-16}\) |
| 64 个扰动的二次展开恒等式 | 最大误差 \(5.17\times10^{-16}\)，目标增加均为正 |
| 完整层 \(BA'\) 与直接求解 \(BA\) | 相对误差 \(3.56\times10^{-16}\)，B 未改变 |
| LoRA 内部可逆基变换 | 相对误差 \(1.78\times10^{-16}\) |
| 正交输入坐标变换 | 相对误差 \(8.28\times10^{-16}\) |
| 非正交输入变换仍使用各向同性 ridge | 反例差 0.512738 |
| 同时合同变换 ridge 与固定协方差 | 相对误差 \(4.36\times10^{-16}\) |
| 滤波矩阵欧氏算子范数 | **1.312645**，两个特征值仍均小于 1 |
| 不同激活位置错误共享同维协方差 | 反例差 0.429698 |
| 相对父 adapter 与相对冻结 base 混淆 | 反例差 0.439117 |

另有秩亏协方差、零一般统计、dtype 恢复与非法输入保护检查。有限性和正 ridge 的部分保护由本包独立 wrapper 提供；报告不将这些检查归功于未执行的官方 Torch 函数。

### 基变换与收缩的范围

对于 LoRA 内部可逆变换 \(\widetilde A=RA,\widetilde B=BR^{-1}\)，滤波只右乘同一个 \(G=CM^{-1}\)，故 \(\widetilde B\widetilde A'=BA'\)。

对于正交输入变换 \(x'=Qx\)，协方差变为 \(QSQ^T\)，A 变为 \(AQ^T\)，trace 与各向同性 ridge 相容。任意可逆输入变换 \(x'=Tx\) 则不同：重新加入 \(\varepsilon'I\) 会换掉度量，独立 trace normalization 还会改变各项相对权重。本轮 0.512738 反例否定无条件的任意输入基不变性。保持已固定目标，将协方差与 ridge 一起合同变换为 \(TST^T\)、\(\varepsilon TT^T\)，才能恢复相应关系。

一般激活的二次漂移能量随 \(\mu\) 增大而下降，本轮从 3.00345 降至 0.017608。但这不是欧氏范数收缩，更不是任意任务损失下降。合成反例的欧氏算子范数为 1.312645，必须保留这一区别。最终参数转回 float16/float32 的实测舍入误差分别约 \(1.88\times10^{-4}\)、\(3.89\times10^{-8}\)，部署资格仍需使用实际数值路径。

## Pocket4 映射与 mask

本任务另一个分支只读核验了真实部署文件，本分支进一步审阅其本地持久副本的 mask 函数；数学资格未加载模型权重。部署 learn/laya_cell/model.py 的 SHA-256 为 eb1603de93f3ed833b7cd2f47ea8bb085efb65180ea04a918b470a598ea5910b；resident_model.py 为 5d4c0dc65fd5b765f4f01e949220854a352ef5cb2e984e5551d2470ec4f34cdb。

模型基文件 SHA-256 为 9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204；配置 encoder 为 jhu-clsp/mmBERT-base，上游 Laya revision 为 e4e9ddf21a7b1903b7acffd8814ad4307bf63a67。Python wrapper 的 mask 语义与实际 worker/HIP 选路属于不同证据层；本包不以形状或 Python 类的存在推断最终执行 backend。

| 位置 | 基层形状 | adapter 形状 | 支持域及 CCF 输入维 |
| --- | --- | --- | --- |
| scorer.1 | [768,768] | A[2,768], B[4,2] | 输出 rows 0..3；输入仍是该层完整 768 维 |
| scorer.3 | [1,768] | A[1,768], B[1,1] | 完整输出行；该层独立的 768 维输入 |
| act_head.2 | [2,256] | A[1,64], B[2,1] | 输入 cols 0..63；使用这 64 个实际输入坐标的协方差 |

RowLoRALinear 通过输出轴 index_add 叠加受支持的四行；MaskedActionLinear 在 A 前先用 index_select 选择 64 个输入坐标。行 mask 可用固定输出嵌入矩阵表示，不缩小输入维度。列 mask 定义输入子坐标：若 P 选择前 64 列，支持域内增量为 \(BAP\)，CCF 应使用 \(Px\) 的 \(64\times64\) 二阶矩。对全 256 维滤波后截断通常不是同一个优化问题，也可能破坏保护列。

当前 Hepta wrapper 将参数命名为 A、B；官方 find_lora_modules 识别的是 lora_A[adapter_name]、lora_B[adapter_name]。因此官方 repair_lora 的自动发现不能直接套用这些类，需要显式参数/激活桥接，或在已绑定的参数上调用核心算子。

scorer.1 和 scorer.3 虽同为 768 维，激活位置不同，不能因此共享统计。官方 collector 用同一次 discovery forward 中的实际 tensor identity 分组，不是仅按维度分组。源码还显示 collector 会按内存分块重复每组探针 forward，并有额外 discovery；无需梯度训练不等于无需前向或计算成本。

当前缺少这些实际层输入的冻结探针激活，因此本轮不生成真实 CCF 参数，不报告真实 checkpoint 的 CCF 改善。统计缓存至少需绑定 producer checkpoint、层/子坐标、probe 集、采样 law/domain、数值路径与 source pin。

## PRICE 的两个参考语义

以冻结 base \(W_0\) 为参考，当前增量 \(D_c=B_cA_c\)，常规 CCF 输出

\[
W_{\rm base}=W_0+D_cG.
\]

保护父 adapter 时，参考是 \(W_p=W_0+B_pA_p\)，待修复变化是

\[
\Delta=B_cA_c-B_pA_p
 =[B_c,\ -B_p]\begin{bmatrix}A_c\\A_p\end{bmatrix},
\qquad W_{\rm parent}=W_p+\Delta G.
\]

两种结果之差为 \(D_p(I-G)\)，通常非零。本轮两套 rank-2 因子的差具有 rank 4；组合滤波与完整差分滤波一致至 \(3.74\times10^{-16}\)，与误用 base 参考的结果差达 0.439117。各 adapter 的 LoRA scale 不同时，应分别纳入 B 块。

PRICE 的 A、B 都变化时，仅过滤当前 A 不能宣称约束了相对父模型的增量。组合秩可能超过部署槽容量。截秩近似或压回原固定秩后，需要重新验证误差、保护域与完整策略质量；父参考正确不自动解决秩容量问题。

## 与 Hepta 原生闭环的关系

CCF 可作为具有明确二次目标的候选生成器，不能据此宣称已理解全部 Hepta 电路或解出 NDU 全局最优编辑。候选记录应同时携带 base/parent 参考、完整参数 mask、协方差生产者 pin、\(\mu\)、dtype 转换与预期目标；随后由实际部署 forward、状态/停止/Call-Put/Belief 约束、收益与尾部质量门控决定采用，失败时执行事务回滚。

这里的 LoRA 布局与已资格化的 196-word owner 不同，须另行绑定 layout 与保护域。本轮交付是 NumPy 候选算子的数学资格；HIA Cholesky、真实激活采集、LoRA owner 接入及 CCF 对传统训练的实际质量比较，属于单独验证范围。

## 执行与成本

- 源码 validate_ccf_numpy.py：SHA-256 6320179078d9dca1578d3e00ce07ff3d0818934d6338df6229244cf2200dfe88。
- 协议 VALIDATION_PROTOCOL_BEFORE_EXECUTION.json 在执行前保存。
- 结果 NUMPY_CORE_VALIDATION_RESULT.json：SHA-256 e29cb774ef01cc74fbaed69f77371d6cd8878bb30c5262d1988c473eb4d91cc8。
- 正式进程 1a2a0c31e54-d253-e91d；权威回执 EXECUTION_RECEIPT.json。
- Python 3.14.4、NumPy 2.3.5、ROG CPU、BLAS 线程数 1。
- 程序内 CPU 0.010613 秒、wall 0.026640 秒。计时在导入 NumPy 后开始，包含源码核验与合成算术，不含完整 Python 启动，不代表模型成本。
- 最大 RSS 40,400 KiB；固定 seed 20261222；最大输入维度 7。
- 模型 forward/训练梯度/云科学提交/生产权重写入计数均为 0。

在具备 NumPy 的新副本目录运行 python3 validate_ccf_numpy.py 可复核。结果采用 create-only 写入，保留现有资格回执；重新执行应使用新的输出副本，不覆盖本次固定证据。
