# 四种固定 HCSN 读出组合的常量类别域界：执行前合同

状态：READY_FOR_ROOT_REVIEW，尚未执行。准备过程不解析实际参数数值、不读取 features/logits/labels，也不计算下列实际界。该新事件独立于已经完成的 128 格开发集评价与精确交互分析。

## 1. 问题与固定范围

已曝光的 128 格结果中，mask 64–95 使用 teacher offset、raw readout 和任意五组 body，均为 156/1495 正确。本事件只检查一个事先指定的充分解释：在固定的特征域 `[-2,2]^8` 上，这种读出是否必然选择同一类别。相同正确数本身不证明预测相同，也不指明获胜类别；本事件不读取标签频数或逐样本预测来补强这种推断。

固定四种组合，顺序不可更改：raw W/raw b、raw W/aligned-teacher b、aligned-teacher W/raw b、aligned-teacher W/aligned-teacher b。两份参数均使用已有原件，完整 SHA 在协议中绑定。对齐只采用先前已经冻结的唯一排列，禁止重新搜索排列、选择 body、调节 B 或产生任何候选。

## 2. 原始二进制与解码口径

原 `hcsn_qvi.rs` 的 HCSNQ001 模型总长 1526 B，198 B 固定头之后为 166 个 little-endian binary64 参数。原布局中前 76 个字属于 body；`values[76 + i*10 + j]` 是 8×10 row-major W，`values[156+j]` 是十个 b。因此只解析半开区间 `[806,1526)` 的 90 个参数字：W 为 `[806,1446)`，b 为 `[1446,1526)`。

为绑定原件，输入完整文件会进行有界稳定读取和 SHA256 校验；这不是完整模型解码或前向。198 B schema、版本、维度、11 个原常数的 IEEE 字以及七个 shape 描述逐字验证。body 的 76 个参数字不做数值解码。原件在既往事件中已通过完整原模型 loader；本次不重新执行 softplus、law、encoder 或原模型 loader，也不把本次后缀检查称为完整模型资格。

90 个 head 字通过整数拆解 IEEE sign/exponent/significand 转为精确 `Fraction`，包括 subnormal；非有限字拒绝，正负零均解释为实数零。实际界的计算不用二进制浮点算术。准备时可以只做字节复制、哈希和源码 AST 解析；解析数值与界计算只能在最终源、输入、预算及 root release 冻结后进行。

## 3. 固定解析判据及证明

对每种组合和全部有序类别对 `j != k`，计算并保留

\[
L_{jk}=b_j-b_k-2\sum_{i=0}^{7}|W_{ij}-W_{ik}|.
\]

因为每个 \(\phi_i\in[-2,2]\)，

\[
z_j(\phi)-z_k(\phi)
=b_j-b_k+\sum_i\phi_i(W_{ij}-W_{ik})\ge L_{jk}.
\]

这是整个独立坐标 box 上的精确最小值：每个坐标取与对应系数相反的边界值即可达到。无需采样、训练、优化器或执行模型。

若某 j 的九个 L 全严格正，j 是整个 box 上唯一最高类。另独立报告明确的 first-index-maximum 规则：对 `k<j` 要求 `L_jk>0`，对 `k>j` 允许 `L_jk>=0`，则 j 在整个 box 上按该规则胜出。所有 40 个类证书均保留，不事后挑一种 tie 规则作为主要结论。严格证书与 first-index 证书分列；未通过不推断任何较小可达集合上不存在常量预测。

必须保留四组共 360 项精确有理数下界及其 bias difference、column L1 distance。每个 head 的十项最小界、全部严格/first-index 证书同时输出，包括负值和零值。类别索引为 0–9，绝不从 156/1495 或测试集推断语义标签。

## 4. 证明边界

B=2 是执行前固定的保守域，不按这两份权重数值或结果紧化。即使原理想算子可推出更小域，也不在本事件替换 B。

这里解释存储的 F64 字所代表的精确实数仿射函数，不等同原 Rust 逐次 F64 乘加。没有增加 rounding envelope，也不读取或声称已测 MXCSR、RNE、渐进下溢、FMA、overflow 等机器执行状态。若需要机器层结论，必须另行预声明并验证。

本事件不证实任何实际 trajectory 属于 box；应用解析证书时必须另有这一前提。即使证书通过，也只说明给定 W/b 与该输入域的限制，不证明七组交互是物理机制因果，不代表 PRICE、Laya、Joint196 或真实 Trader 收益。失败或阴性界同样保留。没有新质量评测、泛化结论或部署准入。

## 5. 一次执行、计数和预算

唯一 event key 为 `wsp-hcsn-head-box-dominance-20261221-r1`。实际工作只包含：两份原完整字节身份检查；两次 header 资格；180 个 head 字精确解码；四种固定组合；360 个有序 pair bound；2880 项绝对权重差；40 个类域证书。源、输入与 Python 关键执行文件在前后都核验；完整输出和失败前缀保留。

0 full model/head forward、0 law/value DP、0 fitting/optimizer/gradient、0 RNG、0 feature/logit/label/TEST 文件读取、0 参数候选写出。完整模型字节复制/哈希属于输入保全，不计为前向；精确解析界属于一个新的独立分析事件，不包装成零计算。

资源与已通过的精确交互 owner 相同：组合 owner+reaped child CPU ≤10 s，owner wall ≤20 s，worker CPU soft/hard 9/10 s，实际 spawn→reap wall ≤17 s；每进程 AS 256 MiB，单输出 2 MiB、总输出 8 MiB，终态预留 64 KiB。父进程以 `-I -B` 启动，继承有限限制只可收紧。create-only 输出根及 claim 阻止重复执行；首失败保留，不增加预算重跑。操作系统硬终止可能令最终 receipt 缺失，该情形保持 UNKNOWN 和原身份。

## 6. 交付

准备包保存五个源、固定 Python profile、原 codec 源与来源、两份精确输入字节及清单、此方法与 READY 协议。未获单次 release 时任何执行入口必须拒绝。实际完成后完整有理数结果私包保全；公开报告可投影四种组合的全部证书和范围，绝不把归档动作冒充一次新模型评价。
