# 九 checkpoint 复现后的逐样本损失消融：实际结果

本页使用原九个历史 checkpoint、原七组冻结方法选择与已保存的同一测试 logits。它是对已完成复现的事后诊断；没有重新选择步长/训练轮次，没有新的留出集，没有模型前向或参数修改。

## 结论

所有 43 个没有退回父模型的「方法–case」结果都不满足“原正确集合逐行标签、CE、Brier 均不退步”的联合门。其余 20 个 PASS 均为此前验证阶段已经决定的父模型回退，不能称为获得能力。43 个方法–case 并非43个独立模型或统计试验；同一 case 的方法会选择相同 artifact，同一数据集的图像也跨模型复用。

这项结果说明，论文式平均/类别召回保护门与逐样本零退步门回答不同的问题。阻尼单行直接编辑九组全部通过原测试正收益与类别召回门，却九组全部违反逐行 CE/Brier；单行 Adam 同样九组全部违反。不能用这个过强的额外门来宣称“直接编辑无效”，也不能把平均质量提高解释为每条原正确样本都不受影响。

## 实际执行身份和工作量

原始 Colab 数值复现及其输入/选择协议已保存在 [完整原报告](../../evidence/NINE_CHECKPOINT_ACTUAL_REPLAY.zh-CN.md)。四个原始 ZIP 已在 [8f53210](https://github.com/TrillionniumFoundation/hepta-runtime/commit/8f53210f32e5109ce3b66a1eb49ccefeb6af1bf0) 推送和读回，包含47组唯一模型输出。

本次有界诊断的请求 key 是 `wsp-ninecase-posthoc-row-gates-20261215-5177-v1`，H job `1a277309754-10ced-1bd0d`。Mac 运输 7.786507041 秒；ROG guard 加诊断共 6.54299241991248 秒。该时间包含对保存结果的解码及损失计算，不是训练或新的模型推理时间。

实际完整计数为：

- 三个原 archive：22,240,828 字节，逐个 SHA256 核对；
- 九个 TEST_LOGITS.npz、56 个 NPY 数组：九个 label 数组与47个唯一 logits 数组；
- 90,000 个原标签、470,000 行描述性损失计算、630,000 个样本–方法对；
- 描述统计中4,700,000次 exp、470,000次 log；严格单列门本身不使用 exp/log；
- 0 checkpoint成员解码、0模型前向、0训练、0solver、0新候选、0新步长、0bootstrap。

`COMPLETE.json` 绑定 RESULTS 349,421字节，SHA256 `a7ad0d93b8280c076b0a650ef997d542e91416db799f76942fa4ec75a5732431`。九份 case JSON、输入头审计、输出清单及 root 聚合已在本目录保留；九份逐行位标志合计3,780,000字节仍在原有界输出中，原始 logits 的公开完整 archive 已有独立 Git 身份。

## 原门与严格门的对照

原正确集合 R 按每个父模型自己的 first-index argmax 定义。跨九模型共73,169个 image–model pairs；这些不是独立图像数或独立试验次数。

联合门列顺序为 PASS / FAIL / UNRESOLVED。CE 与 Brier 的严格恶化数在所有单列 arm 上相同；多列 arm 的损失方向无法套用单列定理，保留未决，但可因明确丢失原正确标签而使联合门 FAIL。

| 方法 | 原测试正收益+2pp门 | 已冻结父模型回退 | R联合门 P/F/U | R严格CE/Brier恶化 | R损失方向未决 | 原正确标签丢失 |
|---|---:|---:|---:|---:|---:|---:|
| analytical_all_full | 3/9 | 6/9 | 6/3/0 | 0 | 26,208 | 121 |
| analytical_row_full | 8/9 | 1/9 | 1/8/0 | 43,611 | 0 | 90 |
| analytical_row_damped | 9/9 | 0/9 | 0/9/0 | 42,191 | 0 | 111 |
| adam_all_weights | 2/9 | 4/9 | 4/5/0 | 0 | 42,063 | 200 |
| adam_row | 8/9 | 0/9 | 0/9/0 | 72,059 | 0 | 237 |
| qp_full | 0/9 | 9/9 | 9/0/0 | 0 | 0 | 0 |
| qp_damped | 9/9 | 0/9 | 0/9/0 | 66,344 | 0 | 140 |

`qp_full` 的9个 PASS 都是原验证筛选的父模型回退；本诊断没有声称9个原始未阻尼 QP 候选都没有效果。多列 arm 的“0个严格恶化”也不能解读为零损失退步，因为相关行损失方向保持未决。

原始浮点2pp门与本次根据整数 confusion counts 独立重建的有理数1/50门，在全部63个方法–case上给出了相同分类。原浮点门仍原样保存，没有被改写成新的选择规则。

## 为什么可以不用近似损失作严格判断

若其他九个 logit 字词完全相同，只有类别 c 改变 d，则
\[
\Delta CE=\log(1+p_c(e^d-1))-\mathbf 1[y=c]d.
\]
因此 wrong-row 提高严格增大 CE，true-row 提高严格降低 CE，等号仅在 d=0。

对于 y 不等于 c 且真实类别在未改变列中最大，写 u=p_c 与固定条件概率 q，Q=Σq_j²、a=q_y。Q≤a，且
\[
B(u)=u^2+(1-u)^2Q-2(1-u)a+1,\qquad
B'(u)=2[(1+Q)u+a-Q]>0.
\]
对于 y=c，B=(1-u)²(1+Q)严格递减。原正确集合 R 必然满足这个条件，所以单列 CE/Brier 的方向完全一致，变化再大也成立。

本次先检查其他列的原 F32 bits，再用有限 binary32 的整数排序判断 d 符号。正负零作为同一个实数处理。实际所有名义单行 arm 的非目标列 bit 漂移均为零。定理的对象是“记录 F32 值作为精确实数输入的数学 softmax”，并非 Torch 最终四舍五入后的 loss，也不是未舍入 H×W 或一条未执行的参数连续路径。

描述性 float64 CE/Brier 保留均值、范围与浮点差值，但没有严格误差包络，明确标为 `UNENCLOSED_FLOAT64_ESTIMATE_NOT_STRICT_GATE`，不会用 epsilon 放行。

## 对 Hepta 方法论的影响

全局效用、平均分类质量、类别保护、逐状态保护和逐样本概率校准应分别列出。先由任务定义主目标与可接受风险，再冻结实验；不要在看到结果后悄悄更换门槛。

对于原来要求逐样本完全保护的研究问题，反例与不可行证书仍然有效，应该终止已被排除的方向。对于 NDU 的新问题，应该直接检查共同策略的固定 law 收益、风险、费用和状态覆盖，同时公开局部退步，而不能自动把上述严格门作为原始目标的一部分。

在本次历史九模型实验中，阻尼直接单行编辑的平均 balanced accuracy 增益约3.5176pp，单行 Adam约3.6007pp。原冻结配对比较的差为−0.083094pp，其点态条件区间没有支持直接编辑超过这个梯度基线。两者都能提升平均能力，并都可能伤害一些旧正确样本。这是匹配支持的实际结果；不能外推为完全替代BP或生产交易收益。

## 证据

- [冻结诊断源码与协议](../)；
- [九 case 独立 JSON 与 root 聚合](./ROOT_AGGREGATE.json)；
- [输入解码和完整工作量](./INPUT_AUDIT.json)；
- [完整标记](./COMPLETE.json)及[输出清单](./OUTPUT_MANIFEST.json)；
- [强化单行 Brier 数学证明](https://github.com/TrillionniumFoundation/hepta-runtime/blob/98763302da61e5a406ddb546dfc87ca7eb611b5b/examples/wsp_single_row_loss_gate/EXACT_BRIER_ORDER_ADDENDUM.md)。
