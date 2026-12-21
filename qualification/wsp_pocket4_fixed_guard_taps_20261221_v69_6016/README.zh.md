# Pocket4 固定 ACT40 输入的精确父增量保护排除：实际结果

## 1. 实际结论与范围

唯一获准运行已经正常完成。预先固定原 ACT40 第1条、capture ordinal32、marker0的768个F32原字，与父 scorer.1 A 的两行分别作精确实数点积；两者均严格为正。结合此前已完成且身份相同的 B 秩结果，固定当前 B 时，任意新 A 都不能在这个 k 上精确再现父适配器的四通道实数 LoRA 增量。[R1–R4]

这是一个层内硬保护排除见证，范围只有所选输入和 scorer.1 的四个输出通道。它不证明近似 ALTER 目标不可优化，不证明实际浮点两层 F.linear、GELU 后或最终 PRICE/ACT 输出无法匹配，也不证明全模型或所有权重编辑都不可改进。本次没有模型 forward、矩统计、求解、训练、候选写入、HIA调用或历史秩重算。

本次新科学为两个精确点积。后续收尾只读原结果和二进制记录，检查长度、SHA、CRC、固定格式、计数和来源，没有再计算乘积或和。

## 2. 事先固定的对象

| 对象 | 绑定与范围 |
| --- | --- |
| 原父适配器 | `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73`，9,572 B |
| 原当前适配器 | `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`，9,988 B |
| 原完整 tap | `[1,7,768]`、F32小端、21,504 B；SHA `906ff8c945518f6c22d96136b1f7e7854b30b85f4bd1a18e20baf237b712d91b` |
| 唯一 k | marker0，即前3,072 B；SHA `3cf6f730d9548191438efd5418315d9023cd4654819b1801f40d80b156ba66af` |
| 原 receipt | `kind=ACT,index=32,forward_mode=EVAL_NO_GRAD`；2,923 B；SHA `96315819f21ef3298591c1a50b85eba5871e3740535d33ee4162586787a68116` |
| 父 A | `[2,768]`，6,144 B；SHA `3304544c5067dfdc4ed533dd1cfc63ec7cd120ac79edb1a457f9260d363f6e41` |
| prior rank result | 2,428 B；SHA `b4a352b3aae7bdfdded356536688cbbc437a0ba558b338b50feec2af0b82c147` |

输入来自原成功 capture72 的 ACT40 保护部分，未用训练32代替、未先扫描非零样本、未搜索其它marker。协议即使得到两个零点积，也只能记录该结果，不允许改样本。

原模块是 RowLoRALinear：B为4×2，对完整768输出的行0–3嵌入更新。它不是 ACT2 的64输入列适配。基础参数身份、冻结门及同一公共图的 scorer.1 上游未编辑条件已绑定。历史父/当前Torch/ROCm环境不同，因此本实验不声称历史GPU入口逐字重放；数学命题明确采用同一个保存 k。[R2]

## 3. 完整精确结果

每个有限F32字被精确表示为 `I·2^-149`；NaN和Inf在点积前拒绝。两个和均在整数上求值，保存共同分母 `2^298`。原RESULT中的两个分子是：

```text
z0 = 231912515045288180720566339035133746506125132364665496959088993343394619192359503444049920
z1 = 129388405258232663508704244231812975709775039495897610730969096967117365952068394906812416
```

它们表示 `A_parent k = (z0,z1) / 2^298`；没有经过F64近似、容差非零判定或小数格式回推。[R1]

原TERMS保存全部1536个有符号乘积，每项80 B：1 B行号、1 B符号、6 B保留零、72 B小端幅值。总122,880 B。after-only检查了完整SHA、全部1536记录的行顺序/符号/保留字/零规范，未把这些乘积再次相加。原科学worker保留固定逐列顺序累加与整个实际操作计数。

| 原计数 | 实际值 |
| --- | ---: |
| F32原字解码 | 2,304 |
| 精确整数乘法 | 1,536 |
| 精确整数加法 | 1,536 |
| 完成点积 | 2 |
| 最大实际乘积幅值bit_length | 294 |
| 最大实际累计和幅值bit_length | 298 |
| 新forward / moments / fit / candidate / native | 各0 |
| 历史factor-rank重算 | false |

实际位长来自原worker记录。源码全有限F32的保守证明仍是单word<277位、乘积<554位、768项部分和<564位；不能将本样本298位观测替换通用容量界。

## 4. 为什么该点证明固定当前 B 的硬保护不可达

原已完成的factor-rank结果，在相同完整适配器字节上给出：

\[
\operatorname{rank}(B_p)=2,\quad
\operatorname{rank}(B_c)=2,\quad
\operatorname{rank}[B_p\ B_c]=4.
\]

所以两个二维列空间在R⁴中的交集为 `{0}`，且 Bp 在R²上单射。本次 `Ap k` 非零，因此 `Bp Ap k` 是父列空间中的非零向量。若存在 Anew 满足 `Bc Anew k = Bp Ap k`，右端还必须属于当前B列空间，与交集只有零矛盾。共享基础线性项在这个精确实数层内比较中相消。

因此RESULT的 `fixed_B_cannot_match_parent_selected_four_channel_real_update_on_this_k=true` 有具体输入和已有独立秩结果支撑。它不是从“父当前B的8个字均不同”推导子空间不同，也不是从全空间表达类限制直接跳到guard输入限制。此前的全空间排除与本次真实保护输入见证是两个分别执行、分别计费的结果。[R1,R4]

它仍不提供最小近似guard误差的数值，不构成整个ACT40或部署分布的质量判定，也不含NDU成本收益。固定当前B的严格层内父保护目标可据此拒绝；若下一研究改用近似目标或改变表达类，必须写成新合同。

## 5. 唯一执行、成本及保全

Root在全文审阅方法、两个源码、协议、请求与16项pins后唯一派发；原exec chunk `339359` 正常exit0，无timeout、无cleanup。parent只启动一个child，源与输入前后同字，两个原始流完整保留。没有自动重试。

| 原时间口径 | 实际值 | 关系 |
| --- | ---: | --- |
| child user | 0.057241999999999994 s | RUSAGE_CHILDREN差值；唯一child |
| child system | 0.037066 s | 与user相加约0.094308 s |
| parent CPU至receipt前 | 0.089172605 s | 不含child CPU |
| parent+child合计 | 约0.183480605 s | 原float字面保留 |
| wall至receipt前 | 0.209237591 s | 非完整外部归档/上传wall |
| worker CPU至RESULT前 | 0.032033564 s | child内部子集，不再相加 |
| 科学循环及TERMS保全CPU | 0.004134404 s | worker内部子集，不再相加 |
| 科学循环及TERMS保全wall | 0.004136871 s | 同一内部窗口 |

没有据这些小样本计时声称加速比。原输入恢复、metadata审计及本报告/上传成本未混入两点积科学窗口；也未将先前两次元数据口径误断言删除。

完整实际Library包包含32个成员：固定源码/13输入/完整协议/请求/claim、5件实际原文件、root准入和原始工具响应、after-only核验。归档197,729 B，SHA256 `7cb1b3258ac938095a4d5d25e2540f17bf1c05c6c4ddc2b2e72f832f4604a965`；全部ZIP成员CRC/SHA已读回。Library ID：`libfile_fde3_f-b9cd89d807a481918920b481f59c7b97_8da960a3c0b48191a74898256d846263`。

## 6. 精确原件索引

| 引用 | 原件 | 字节数 | SHA256 |
| --- | --- | ---: | --- |
| R1 | actual/scientific/RESULT.json | 4,014 | `35c6be9c54f58868293d3d8c451866411ac5d039bb2cf90f175bfde449aba03a` |
| R1 | actual/scientific/TERMS.bin | 122,880 | `82b5a5c09368cdb9b1246c6be500855f4f8f27a8426c5dc60929d433a907c004` |
| R2 | preparation/METHOD_SOURCE_ONLY_ZH.md | 原全文随包 | 原准备状态保留，实际状态由本报告与R1更新 |
| R2 | preparation/PROTOCOL_FROZEN.json | 5,793 | `1638771d295f1544f463a4c6064d103c5218324679167115a0cf55795430fb7a` |
| R3 | actual/PROCESS_RECEIPT.json | 1,243 | `e8c5ad8cc4766209277d7e57dc12622cfc87a10a459ae9420399fae536c469b4` |
| R4 | preparation/inputs/prior_factor_rank.json | 2,428 | `b4a352b3aae7bdfdded356536688cbbc437a0ba558b338b50feec2af0b82c147` |
| R5 | root准入 | 5,698 | `ef242a9e9379b2ee96ca9daf7bf34783add9080495bb86c8a2d3e1846eba243b` |
| R5 | root原工具 | 1,800 | `5e3cd48e5282067238b0582fdb4dee84ebae076708de9db0adb89d506542b439` |

原准备Library仍为 `libfile_fde3_f-95b740b58e8481919950e1b90463b698_8da960a3c0b48191a74898256d846263`。原SOURCE_ONLY方法不被改写为“当时已执行”。本次Git增量另发布实际报告、原终态和明确白名单；原始activation/adapter/乘积全量留在私有Library。
