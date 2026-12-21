# ALTER 到 Pocket4 三模块 LoRA：来源审计与离线适配

## 结论

ALTER 的固定 B、输入侧 A 映射可以用于 Pocket4 的局部线性适配器，但目前没有足够原件直接执行一次合格编辑。已核的六张量权重可以复用；本次检查的持久文件没有目标层实际输入激活或二阶矩。源码有临时输入缓存，缓存位置与所需输入不完全相同，也没有形成可离线复用的统计原件。

官方零更新锚点是预训练底座，Pocket4 当前 norm/接受域却以已经训练的父模型为参考。两层 PRICE 的父、子 B 原字均不同。根节点随后唯一执行的小规模精确秩检查进一步证明：第一层 scorer 的父、子 B 各秩 2，拼接秩 4，两者列空间交集为零；父 A 满行秩。因此整个父有效更新不属于固定当前 B 的表达类。这个结论仍不能宣称真实有限 guard 输入上的保护不可行。

本交付包含字节布局适配器、离线映射草案和真实输入捕获草案，三者没有被导入或运行，只做 AST 检查。另有根节点实际完成的一个存储因子整数诊断；其结果、成本与来源独立保留。没有新模型 forward、矩统计、LoRA 编辑求解、训练、候选生成、交易或服务修改。源码可适配与小秩结论都不是 NDU 通过。

## 1. 固定身份及读取范围

| 对象 | 固定身份 |
|---|---|
| ALTER 官方代码 | `lzrbit/ALTER@770e482888011db216801645a3971f4627831254` |
| HeptaTrader 源 | `ffec655e69c610e0c4af41c00e3565e84edeb940` |
| Laya 模型 revision | `e4e9ddf21a7b1903b7acffd8814ad4307bf63a67` |
| Laya `common.py` | Git blob `45b5e2a43d437cb50e4ac41320c4c18181749cda`，与安装合同相同的源字 |
| 当前已保存候选 | `8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a` |
| 当前 adapter，9,988 B | `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |
| 声明父候选 | `76d6b1bf3d1b00505277c88a6d93159f3f17fe2511a65f21fc99647cf56b8ff6` |
| 父 adapter，9,572 B | `52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73` |
| 父、子底座标识 | `24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7` |

原几何私包 48,410 B，SHA256 `4e5a15aae574504d3f014a2dea47d7f154e08f3b90ef7a3c6ca24c155630e184`。本次经 Library 正常恢复，核完 13 个 ZIP 成员 CRC、12 项 manifest 的完整 SHA/长度；父 adapter 从原 RESULT 保留的 base64 恢复并核完整 SHA。没有重跑原几何程序、有效权重或范数。

同底座证据有明确层次：原 `inspect_readonly.py` 检查 child.parent_id=parent.candidate_id、两者 base_id 相同、两 adapter SHA 等于各自 metadata，再检查已知完整底座 SHA 对应的 descriptor 身份、header SHA 和三块完整 base tensor。该次记录明确 `atomic_across_files=false`、`base_full_hash_repeated=false`。本次复核的是这些保存原件，没有重新读取远端完整底座，也不把本地源码匹配当作当前 live 安装证明。[E2]

还只读 V65 保存的 status/evaluation/adapter、V60 metadata 和两份指定历史包。`EXISTING_EVIDENCE_INVENTORY.json` 给出确切范围；“未发现统计”仅指这些载荷，不宣称整台 Pocket4 的磁盘上绝不存在其他文件。CoreWSP 的 `final_moments` 属于另一实验，不能复用。29 份源码/说明原字与 Git blob 的完整核验在 `SOURCE_PROVENANCE.json`，复制多出的单个尾换行已按原 blob 修正并留记录。

V65 快照为 114 completed、2 failed、0 running，当前候选 `NO_FORWARD_TRIAL`、未来观测 0、未分配 trial、自动交易 false。这不是本次新读 live 服务的结论。原件用户日期为 2026-12-20，同时保留来源时钟 2026-12-21 15:33/15:34 America/New_York，未改写成新的当前状态。completed 任务也不表示 114 次累计更新到同一模型：配置与记录明确每 job 从指定父模型重新开始。[H4][E1]

## 2. 官方算子与统计的精确含义

统计为未中心化二阶矩：`Cn=E_new[x xᵀ]`、`Cg=E_guard[x xᵀ]`。不能以中心协方差、原始十个价格特征、输出 logits 或梯度统计替代。官方 NPZ 含 n、mean[d]、second[d,d]，数值为 F64；其通用读取器允许 provenance metadata 缺省。Pocket4 新合同必须强制绑定实际来源，因为形状正确的 C 不证明来自正确层和 checkpoint。[A1]

令当前 LoRA 更新 Dc=Bc Ac，官方零更新锚点为

\[
M=C_n+sC_g+\mu I,\quad A'=A_cC_nM^{-1},\quad D'=B_cA'.
\]

代码使用 solve，没有显式求逆。`ridge_map` 使用 NumPy；论文实际配方 `recipe_fs` 使用 SciPy 正定 solve，右端写作 `(A @ Cn).T`，再将 A 转 F32。该配方另把 tier-a/anchor guard 按 1/4、3/4 混合，以 `1e-3*trace(Cg)/d` 设 ridge；`session_s3` 固定 s=3。VLA flow-time MLP 有专门支路，Pocket4 不存在这两个同名模块，不自动继承它们的 null-space/zero 规则。[A2][A3]

通用 map 与 recipe 在实数上相关，但表达式顺序、NumPy/SciPy、LAPACK 和线程配置不同，不能自动声称原字同一。官方输入捕获器需要真实 forward：在目标 Linear 的 pre-hook 读取输入，F64 累加矩，并保留 role、split、行/批次、policy/adapter、dtype、代码和运行版本。它无法由 LoRA 因子恢复输入。[A4]

`ridge_map(anchor="base")` 也不是已训练父保护：它把 ridge 项改成对当前 A 的靠近，右端增加 μA，guard 项仍向零更新收缩。不能因参数名叫 base，就把它解释为当前 B 与另一组 Bp/Ap 的父目标。

官方保存器使用 PEFT 名称、配置、alpha/r 和可补秩布局。Pocket4 当前是 `model.<module>.A/B` 六张量、尺度 1、固定选行/选列支持，不能直接调用该保存器覆盖当前 artifact。本草案只替换指定 A 的原数据区域，保持 header、形状、所有 B 及其余原字。[A5]

## 3. 实际三个包装器及输入位置

| 模块 | 完整 frozen Linear | 保存 A / B | 实际支持 | 所需矩统计的输入 |
|---|---|---|---|---|
| `scorer.1` | 768 → 768 | `[2,768]` / `[4,2]` | 输出行 0..3 | `LayerNorm(m)`，每个 valid answer marker 一个 768 维向量 |
| `scorer.3` | 768 → 1 | `[1,768]` / `[1,1]` | 输出行 0 | `GELU(scorer.1(LayerNorm(m)))`，768 维 |
| `act_head.2` | 256 → 2 | `[1,64]` / `[2,1]` | 输入列 0..63；两个输出都更新 | `GELU(act_head.0(...))` 的前 64 列，每样本一个向量 |

这不是由 shape 猜测。`ResidentDecisionCell.__init__` 先调用 `TradingDecisionCell`，对两个 scorer 安装 `RowLoRALinear`；再单独安装 ACT 的 `MaskedActionLinear`。PRICE 的 `full_effective_weight` 是 `index_add(0,row_index,B@A)`，ACT 是 `index_add(1,col_index,B@A)`。实际 forward 分别在输出选行加增量、先选 64 输入列再加增量，都是两次 F.linear，无额外 alpha/r，base bias 保持不动。已有几何原件从底座读取的三块完整 shape 恰为 `[768,768]`、`[1,768]`、`[2,256]`。[H1][H2][E2]

所以 scorer.1.B 的 4 行不是整个 768 维输出；ACT 的 64 列不是完整 256 维输入。六因子共 2,379 个 F32 词，其中 A 2,368、B 11；有效坐标支持分别 3,072、768、128，共 3,968。

上游 `common.py` 给出 scorer=`LayerNorm→Linear→GELU→Linear`。ACT 的首层输入由 768 维 pooled encoder 向量与 PRICE softmax 的 top1、top1-top2、归一化熵、有效答案数比例四个量组成，总长 772；经过首个 ACT Linear/GELU 才是 256 维。故编辑 scorer.1 会改变 scorer.3 的输入，也可能改变 ACT 输入。`logits.detach()` 仅切断梯度，不切断函数值依赖。[H3]

## 4. 已存在的数据能否提供 C

| 已读对象 | 实际内容/寿命 | 对 ALTER 输入统计是否足够 |
|---|---|---|
| `resident_train._frozen_price_logits` 的 `inputs` | 进程内缓存 whole-scorer pre-hook 的 m 与 marker_mask；PRICE phase 后释放 | m 位于 LayerNorm 前，不是 scorer.1 的实际输入；也没有保存为本次可读原件 |
| `run_closed_action_phase.action_inputs` | 局部缓存 whole-act_head 的 772 维输入；ACT phase 内复用 | 不是 act_head.2 的 256/64 维输入；没有持久原件 |
| `resident_parent_action_cache.py` | 持久 parent ACT logits，行数×2，带父/源/runtime 绑定 | logits 不能恢复 64/768 维输入；源码明确不缓存 PRICE-dependent ACT inputs |
| `resident_predict._prediction_outputs` | 同一预测调用临时复用 scorer 前的 m | 只在该调用内存在，不是统计包 |
| training candidate/status | 参数、loss、梯度摘要、raw probabilities、校准、资源、谱系 | 没有各层 x 或 E[xxᵀ] |
| PRICE 的 10 个 compact features | 原输入工程特征；另一 RAW profile 仍存在 | 不是目标 Linear 的输入，也不是其二阶矩 |
| 原几何包 | 因子、base selected words/整层平方范数、精确支持与 norm 结果 | 是参数几何，不是数据分布统计 |

缓存复用已做了较细的 upstream tensor/version/layout/mode 约束，但那只能证明缓存生命周期内的输入复用。不能把“源码曾有缓存”推成“今天有已保存 C”。旧 RAW/COMPACT 版本还可能让父和子用不同输入政策，必须在新采集合同中固定。若后来发现现成 raw activations，仍须逐模块检查实际 tap、dtype、row/mask 次序、checkpoint、输入政策与生产者终态；不能仅凭文件名补入。[H4][H5][H6]

## 5. 父锚点的真实障碍及极小实际诊断

本次先只作原字比较：scorer.1.B 的 8/8 个 F32 词变化，scorer.3.B 的 1/1 变化。父 adapter 没有两张 ACT 因子；`restore_parent(...,allow_scorer_only=True)` 保留构造器 ACT B=0，所以父 ACT 的有效适配增量为零，不能声称缺失 A 的词变化已测量。

单凭 B 原字不同不能判断子空间。为此根节点全文审阅后唯一运行 `diagnose_fixed_b_parent_class.py`，对两份固定 adapter 的 F32 词作精确整数检查，没有模型/矩统计/训练：

| 实际检查 | 结果 |
|---|---|
| scorer.1 B_parent / B_current | 各秩 2 |
| 4×4 `[B_parent,B_current]` | 秩 4 |
| scorer.1 A_parent / A_current | 各秩 2，最早非零 2×2 minor 都在列 `[0,1]` |
| 两层 PRICE A 父/子原字 | 均不相同 |
| scorer.3 B_parent / B_current | 两个标量均非零 |

原 RESULT 2,428 B，SHA256 `b4a352b3aae7bdfdded356536688cbbc437a0ba558b338b50feec2af0b82c147`。完整非零 minor 是精确十进制整数，保存在 RESULT，不以 float 小数判秩。实际处理 4,692 词、5 个 minor、112 次整数乘，最大 562 bit；没有重新生成参数。

由维数公式，第一层两个二维列空间在 R⁴ 中交集为零。又因 A_parent 满行秩，`col(B_parent A_parent)=col(B_parent)`，故整个父有效更新不能由固定 B_current 的任何 A' 表达。这是整个输入空间上的实数矩阵结论。对有限 guard 样本 Xg，硬匹配仅要求 `B_current A'Xg=B_parent A_parent Xg`；目前没有 Xg。此例列空间交集为零时，硬匹配要求双方作用都为零，是否如此仍需真实输入证据。scorer.3 的非零标量 B 不存在相同的输出列空间障碍，但 RN32、norm 与实际 forward 仍是独立门。

父 process 原件记录一次 launch、exit0、无 timeout、输入与源前后 pin 不变。child user+system CPU 为 0.088073 s，parent CPU 为 0.001746601 s，总 0.089819601 s；科学函数内部 0.004571504 s 是嵌套计时，不能再加一次。parent wall 0.090710858 s。读取这些保存结果没有再次运行诊断。

## 6. 应怎样写父保护目标

先限定同一层、同一组输入，设 Dp=Bp Ap。若目标是保留新任务当前输出、靠近 guard 上的父更新，并以有效矩阵为正则：

\[
J(D)=\|(D-D_c)C_n^{1/2}\|_F^2+s\|(D-D_p)C_g^{1/2}\|_F^2+\mu\|D\|_F^2,
\]

自由有效矩阵的解是 `(Dc Cn+s Dp Cg) M^-1`。固定 Bc 时，令 Q=BcᵀBc，正规方程是

\[
Q A'M=Q A_c C_n+s B_c^T B_p A_p C_g.
\]

右侧交叉项不能偷换为 `s Q Ap Cg`。若 Q 奇异，A 的零空间或最小范数选择还需明定；即使 A 不唯一，有效矩阵 D 可以唯一。如果把正则改成 `μ||A'||²`，左侧变成 `Q A'(Cn+sCg)+μ A'`，是另一方程，不能继续使用上面的右乘逆式。

更一般地，以预先固定的有效矩阵 R 为正则锚点，令 PB 为 Bc 列空间的正交投影。在 M 正定、约束 D=PB D 下，唯一有效矩阵解为

\[
D^*=P_B(D_cC_n+sD_pC_g+\mu R)M^{-1}.
\]

这说明父项可写成具体算法，也说明它不是官方零锚点的同一合同。每个可行 D 的 guard 误差至少为 `||(I-PB)Dp Cg^(1/2)||²`；目前没有合格 Cg，不能给该下界填一个数，更不能用上面的全空间排除宣称观测 guard 不可行。

选行/选列可统一写成 `ΔW=E B A P`：E 是输出行嵌入，P 是输入列选择。PRICE 的 P=I，ACT 的 E=I、P 取前 64 列。若保护目标使用完整输入 x，选列后的 C 是 `P C Pᵀ`，父目标交叉项是 `Dp C Pᵀ`，通常不等于 `(Dp Pᵀ)(P C Pᵀ)`。丢弃列与选中列的交叉作用不能自动删掉。

还有独立的跨层问题：编辑 scorer.1 后，父与子 scorer.3/ACT 的实际输入可能不同。保护父实际输出时，需要成对的父输入 xp、子输入 xc 或父目标输出；仅有同一分布 Cn/Cg 不足。局部目标须减去当前固定 base 在 xc 上的输出，才能构造对适配器的目标，base 在 xp/xc 上的差也在其中。先独立映射三个 A 后，旧下游输入统计不会自动仍然有效。最小可控方案是先限定一个输入保持固定的真实模块，或为逐层方案显式计费并重新绑定受影响输入；不能把三次独立 ridge 写成整网精确保真。

## 7. 缺项与下一次可执行研究的最小数据接口

目前已具备：父/子完整因子字节、底座与代码谱系记录、实际行/列选择、原 norm 域与一个全空间表达类诊断。仍缺以下实际原件：

原几何结果保留了完整 candidate.json 的 SHA 与特定已检查取值，并没有在该小包内保留两份 candidate.json 全文。新采集还应恢复/绑定这些真实 metadata、运行配置与预处理原件；不能只根据旧 source commit 推定实际正在安装的路径和输入政策。

1. **冻结 new/guard 数据分工与顺序。** 每个原样本/答案 marker 的身份、时间边界、RAW/COMPACT 输入政策、tokenizer、padding/mask、重复采样权重。不能把训练反复展示当独立样本，也不能用 future/test 标签选择 strength。
2. **正确 tap 的输入。** 在绑定的完整 checkpoint 下记录每个目标层实际 F32 输入词。scorer 只计原 mask 的 valid markers；ACT 每样本一行并明确取前 64 列。两种样本计数必须分开。
3. **统计及其生产者。** 按固定批次顺序由真实输入生成 n/mean/raw second，保存 producer 源、全部输入 SHA、原执行终态、数值环境、实际计数。需要成对父保护时，另外保留父目标或必要交叉矩；不能伪造为已有两份 C。
4. **明确唯一目标与数值合同。** 是官方零更新锚点，还是新的父锚点/硬保护；固定 s、ridge 规则和唯一末点，绑定 NumPy/SciPy/BLAS、舍入环境及 F32 存储，失败保留原件而不自调参数。
5. **独立候选验收。** 用新 artifact 原字重核支持、rank、B 保持、父相对有效 norm、真实前向/任务质量，再独立检验 NDU。现有母/子参数来源不能替代新候选的 actual receipt。

作为数据量预算，三模块两 role 的完整 F64 second 矩阵总计

`2 × (768² + 768² + 64²) × 8 = 18,939,904 B`。

再加 mean 25,600 B、六个 int64 count 48 B，共 18,965,552 B，尚不含 metadata 与输入词。单个 768² F64 矩阵为 4,718,592 B，已超过此前普通 Colab 私有输入的单件 4 MiB 门；总量也超过原 8 MiB 输入门。该门不能借用旧小实验直接通过。可以在新本地离线合同使用这些实际字节，或另审能证明无损的低秩/分片表示；不能依赖压缩率或把对角矩冒充全矩。

若只做真实 ACT 模块，两个 C 共 65,536 B，加 mean/count 共 66,576 B，离线求解小得多。但此时保护的是在固定 PRICE/ACT 上游输入条件下的最后一层，不能声称恢复完整父策略。三模块需要一次 64 维、两次 768 维 solve；ACT-only 只一次 64 维 solve。数据采集 forward 的时间、显存、矩累加与离线 solve 必须各自计费，不把“没有梯度”解释为没有模型成本。

## 8. 本次源码草案的具体边界

| 文件 | 已实现的源级接口 | 尚未取得的资格 |
|---|---|---|
| `pocket4_layout.py` | 六 tensor 完整 header/extent/F32 有限门；A 原位字节区替换；B、非选 A、header 和长度保持 | 未调用该模块；只有 AST |
| `pocket4_alter_offline_draft.py` | 冻结 contract + raw F64 C 输入；逐模块一次 SciPy solve；一次 A→F32；返回新 bytes 与映射原字 | C/collector/profile 尚缺，contract 为 UNBOUND；没有实际 solve 或候选 |
| `pocket4_input_taps_draft.py` | 对实际 wrappers 装 pre-hook；valid marker/前64列规则；输出 F32 原字；另有固定顺序 moment 函数 | 不主动 forward；本任务未安装 hooks、未记录任何激活/矩 |
| `diagnose_fixed_b_parent_class.py` | 标准库精确存储因子秩、minor 见证 | 根节点唯一实际已通过，见第5节；不等于前三模块执行过 |

离线映射草案目前只实现 `PRETRAINED_ZERO_UPDATE_ON_FROZEN_INPUTS`，拒绝把它重命名成父保护。完整合同 pin 是字节绑定，不是认证任意 caller 声称的 provenance；外层必须独立审实际 collector 原件、FP 环境与源，然后才能执行。新源码没有 MCP/live/交易/自动安装路径。

`moment_from_saved_input_words` 规定按原 batch 顺序做 F64 sums 与 GEMM，再生成未中心化 second；它也不凭 SHA 自行证明模型来源。输出 C 的数值/PSD 近似、舍入与 solve 的稳定性必须在后续真实数值资格内处理，不能由本次纸面推导保证。所有代码不使用 toy 输入替代实际 Pocket4。

## 9. 与 NDU 的关系

这个算子能提出一个具体、低秩且固定支持的权重候选。局部加权平方误差改善、norm 通过、C 上的 residual 变小，都不自动代表实际 ACT/PRICE 更好或未来净收益为正。特别是现有 child 没有 forward trial，旧 PnL/reward/status 不能作为该新编辑的收益证据。

后续应依次保留：编辑前后完整 artifact 和父/代际身份；来源与局部代数门；实际模型前向及结构/存储门；事前固定的质量、风险、成本与 NDU 比较。已有 typed owner 的拒绝/恢复语义可作为研究事务路线，但本调查没有对 Pocket4 接入或调用这条路线。输出矩阵即使数学合格也没有部署权限。新的统计捕获、唯一编辑和新候选验收都须独立冻结，不触碰当前正在运行的其他实验。

## 固定来源索引

论文仅用于辨认方法；实际适配以以下固定代码与本次保留字节为依据。ALTER 代码的 MIT 许可证随完整原件包保留。

- [论文 ALTER v1](https://arxiv.org/html/2612.16706v1)
- [A1 — `moments.py`](https://github.com/lzrbit/ALTER/blob/770e482888011db216801645a3971f4627831254/wsp_cl/moments.py)
- [A2 — `operators.py`](https://github.com/lzrbit/ALTER/blob/770e482888011db216801645a3971f4627831254/wsp_cl/operators.py)
- [A3 — `guard_mix.py`](https://github.com/lzrbit/ALTER/blob/770e482888011db216801645a3971f4627831254/wsp_cl/guard_mix.py)；[固定 s3 程序](https://github.com/lzrbit/ALTER/blob/770e482888011db216801645a3971f4627831254/programs/session_s3/program.py)
- [A4 — `wsp_eval/acts.py`](https://github.com/lzrbit/ALTER/blob/770e482888011db216801645a3971f4627831254/wsp_eval/acts.py)
- [A5 — `lora.py`](https://github.com/lzrbit/ALTER/blob/770e482888011db216801645a3971f4627831254/wsp_cl/lora.py)
- [H1 — `model.py`](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/model.py)
- [H2 — `resident_model.py`](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident_model.py)
- [H3 — 与已安装 pin 相同的 Laya `common.py` blob](https://github.com/NandhaKishorM/laya/blob/a4a8921afebfd852bba0000475cfb6ab737a124c/laya/common.py)
- [H4 — `resident_train.py`](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident_train.py)
- [H5 — `resident_parent_action_cache.py`](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident_parent_action_cache.py)
- [H6 — `resident_predict.py`](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident_predict.py)；[PRICE 输入政策](https://github.com/TrillionniumFoundation/heptatrader/blob/ffec655e69c610e0c4af41c00e3565e84edeb940/research/neuron_learning/laya_cell/resident_price_input.py)
- E1 — `existing_evidence/wsp_root_v63/pocket4_refresh_v65/{PUBLIC_SUMMARY,control,evaluation}.json`，完整路径/长度/SHA 在本包 `EXISTING_EVIDENCE_INVENTORY.json`。
- [E2 — 既有真实几何报告及私包索引](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/11ce5c38852a9186db80ffa31c2b8f8c23655600/research/wsp_pocket4_effective_geometry_20261221_0b80/README_ZH.md)；完整恢复结果在 `evidence_recovery/GEOMETRY_ARCHIVE_AND_FACTOR_BYTE_REVIEW.json`。
- 本次新整数诊断原件：`EXACT_FACTOR_RANK_RESULT.json`、`ROOT_FACTOR_RANK_PROCESS.json`、`ROOT_FACTOR_RANK_CLAIM.json` 与根父监督源码；成本未与前三个 SOURCE_ONLY 草案混算。
