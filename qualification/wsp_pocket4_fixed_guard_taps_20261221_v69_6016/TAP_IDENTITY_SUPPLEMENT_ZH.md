# Pocket4 历史输入捕获的身份补充与剩余离线编辑缺项

状态：原始字节与来源审计已完成；本审计没有重新运行模型、计算二阶矩或拟合编辑。本报告是 V65 来源报告之后的新证据补充，保留 V65 当时可见证据及原文。另一个已获准的固定 ACT40 单输入精确点积已经完成，实际结果单独记录，不与本审计的零数值调用混计。

## 1. 证据缺口的实际变化

此前“手边尚无相同适配器身份的输入 tap 原件”这一缺口，现已由历史成功 capture72 的原始载荷补齐。已正常恢复并完整核对937个载荷、72份逐行回执和开始清单；前32条是 PRICE 训练集，后40条是事先选定的 ACT 保护集。两个 scorer 输入和 ACT 最后一层输入均有原始 F32 字节。当前适配器六个因子的逐字身份与捕获开始清单、head snapshot 和当前完整 safetensors 相符。[S1–S3]

这不等于已经存在经过资格化的 ALTER 二阶矩文件。本次没有构造 Cn/Cg，没有下载大基础模型，没有调用任何 forward，也没有把已曝光样本解释为新采集的部署分布。历史552条尾部重放的 FAILED 状态仍保留，未拿它替代成功 capture72 的生产来源。[S1,S5]

| 本次读取的原归档 | 字节数 | SHA256 | 本次核对范围 |
| --- | ---: | --- | --- |
| 原 PhaseA R7 完整包 | 9,109,248 | `76a94d15eafd1e9b565e2e6b1bd149253f58934046f76279257aee4937407539` | 整包 SHA；capture72 全937载荷 CRC/SHA；未解释无关PhaseA成员 |
| 原 joint W1/W3 包 | 4,352,187 | `e22c127e813592adb4fd534fd589bb39e040c90370bf8abc3c7d3f852435671a` | 整包及嵌入53载荷输入包的完整字节身份 |

原 PhaseA Library 为 `libfile_fde3_f-283dd6d1dfe88191a81729b774291622_8da960a3c0b48191a74898256d846263`；joint 包为 `libfile_fde3_f-c7e671c99f6c8191817636f4650f96ea_8da960a3c0b48191a74898256d846263`。额外历史480条仅保留既有依赖定位，本次未逐条恢复、重核或数值求值，不能把6241成员的依赖声明写成本次完整数据验收。

## 2. 父、当前与基础图身份

| 对象 | 完整原身份 |
| --- | --- |
| 父适配器 | 9,572 B；`52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73` |
| 当前适配器 | 9,988 B；`94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |
| 父 candidate | `76d6b1bf3d1b00505277c88a6d93159f3f17fe2511a65f21fc99647cf56b8ff6` |
| 当前 candidate | `8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a` |
| 同一 base_id | `24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7` |

父 manifest 为15,726 B，SHA `e95792264cb554d8d091d6d8e6ef65d68b293f8df2a9c29cb418e2251273f904`；当前 manifest 为219,353 B，SHA `4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9`。两者声明同一 base_id、`pretrained_base_unchanged=true` 与 `organ_adapter=FROZEN_IDENTITY`；PRICE可变目标是scorer.1/scorer.3。[S2]

实际源码的 frozen 参数门和 resident 包装器支持：scorer.1 之前的 encoder、type embedding、可选 transformer head 和 LayerNorm 不在这些适配器的编辑范围。该“同基础图”口径来自绑定的manifest、head snapshot、冻结门及源码关系；本次没有重新下载或逐字核对整个大基础checkpoint。父历史Torch2.11/ROCm7.13与当前Torch2.13/ROCm7.14不同，也不能由图相同推断历史GPU入口逐字相同。新的单输入诊断明确使用同一个保存k。[S2,S3]

## 3. 六因子的真实模块嵌入

不能仅从A/B形状把三组适配器都解释成输出行。原 `model.py`、`resident_model.py` 与公共图已精确定位。[S3]

| 模块 | 完整层 | 保存 A、B | 嵌入位置 | 原输入tap |
| --- | --- | --- | --- | --- |
| scorer.1 | 768 → 768 | A：2×768；B：4×2 | 完整768输出的行0–3；RowLoRALinear | LayerNorm后 `[1,7,768]` |
| scorer.3 | 768 → 1 | A：1×768；B：1×1 | 唯一输出行 | 当前scorer.1与GELU后 `[1,7,768]` |
| act_head.2 | 256 → 2 | A：1×64；B：2×1 | 输入列0–63；MaskedActionLinear | 完整 `[1,256]`，适配器消费前64列 |

PRICE路径的两个F.linear实现 `B(Ax)`，在输出末维 index_add；full_effective_weight 用维0嵌入。ACT路径先取64输入列，再两次F.linear；full_effective_weight用维1嵌入。保存B的四行不是完整层的全部输出，也不是输入列。没有额外未绑定的LoRA alpha缩放。

公共图为 marker → LayerNorm → scorer.1 → GELU → scorer.3。ACT图结合 pooled768 与四个PRICE统计量，再经过772→256层、GELU、act_head.2。因此：

- scorer.1的原入口可作为同基础图下固定层内输入；scorer.3的当前入口已经依赖当前scorer.1。若同时改两层，不能把保存的当前入口当作新模型的端到端入口。
- ACT参数即使不变，PRICE编辑仍可经四个统计量改变act2_input；“ACT因子不变”不能代替ACT输入资格。

## 4. 原 capture72 的完整性、角色与两次审计修正

原状态为 `CAPTURE_COMPLETE_NOT_REPAIR`，72 started/returned、72回执、0参数写入、0训练步、0新候选，`heldout_quality_claimed=false`。本次全部937载荷CRC/SHA及72回执的原顺序、身份、shape/dtype、`EVAL_NO_GRAD`已核。这个检查没有独立复跑原捕获模型。[S1]

| 原集合 | 条数 | scorer.1/3各自marker向量数 | ACT2向量数 | 角色 |
| --- | ---: | ---: | ---: | --- |
| PRICE32 | 32 | 224 | 32 | 原训练角色，不能替代guard |
| ACT40 | 40 | 280 | 40 | 原预选保护集，已曝光，非新分布 |
| 合计 | 72 | 504 | 72 | 本次没有统计或浮点扫描 |

原mask声明七枚marker均合法。未来统计若用全部marker，须冻结选样规则和n，不能根据编辑结果更换。joint输入包的96个训练X/H/logits切片均与原capture32逐字相同。该53载荷包本身不提供ACT40替代行；本次保护输入直接来自原capture72。

两处metadata口径曾触发本审计的错误断言，旧源、失败和最小diff均保留，原生产文件未改：

1. 53是载荷数；加7,248 B的manifest后为54个ZIP成员。载荷6,496,285 B，全部成员6,503,533 B。
2. capture `content_bytes=4,560,325`不含STARTED的13,698 B。937载荷实际合计4,574,023 B。

第一次错误审计exit1工具wall0.027672509秒，第二次exit1为0.162391723秒；修正后byte-only审计exit0，工具wall0.45181025秒。这些是元数据处理成本，不能写成新的科学运行，也不能被最终成功覆盖。

## 5. 新主分支和失败552尾部提供什么

固定Git版本为 private-ci `58f88e255e0531691a97c257dce6d74c1e0d5484`。10份报告/依赖/源码共62,791 B已全文取回并核Git blob；父manifest另按完整blob和SHA恢复。[S4,S5]

这些来源补齐 `LEGACY_RAW_CAUSAL_QUOTES_V1`、同parent52adec/child94a8/current candidate8fe51/base的绑定。Any-four报告的1/7/18 of32是特定理想父图、有限预算及不同松弛域下的训练正确数上界，不是整个模型无可用编辑的证明。Joint原实验使用selected4理想神经元与其余764保存H的混合图，不能与完整理想父图的松弛无条件混同。

552尾部新重放实际FAILED；记录含CPU边界及ACT2输入264/552超过原门。其它五类张量有限点NOOP通过，不等于全图逐字复现。本补充采用原成功capture72，未将失败分支回填为合格的新producer；额外历史480仍只有依赖定位。

## 6. 对 ALTER 离线编辑仍需冻结的具体合同

官方 `lzrbit/ALTER@770e482888011db216801645a3971f4627831254` 的moments/edit代码在V65已读：统计是未中心化的 `E[x x^T]`，并保存n、mean、second。新的tap使有限32/40角色下的统计工作有了确切输入来源，但本增量尚未计算任何Cn/Cg。[S6]

若构造两组各三模块的完整F64 second，4份768×768加2份64×64共18,939,904 B；均值25,600 B、六个64位计数48 B，总18,965,552 B，尚未含容器/来源。这里只是格式容量推导。单个768矩阵4,718,592 B超过旧私有通道单件4 MiB；后续应正常分片并保存完整重建规范，不能依赖压缩率或套用旧小包预算。

最小后续合同需固定五项：

1. PRICE32作为new、ACT40作为guard；每模块具体切片、marker规则和n，完整绑定原937载荷/回执。
2. 明确只做同k层内目标还是新端到端保护。联改scorer.1/3或PRICE→ACT时，旧下游输入不能靠推断充当新输入。
3. 统计精度、F32原字升格、累加与对称化、求解器/μ/strength、一次候选序列化、资源上限及失败保全；不能由文件名补这些约定。
4. 若保护父锚点，固定Bc时右端保留 `Bc^T Bp Ap Cg`；不能偷换成 `Bc^T Bc Ap Cg`。μ‖A‖²与μ‖BA‖²也不是同一正则。
5. 独立原质量、策略和成本验收。解方程成功、层内误差下降或本次代数见证都不是NDU收益，不授权部署。

对“固定当前B并精确保留父四通道增量”，另行获准的唯一单输入计算现已给出严格限制：ACT40首条marker0的两个父A点积均正，结合原B秩结果构成层内硬保护不可达见证。该实际报告独立保全；它没有排除近似ALTER目标、改变表达类的研究或其它权重编辑。

## 7. 来源索引

- [S1] `TAP_IDENTITY_BYTE_REVIEW.json`、私有72行worklist和原capture MANIFEST/STARTED；manifest SHA `275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180`。
- [S2] 原父/当前adapter、candidate manifests、head manifest；head SHA `1616fd793dd7328364d0c854152231712320af3f6299ee05389c7f5a0913d8ac`。
- [S3] model.py `64bfa801f4d98c795f64d76fedea70c377b5b9225a26d73c426893e5338be29d`；resident_model.py `5d4c0dc65fd5b765f4f01e949220854a352ef5cb2e984e5551d2470ec4f34cdb`；common.py `09367ede4c900fba2116e3dfdfe857dce63aa717e773b63f91051a1bc1191e7f`。
- [S4] `git_originals/FULL_GIT_BYTE_READBACK.json`；固定58f88e的any-four、joint、price-semantics报告与依赖。
- [S5] 同commit的552-tail报告blob `22f18acade3653efa41e2a3e569ee2ae46400c4d`、原依赖和prepare源码；FAILED保持原样。
- [S6] V65已冻结官方ALTER源码和来源报告；本增量未重新执行官方编辑器。

原始activation、adapter和完整私有来源进入Library；Git只按明确白名单发布源码、scope、报告和小型终态。V65、552失败、两次审计计数错误、本次唯一点积分别保留。本次没有新的live Pocket4健康、交易或部署核查。
