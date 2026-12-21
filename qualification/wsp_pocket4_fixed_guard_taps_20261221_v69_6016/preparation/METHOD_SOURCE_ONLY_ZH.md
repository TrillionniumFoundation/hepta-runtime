# 固定 ACT40 首条输入的两个精确父 A 点积

状态：SOURCE_ONLY；本目录仅做了原件字节复制、JSON/形状/哈希核对与 AST 解析。尚未导入被测模块，尚未进行任何点积、模型、协方差、求解器或原生调用。唯一运行须由 root 阅读本源码、完整协议和请求后派发。

## 1. 唯一输入，事先固定

取原成功 capture72 的 ordinal 32，即原 ACT40 保护集的第一条；固定 marker 0，不扫描其他样本或 marker。其完整 `scorer1_input` 为 F32、小端、C 连续 `[1,7,768]`，21,504 B，SHA256 `906ff8c945518f6c22d96136b1f7e7854b30b85f4bd1a18e20baf237b712d91b`。marker 0 是前 3,072 B，SHA256 `3cf6f730d9548191438efd5418315d9023cd4654819b1801f40d80b156ba66af`。没有对这些字作数值预览。

原 receipt SHA256 `96315819f21ef3298591c1a50b85eba5871e3740535d33ee4162586787a68116`，`kind=ACT`、`index=32`、`forward_mode=EVAL_NO_GRAD`。原行顺序、row_id 和 input_id 与 STARTED 的 ordinal32 完整一致。原七枚 marker 均合法；选择第0枚不依赖任何新计算结果。

capture 的完整 937 个载荷已作只读 CRC/SHA 核对，共 4,574,023 B。其 `content_bytes=4,560,325` 的口径排除了 STARTED 的 13,698 B。另一个 32 训练输入包有 53 个载荷和1个 manifest，共54个ZIP成员；53载荷为6,496,285 B，含manifest为6,503,533 B。本次两处审计脚本误把这些口径混同导致的元数据断言失败已保留，原捕获/manifest未改，未产生数值调用。

最小输入并非来自53载荷训练包中的替代行。本点直接取原 PhaseA Library 包内 `original72_capture/032_scorer1_input.bin`。原 PhaseA ZIP 为9,109,248 B，SHA256 `76a94d15eafd1e9b565e2e6b1bd149253f58934046f76279257aee4937407539`。

## 2. 父、当前、基础模型和截取层

父适配器：`52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73`。当前适配器：`94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0`。两份完整适配器原件、父/当前 candidate manifest、同基础模型的 head snapshot manifest、capture STARTED 和原已完成 factor-rank 结果均纳入13个固定输入。每件在数值前核完整字节，数值后再逐字复核。

原 base_id 均为 `24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7`。两 candidate 的 `pretrained_base_unchanged=true`、`organ_adapter=FROZEN_IDENTITY`；可变 PRICE 目标仅 scorer.1 四个输出行、scorer.3 一个输出行。当前另有 ACT 最后一层的64列适配器。捕获 STARTED 的六份因子逐字哈希与当前完整 adapter、head snapshot 一致。

实际源码 `DecisionModel.forward` 先运行 encoder、type embedding、可选 transformer head，再取 marker 向量 m；`scorer` 顺序为 LayerNorm → scorer.1 → GELU → scorer.3。`RowLoRALinear` 仅在 scorer.1 的输出维嵌入四行更新。原 `model.py` 的 frozen 参数哈希门与 resident 包装器保留基础参数对象，使 encoder、上游 head、type embedding 和 scorer.0 LayerNorm 均在父/当前适配器修改范围之外。

因此，这里的条件是**同一已固定 common graph 与同一基础参数在 scorer.1 入口之前相同**。本实验对原捕获的固定 k 使用两组精确实数因子。父历史 Torch2.11/当前Torch2.13、原GPU归约及训练模式并未被本实验重新资格化，不能据此声称历史父GPU前向一定逐字产生同一 k。结论只针对明确采用这个保存 k 的层内硬保护目标。

原 parent A 的形状为 `[2,768]`，F32，小端6144 B，SHA256 `3304544c5067dfdc4ed533dd1cfc63ec7cd120ac79edb1a457f9260d363f6e41`。B_parent 与 B_current 为 `[4,2]`；这四行是完整768输出中的选定输出行0..3，不是输入列。

## 3. 两个精确点积与容量

对每个有限 F32 原字，使用整数网格 `2^-149`。零和次正规数的整数幅值是 fraction；正常数为 `(2^23+fraction) << (exponent-1)`，符号另取原 sign bit。±0 的实数值都映射为0。exponent=255 的 NaN/Inf 在任何点积之前拒绝。

有限 F32 满足 `|I|<2^277`。每项乘积幅值 `<2^554`；768项的任意部分和幅值 `<768·2^554<2^564`。因此固定564位幅值容量足够，无一般有理除法或浮点舍入。两行计算：

`z_r = sum_{j=0..767} I(A_parent[r,j]) * I(k[j]), r=0,1`。

实际点积为 `z_r * 2^-298`。逐列固定顺序累加，初值0；严格执行2304个 F32 解码、1536个整数乘法、1536个整数加法、2个点积。这里的乘加计数指科学标量表达式，文件索引/哈希/计时等元数据开销另由父进程完整CPU记录。

保存全部1536个原整数乘积，固定80 B/项：row和负号各1 B、6个零字节、72 B小端幅值。完整 `TERMS.bin` 为122,880 B。两个和以完整十进制整数保留，分母指数298另列。没有以F64近似非零判定，没有容差阈值。

## 4. 与已完成秩结果的逻辑接合

已完成 `EXACT_FACTOR_RANK_RESULT.json` 的 SHA256 是 `b4a352b3aae7bdfdded356536688cbbc437a0ba558b338b50feec2af0b82c147`。它绑定上述完整父/当前adapter，并实际得到：rank(B_parent)=2、rank(B_current)=2、rank([B_parent,B_current])=4。本实验只核该保存结果和全部身份，不重算任何 minor 或秩。

这些秩说明两列空间的交集为 `{0}`，且 B_parent 在R²上单射。若本次固定输入的两个点积至少一个非零，则 `A_parent k != 0`，从而 `B_parent A_parent k` 是父列空间中的非零向量，不能属于当前 B 的列空间。任意新的两行 A 都无法在这个 k 上满足 `B_current A_new k = B_parent A_parent k`。相同基础权重的实数输出项可相消。

若两个点积都是0，则本样本不提供排除见证，仍是正常完成的科学结果。协议不允许因此改选第二个 marker、另一条保护行、训练32样本或另一个 A。

该结论是选定四通道的**精确实数 LoRA 增量**不可精确匹配。它不证明近似 ALTER 目标不可优化，不证明 rounded `F.linear(F.linear(k,A),B)` 无法在容差内匹配，不证明 GELU 后、PRICE/ACT最终输出或NDU无法改善，也不把 ACT40 变为新的独立部署分布。

## 5. 一次正常运行与完整保全

13份输入共479,585 B，单件最大219,353 B。worker与parent全部源码已固定；平台Python完整文件哈希和uid/gid/mode独立绑定，不要求平台二进制归当前任务owner所有。

child预算为CPU soft3/hard4秒、AS128 MiB、FSIZE1 MiB、NOFILE32、nice+15；正常wall截止8秒。parent CPU spawn前3/10秒、spawn后3/5秒。与此前真实秩诊断同类的正常监督不构造故障、不测试崩溃。固定key、create-only durable claim，只允许1个child；异常/未知不自动重发。

worker的科学输出≤139,264 B：TERMS122,880 B、RESULT≤16,384 B。两原始流各受1 MiB文件上限，连同父receipt总封套3 MiB。新准备不执行归档/数值预览；实际完成后的Library保存另按完整原字进行。

worker成功状态仅意味着这两个固定点积执行完且原件未变。父还要求正常exit0、无timeout、两点积/1536乘/1536加计数、源与输入前后同字。`fixed_B_cannot_match...` 可以为 false，不能与执行成功混用。

本次没有模型forward、Torch/NumPy导入、协方差、拟合、梯度、候选写入、交易、原生HIA、历史秩重算或其它样本扫描。`REQUEST_FROZEN.json` 仍待root最终源码审阅与唯一派发。
