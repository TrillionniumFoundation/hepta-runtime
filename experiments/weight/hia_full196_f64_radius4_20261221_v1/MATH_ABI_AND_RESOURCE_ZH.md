# 原生 full196 F64 R4：待审数学、ABI 与资源设计

本文件冻结设计选择，尚未发射 HIA、导入 assembler、计算新实际模型范数或运行 native。当前不具备原生资格结论。目标只有：给定原独立参考 `R[196]` 和候选 `C[196]` 的有限 F64 原字，精确判定

`sum((C[i]-R[i])^2, i=0..195) <= 16`。

输出同时保留完整精确平方和，便于独立审计；没有提前停止、只算147项或截断高位。原始 R4 参考与当前编辑源是不同角色，必须由调用方分别绑定。

## 1. 数值单位及宽度证明

把每个 F64 映射成单位 `2^-1074` 的有符号整数。令 raw exponent 为 `e`、fraction为 `f`，则：

- `e=0`：`m=f, s=0`；
- `1<=e<=2046`：`m=2^52+f, s=e-1`；
- 数值整数为 `(-1)^sign * m * 2^s`；`e=2047` 在整批预验证时拒绝。

设最大幅值整数 `M=(2^53-1)*2^2045 < 2^2098`。任意两有限F64之差幅值小于 `2^2099`。因此完整196项平方和

`S <= 196*(2M)^2 = 784*M^2 < 2^4206`。

66个u64提供4224位，足够保留完整分子。真实平方和等于 `S*2^-2148`，固定阈值16恰等于整数 `1<<2152`。比较必须针对这些整数，不使用普通F64减法、平方、求和或开方。

原34-limb可保留差幅值，却不足以直接保存完整分子。另一合法设计是先精确拒绝任一 `|delta|>4`，再在34 limbs内处理剩余项；该方案能判定R4，但其大差拒绝分支不输出完整平方和。本提案选择66 limbs以统一提供每个有效输入的完整精确结果，避免把部分和写成完整196维范数。

## 2. 用53位稀疏乘积代替通用大整数平方

对每一坐标，设参考整数为 `A`、候选整数为 `B`。使用恒等式

`(B-A)^2 = A^2 + B^2 - 2AB`。

算法先给累加器加上 `A^2`、`B^2`；符号相同则减去正的 `2|AB|`，符号不同则加上它。相同符号的减法不会下溢，因为 `A^2+B^2>=2|AB|` 且已有前缀和非负。加上平方、尚未处理cross的中间值也有统一上界：在最后一个坐标至多为 `(4*195+2)*M^2=782*M^2<2^4206`。故全部前缀和与中间量都适用66-limb界。

F64的每个mantissa小于 `2^53`，所以每个坐标只需3个53×53位乘积：

- `m_A*m_A`，移位 `2*s_A`；
- `m_B*m_B`，移位 `2*s_B`；
- `m_A*m_B`，移位 `s_A+s_B+1`。

移位最大为4091。每个乘积小于 `2^106`，存成两个u64即可。采用32/21位拆分，令 `m=m0+2^32*m1`、`n=n0+2^32*n1`：

```
p00 = m0*n0
p01 = m0*n1
p10 = m1*n0
p11 = m1*n1
t   = (p00 >> 32) + p01 + p10
lo  = (p00 & (2^32-1)) | ((t & (2^32-1)) << 32)
hi  = p11 + (t >> 32)
```

`p00<2^64`，`p01,p10<2^53`，`p11<2^42`，`t<2^54`，`hi<2^42`；每个中间量均由u64精确保存。该段是数学伪代码，不是已发射或已资格化HIA。

把 `(hi,lo)<<shift` 写入已清零的66-limb term，最多写3个相邻u64。`q=floor(shift/64)<=63`，因此最后一个位置最多为65；没有越界。余数为0时必须走独立分支，不能先计算右移64位再用select丢弃。其加减、比较沿用已有34-limb同类原语的逐字carry/borrow算法，在新的独立源中固定宽度为66，不改旧文件。

正负零的mantissa都是0，数学上相等；raw sign仍留在输入和绑定中。全196个坐标均处理，且所有392个词先通过有限性验证。即使一个早期坐标已使S大于16，也继续得到完整精确S。

## 3. 输入ABI（提案 v1）

导出名：`hia_full196_f64_radius4_v1`。借用的三个缓冲区为 `(wire readbuf, expected_header readbuf, output mutbuf)`，复用既有六个原生C参数封装。所有宿主缓冲区互不别名并带双侧canary。

`HEADER_BYTES=256`，`ROW_BYTES=32`，`DIM=196`，`INPUT_BYTES=6528`，`EXPECTED_BYTES=256`，`OUTPUT_BYTES=2048`。数量必须恰为196，不接收短前缀。

输入header前8个u64：

| word | 必须值 |
|---:|---|
| 0 | little-endian ASCII `HR4F0001` |
| 1 | version 1 |
| 2 | 196 |
| 3 | row bytes 32 |
| 4 | output bytes 2048 |
| 5 | squared radius 16 |
| 6 | squared grid denominator power 2148 |
| 7 | flags 1：固定原独立R4参考角色 |

后192字节依次是6项外部32字节承诺：数学/调用协议、原参考artifact、原参考196个F64字、候选artifact、候选196个F64字、全部row body。原生入口逐字比较完整expected header；宿主先检查完整wire和body摘要、重新拼出两组196字并核各自摘要。kernel不新增SHA实现，也不声称仅比较header就验证了来源。

每行4个u64为 `[ordinal, original_R_f64_word, candidate_f64_word, reserved0]`。ordinal必须连续0..195，reserved必须0。原布局是4行，每行48权重加1bias：Q147为前三行，B49为最后一行；bias索引48/97/146/195不能漏算。

kernel只接受F64字，不做JSON或F32转换。若Q147来自F32，宿主必须精确lift：不能把F32的短十进制打印如`0.1`重新当作原F64值。B49保留其既有F64原字。原JSON parser的token规则、非Q原始拼写和B49不变门仍单列。

## 4. 输出与消费条件

输出固定2048字节：

- header `0..767`，其中word64..95回显完整输入header；
- 完整平方和S在offset768，以66个little-endian u64保存，共528字节；
- offset1296起为528字节term，offset1824为16字节小乘积暂存；余下保持零；成功前清掉offset1296..2047全部scratch。

输出header word0最后写入ASCII `R4F_DONE`。word1=version1，word2=196，word3=16，word4=2148，word5为 `within_radius4`，word6=66，word7=实际完成的196项，word8为整数比较结果（0等于、1小于、2大于），word9为证明界4206；其余未定义header字为零。

**status=0表示完成了有效输入的数学计算，不能单独当作R4通过。** 有限但超预算的输入仍返回完整S、成功完成标志及 `within_radius4=0`。准入必须同时要求：正常native返回、status0、完整magic、绑定与shape一致、196项完成、固定16/2148、比较字段一致，且 `within_radius4=1`。后续owner和质量门仍不可省略。

拒绝合同：

- status1：magic/version/固定字段/reserved错误；
- status2：长度、数量、ordinal错误；
- status3：独立expected header不一致；
- status4：任一参考或候选词为NaN/Inf；
- status7：内部算术/容量不变量失败，不得使用输出。

全部结构及有限性检查完成前不写输出，status1..4要求完整哨兵原字保持。通过预验证后先清零output；内部status7允许scratch或部分S变化，但magic必须为零。消费者拒绝所有非零status，不从部分和推定R4通过。任意失败都不自动重试同一key。

## 5. 固定功能验证与资源提案

`FUNCTIONAL_TEST_PLAN.json` 给出32个有效计算例（19个R4内、13个R4外）和44个拒绝例，共76次未来native调用。都是合成196对，不读取新的模型、盲样本或真实checkpoint。另设4个宿主wire/body/reference-head/candidate-head绑定拒绝例，不进入native，也不引入新JSON parser或owner调用。此时只写测试规格，没有生成参考结果或执行这些例。

每次完整有效输入的固定数学工作：392个F64幅值/符号拆解，588个53×53乘积（2352个u64小乘），588次66-limb加/减，总38808个wide算术迭代。32个有效例共6272个坐标、12544个拆解、18816个小乘积、75264个u64乘法、1241856个wide迭代。以上是源码计划推得的上界/固定工作，不是已测运行成本，也不把它们写成独立instrument计数。

计划沿用已保留的qualified compiler和修复过的独立launcher模式：本地单CPU8、nice15，worker CPU硬限30秒、AS1GiB、FSIZE8MiB、core0；父CPU10秒/AS256MiB；组wall45秒、外层55秒；一次assembler、一次顶层machine emission加一次wrapper reemission、一次linker身份查询、一次shared link、一次ELF load、76个entry intent/return、228次FENV读取与76次恢复。以上须在代码完成、独立审查与最终冻结之后才能消费。

新输入约0.5MiB、原始输出约0.15MiB，当前工作不需要GPU或安装环境。Colab/Kaggle未ready只作为先前带时间戳观察，不能推断其永久不可用；真正执行时仍核当前CPU/空间和工具身份。native资格不得借用Python结果替代。

## 6. 审阅后实施顺序

1. 根审数学、ABI、测试清单及资源；当前仅准备权限，不执行内核。
2. 独立目录实现u53乘积、66-limb累加、wire/reference/固定fixtures；纯宿主功能资格将单独记账，不调用旧科学key。
3. 冻结全部输入、源、工具、预计完整输出，交独立审查；原v2不变。
4. 唯一native功能运行与后验；失败原件/成本保留，不自动修候选或放宽门。
5. 保存Library私包及公开无权重代码/标量证据。与真实owner路由、收益/Actor/NDU联合准入另列，不能凭本算子通过替代。
