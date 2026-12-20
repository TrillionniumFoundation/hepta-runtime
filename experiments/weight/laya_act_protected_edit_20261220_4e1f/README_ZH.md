# 实际 Laya ACT 保护编辑：2026-12-20 独立验证

**原部署函数实测已经完成。** 四臂原ACT类与独立Torch图逐字相同，完整三层预算全部通过，
受保护编辑在32个PRICE输入上的64个ACT输出字不变。原始决策门下四臂ACT接纳均为0、
平均成本均为0.5；软件和预算验证通过没有转化为模型质量提升。

本目录新增当前实际capture的输入绑定、部署数值语义验证与候选preflight。
不新建HIA浮点算子、publisher或journal。既有HIA H49/Q147、ACT64、F32 cohort
资格分别属于旧实验，没有计为本轮新增结果。

## 冻结对象与新工作

输入是已有72行实际隐藏状态：40个已曝光ACT训练行、32个PRICE保护输入；
完整adapter为9988字节，ACT A为1×64，B为2×1，base完整头为2×256。
捕获包SHA为 `36a9e6392fcd43c58085844f5991295555178e153f9bfb454023597dc41cdae2`。
本轮不制造新标签，不重新运行编码器，不打开训练器或交易接口。

`act_contract.py` 验证完整输入、逐行hash、完整safetensors布局和参数掩码。
`act_numeric.py` 提供独立整数IEEE32参考、精确stored-word预算和可选Torch图。
`act_preflight.py` 将因子变化、effective变化、保护漂移与原生接口请求分开。
`deployed_oracles.py` 执行SHA绑定的原始类及完整三层预算函数。
`run_torch_validation.py` 复核四个固定候选，`build_torch_bundle.py` 固定传输与执行输入。

## 已完成：独立整数F32四臂重放

以下是逐操作RNE32、分开乘加的独立参考，不是原GPU规约树或Torch库等价证明。
四臂共同读取同一完整源adapter；三个候选仅改变A/B共66个词。

| 臂 | 相对父effective层L2 | 32个PRICE输入上ACT输出最大漂移 | 保护输出字变化数 | 合并/未合并输出字差数 |
|---|---:|---:|---:|---:|
| noop | 0.00166279076245 | 0 | 0 | 57 |
| direct_unprotected | 0.00499994983354 | 5.957763671875 | 64 | 59 |
| direct_protected | 0.00499995034142 | 0 | 0 | 51 |
| permuted_labels_unprotected | 0.00499995023721 | 5.957763671875 | 64 | 60 |

noop参考输出仍有51/144个F32词与原GPU捕获不同，最大绝对差0.000244140625。
小误差不能称作word parity。保护零漂移只相对同一参考算子上的noop，
没有证明PRICE预测质量、NDU、未来数据或交易收益提高。

三个候选的ACT有效层附加精确门均通过，因子词L2却约为0.728；两者约束不同。
完整全局预算必须计入PRICE两层已有变化，不能由该表推出。
整数参考四臂耗时50.93秒；脱敏数值在`INTEGER_REFERENCE_RECEIPT.json`。
没有训练步数、encoder调用或native owner调用。

## 已完成：原部署Torch实测

已冻结190761字节脚本，SHA `8637e3648c9ec4a5d1a16b60e30ceb43d6c5fb8747a39decfaf4e5841e166a97`；
manifest SHA `8d9af71c4cd5316121ec024d74f35006132ab36be23296632c6662c6c2abc5c6`。
实际pocket进程成功退出，exit_code=0，日志完整、无超时、无截断。
PyTorch为2.13.0+rocm7.14.0，单线程CPU，验证器墙钟3.296148秒；
20项测试全部通过、零skip（测试0.350秒）。源码模块、输入、profile、依赖均绑定冻结摘要。
实际运行四个原ACT类前向、四个独立Torch图、四次原始推理门、四次完整三层norm_report；
总计28次主体F.linear与8次F64 softmax，测试图另计，无encoder/optimizer/native owner调用。

| 臂 | 原norm_report全局L2比 | 原逐层+全局门 | 原ACT接纳数/40 | 原cost均值 | 保护输出字变化数 |
|---|---:|---|---:|---:|---:|
| noop | 0.000331335034151 | 通过 | 0 | 0.5 | 0 |
| direct_unprotected | 0.000386583025429 | 通过 | 0 | 0.5 | 64 |
| direct_protected | 0.000386583037147 | 通过 | 0 | 0.5 | 0 |
| permuted_labels_unprotected | 0.000386583034742 | 通过 | 0 | 0.5 | 64 |

全局分母使用三个完整父权重矩阵，没有丢掉scorer的不可编辑行；两层PRICE已有变化均计入。
scorer.1的相对L2为0.000308449492771，scorer.3为0.00468838412870。
原candidate和当前config的objective相等；原源码、candidate/config执行前后SHA不变。
四臂原F64概率与独立参考概率最大差为0，post-storage effective矩阵也逐字匹配整数参考。

**不同计算图仍不能互称逐字等价。** noop原类CPU输出与原GPU捕获有114/144字不同，
最大差0.000732421875；原CPU的合并/未合并输出有64字不同，独立整数参考与CPU有119字不同。
这不影响本次同后端paired保护和原门结果；它限制了可宣称的GPU/数学等价范围。

完整公共结果在`TORCH_RESULT.json`、`ORIGINAL_NORM_REPORTS.json`、`TORCH_TESTS.log`和
`TORCH_EXECUTION_RECEIPT.json`。111148字节私有详情已完整分页回读，SHA为
`2291b2e6433187b1b7473c6ad4726db6aee768cc213942d6daabc8935a7d05dd`，未提交参数或隐藏量。

完整原源核验哈希和版本链见`SOURCE_BINDINGS.json`。原冻结温度约2688.915，
原门槛5/6；raw argmax选择ACT0不能据此宣称原决策已接纳ACT。

## 原生接口与仍需分开的资格

现有部署MCP的artifact_patch仅接受单tensor；两张量候选需要已存在的isolated cohort owner。
本目录生成原接口协议，分别记录每成员/整体因子词L2。调用方需绑定真实binary、
profile、kernel和source完整SHA；实际返回artifact_id后才可调用原restore并回读整个文件。
本地rollback文件和source相等只是字节检查，不是已执行HIA回滚证据。

全部当前行已经曝光，quality_admission仍为false。原生事务已有两组独立完成证据：
[实际4-call patch/replay/restore/replay](../hia_act_cohort_actual_20261220_4e1f/README_ZH.md)；
[真实HIA质量拒绝触发原owner恢复](native_cached_quality_v2/README_ZH.md)，后者为本地2次owner+1次HIA质量调用，
双方成本均为0.5，严格改善失败，因此自动生成与源完整字节相同的隔离恢复产物。
原source、生产模型和incumbent pointer未变；Python-only两次调用方案仅prepared、0 owner。
GPU规约逐字等价、未曝光留出质量、NDU及真实未来收益仍需要各自证据。

原 DELIVERY_MANIFEST.json 保留首批17文件的历史身份（commit 940a018018fc417591d882d391a74cce871562a5）。
本次仅补充本段结尾状态，上述四臂数据没有改动；新增文件与当前README由 CACHED_QUALITY_DELIVERY_MANIFEST.json 记录。
