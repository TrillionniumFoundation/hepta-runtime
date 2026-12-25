# Pocket 原数值合同与 F32 页事务的精确绑定（v5）

本项将 A11 数值合同、实现源码和原始资格回执绑定到 scorer.1 完整父 norm-anchor。使用原 v9 buffer 代码租约执行3070原字撤销和精确逆操作，没有新模型前向、候选采用或默认入口改动。

## 固定来源

F32 owner 依赖为 hepta-runtime 9547839eb1c613d2878ff81e5ae8283b2048b3da 的 experiments/weight/hia_f32_paged_owner_20261222_a467/。v4九个文件逐SHA复制；旧目录未变。A11 实现和资格来自 heptatrader f46194a37e419e20c130ec0c08a6d863ab9e32d0；规范源码在 research/neuron_learning/laya_cell/，descriptor 在 research/wsp_original32_scorer1_20261222_a467/a11_numeric_guard/execution_bundle/。HIA编译器329f2fa161091262ae6f24bff91256a66047e4f5，与v3/v4一致。

原v3/v4归档已在 hepta-private-ci 88c9d70d77ad6cfbb974ba05c0d803cfea8d9dd8 的 research/wsp_f32_paged_owner_artifacts_20261222_a467/。v3 ZIP1690134B/SHA56f2d86fb8cb637b6a5a7c2c569d55e4a91ce43d521e37091a003dcafe5fb318；v4 ZIP119896B/SHA8f351a35e550f7c11a12e18aa2c370866d91d0db1cf8703cef4f93fe7f239a77。

## 实现范围

numeric_binding.py 提供 PinnedNumericalQualification.load / tensor_binding。固定核验descriptor文件SHA、canonical ID、资格文件SHA、完整父anchor ID、两份实现源码SHA；拒绝重复JSON字段、非有限JSON数字、可变bytearray，输出不与保留资格共享可变结构。

|对象|身份|
|---|---|
|canonical contract ID|7bccaf3b803cc7b9d39242647e03ad7bc0478be5c75f9f37deec1c5fb9640741|
|descriptor文件SHA|232e6c1db72d8761bf164a638ed58730b89bf4004d2c214a6dad50277b981a14|
|完整父anchor ID|7033ea5df5bfea4f6a69d99503433fa3827c4ce3c847082b75571737e01d2c5b|
|A11资格文件SHA|794a6753164b3f880d1b88fae724f863b424dc18feeff88f8b939a5f24135597|
|scorer.1父norm-anchor|741ead2a4b64e46c5d08511aee1a7b4ba8e476a97d95b25e8f4352bfdb5ad26b|
|原父adapter|52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73|
|A11被资格检验adapter|94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0|

这三个模型对象不同。numeric_contract_sha256指完整descriptor文件，numeric_contract_id另行绑定canonical JSON。资格只覆盖 heptatrader.laya-resident-numeric-profile.v1、该合同与父anchor、CPU Torch2.15.0+cpu/NumPy2.3.5、原72当前点及94候选，不是ROCm全输入证明或新权重接受证据。

## 实测

原H job1a29d0cf10c-d253-9275 / digest31ebfcd6585287fb864cadb75673926e106b19fa7ad014dc84626d3ae1de4655，终末exit0、日志完整。

|检查|结果|
|---|---|
|descriptor/回执/源码、canonical ID、完整anchor错配|对应pin门拒绝，0 native calls|
|可变bytearray、纯base冒充父anchor|拒绝，0 calls|
|返回binding/shape别名被改|不影响保留资格|
|实际3070原字撤销|3次buffer native calls，活动对象仍为完整父对象|
|真实A11回执被当作新候选质量|E_WSP_QUALITY_BINDING，0新增calls|
|自行补accepted/forward-qualified字段|E_WSP_QUALITY_SOURCE，0新增calls|
|明确标注的固定拒绝夹具触发逆操作|3次calls，完整2359296父字节恢复|
|已完成拒绝request重放|原结果，0新增calls|

总计6次native调用/6子进程，wall1.047858085s，宿主CPU0.512822796s，子进程user0.322874s/system0.064133s。0新模型前向/BP/质量采用/生产改动。拒绝夹具不冒充科学评测。

RESULT.json 4624B/SHA2ebcaab272fcbaafbfaca244faf67656cb9eeb43df94158363849f31f0002559；INVOCATIONS.private.json 5846B/SHA66ae6f015025807aba8b41ddbcff185b1c042a990b8ecf610f6e7f2edef0c100；SOURCE_MANIFEST.json 1422B/SHAe0954ca92aa80735a6bd1a78a9676537ca1a1358e58b80468b6d7276999f25e3。

## 重现及后续

qualify_binding.py 是固定材料资格驱动，读取上述v4依赖、实际compiler、v3原HIA state/inputs、A7 norm-anchor和A11原材料，均绑定SHA。原目录 /home/REDACTED_OPERATOR/wsp-hia-integration-20261222-a467/f32-a11-binding-v5；重现须用新目录/身份，不覆盖或重放原作业。

helper只形成可审核父绑定，不生成accepted、evaluation_complete、numeric_contract_verified或nested_forward_qualified的候选质量声明。生产质量callback、真实模型参数owner、整事务持久成本合同与默认v9配对接入继续单独推进。默认入口实测与源码差距见 DEFAULT_INTEGRATION_BOUNDARY.zh.md 和 DEFAULT_ENTRY_EVIDENCE.json。
