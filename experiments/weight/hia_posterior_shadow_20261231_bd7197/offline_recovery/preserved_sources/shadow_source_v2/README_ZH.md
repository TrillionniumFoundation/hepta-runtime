# 三失败来源与 v4 数值审查后的原生 shadow

本目录是来源准入 v2。原始九文件位于 original/，保持 SHA 不变；旧19源 v1、其 SOURCE_FREEZE 和 INPUT_ADMISSION_BLOCKED.v1/v3 在外层保留。新版没有执行或改写旧版，也没有改变原候选与数值规则。

## 当前来源

原 main、continuation-v2 checker、numeric-completion-v3 都真实失败，原360秒方案永久 CLOSED_FAILED。v2已经生成原缺失64行并完成cold，得到保留1472行原字prefix的1536行逻辑唯一面板。独立120秒的 saved-numeric-audit-v4 已真实完成后续保存数据审查，三个失败回执保持原字。

v4的数值资格通过不代表两个原字段的质量门通过。完整六族12门必须保留；目前高hazard门失败，不能由平均收益覆盖。若来源准入成立，新shadow仍会对这两个原字段执行实际同一F32目标的stage/read/NDU/restore，并如实拒绝采用。后续高hazard解析字段是另一项事后诊断，不参与本次候选选择。

## 四层检查

1. 原失败ZIP、原30科学源、1472行prefix及其独立审查必须字节一致。
2. physical模块验证真实v2/v3失败及v4的来源冻结、归档、owner/outer/intent/阶段终态、pair证书、完整面板与累计计数；fresh_check角色明确指v4独立数值审查，不冒充旧checker成功。
3. 原生shadow来源及输入各自冻结，由独立source review和逐role/path/bytes/SHA的composite admission准入。元数据准备不等于科学执行。
4. 原同一target三代读出、原12门、Fraction包络、Q16全word/误差/范围、恢复与真实计数完全不变。

科学完成预算：9216缓存head、18432行dot、4 field96 native、14 Q16 native。没有Core状态推进、训练、LP、选新候选、重编译或VM。1CPU、512MiB AS、科学120秒（100秒停止新工作、20秒恢复），外部180秒、ZIP32MiB。计划值不代替实际账本。

即使所有门通过也恢复parent；production始终0。已确认stage后在Python控制路径内恢复，进程死亡或native结果未知必须保持失败/未知状态。本目录不提供生产CAS、持久journal或崩溃恢复保证。

## 审核入口

- CONTINUATION_ORIGIN_PROTOCOL_ZH.md：明确来源版本、真实失败链及原科学规则。
- composite_common.py：原失败ZIP/prefix与公共纯元数据工具，保留v1原字；旧成功格式的数值函数不调用。
- composite_physical.py：v4原字来源链、固定角色与实际计量验证。
- continuation_shadow_contract.py：独立source/composite准入、候选和既有native身份。
- run_continuation_shadow.py：原科学循环，只更换来源入口与结果身份；RUNNER_DIFF.patch列出与原runner的差异。
- INPUTS_TEMPLATE.json：全部角色模板。真正执行必须另生成完整输入与SOURCE_INPUT_FREEZE，禁止用占位身份启动。

固定字段dyadic核仅用于v4离线证书验证。实际shadow仍从真实target读出，不用缓存系数替代参数编辑的观测。
