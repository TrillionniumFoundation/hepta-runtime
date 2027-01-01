# 原生 shadow v3 来源适配器：未执行草案

本目录保留原 9 个科学文件，新增对完整 v5 归档的来源校验。原 19 文件 v1、v2 原始 physical/map 在相邻历史目录保存，本目录不改它们。

v5 的全部 1536 行数值报告已完成，但最终 leaf/owner/external 退出都是 1。guard 有 4 次拒读，路径未知。已保存的 HIA 有限数值独审明确 shadow=false，其原字不变。新来源合同必须另有完整原 ZIP、全部证书原字、新独立来源审阅，不能只凭数值报告或终态计数启动。

原 ZIP 6018759 字节已在宿主恢复后重新读回 SHA，与原 owner 相符。完整成员审阅和本目录最终独立源码审阅另行完成。当前模型、head、native、训练、生产全为 0。

composite_v5_provenance.py 只做标准库元数据/字节/来源验证；continuation_shadow_contract.py 先验证 source review 和新 composite admission；run_continuation_shadow.py 保留原科学循环、同 target stage/read/NDU/restore、12 门与 Q16 检查。freeze_continuation_shadow.py 区分 source-only 与 source-input 冻结。完整要求见 CONTINUATION_ORIGIN_PROTOCOL_ZH.md，原始科学文件在 original/，差异在 RUNNER_DIFF.patch。

INPUTS_TEMPLATE.json 含 null 无效占位，不能直接运行。恢复和独审全部完成后才可封存真实输入并由 root 唯一派发。预算仍是 CPU1 / AS512MiB / science120s / outer180s / ZIP32MiB。原计划 9216 cached heads、18432 row dots、4 field96 native、14 Q16 native；当前实际全部 0。

正常或失败终态均恢复，生产采用 0。high-hazard 四系数诊断字段不在原候选内。旧 UNKNOWN 会话 57228 不重放。此草案没有削弱旧 v5 guard，没有把失败协议改绿，没有创建缺失的旧证书。
