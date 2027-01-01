# Continuation shadow v3：完整 v5 归档的来源适配草案

## 状态

这是来源适配源码草案，不是执行或准入记录。原 9 个 shadow 科学文件、历史 v1 的 19 文件、v2 physical/map、全部失败记录保持原字。旧 metadata 会话 57228 终态 UNKNOWN，不重放、不补造终态。

v5 原规则新执行报告覆盖全部 1536 行数值检查；v5 leaf、owner、真实外层退出均为 1。严格 task-file guard 记录 4 次被拒绝读取、不可变输入写入尝试 0，拒读路径未记录，不能认定为 pyc。原 typed NUMERIC_COMPLETION 与 ACTUAL_EXECUTION 继续 failed / counts_finalized=false。HIA 有限独审确认 numerical_result_evidence_pass=true，同时保留 protocol=false、strict_guard=false、full_archive_membership_verified=false、shadow_execution_admitted=false。这份有限独审本身不准许 shadow。

宿主恢复后已重新实读完整原 ZIP：6018759 B、SHA256 7f47d249975ab4e3c8dd8b043dc7fa8fb4298e205cbfedac9c0b561bb00c81f3，与原 owner 报告相符。HIA 已另行实读完整成员和逐证书通过，补充审阅不改此前有限审阅的 false 字段；shadow 仍需本版来源和执行源码准入。此草案仍没有 source freeze、source review、完整 executable input manifest、source-input freeze 或科学执行。

## 外部角色与完整归档

五个外部复合输入为 audit_artifact、audit_owner_terminal、audit_transport_result、numeric_evidence_review、full_archive_independent_review。最后一份为完整归档补充独审，6385 B，SHA 37a33fa06e3a3bdcddbb4272420a4273c9cfe9a5339212dfadd70714781e0161，仍保留 shadow_execution_admitted=false，等待新合同。它们的绝对路径、字节数、SHA256 必须由新 composite review 唯一绑定。另需原 NATIVE_REQUIREMENTS.json 的十项现成资产，以及 shadow_source_freeze、shadow_source_review、composite_review。现成 .so 原字复用，不重新编译。

INPUTS_TEMPLATE.json 中 null 路径/字节/哈希只是无效占位，不得把模板作为可执行 manifest。适配器不是仅相信独审布尔：必须实读完整 ZIP、原 freeze 和 source review、92 项 bound_inputs/NNNN/basename、actual/ARTIFACT_MANIFEST.json 所列全部成员，逐项检查字节与 SHA。禁止重复、缺少、额外、加密或越界成员，保持原有解压大小上限。零字节日志合法，但必须匹配完整哈希。

原 v5 ZIP 必须保持原字，不能用重打包 ZIP、重新序列化证书或终态计数声明代替其字节。外部 owner 和 terminal 不在 ZIP 内；分别验证真实 exit1、归档字节/哈希、actual SHA、唯一 intent、PGID、reap 和实际期限。v5 leaf exit1 但 deadline_pass=true；不得把“失败”错误等同于“超时”。

## 原始来源与账目

从原 ZIP 实读原 failed ZIP、EXECUTION_IDENTITY、RESULTS、原 30 科学源及固定字段/协议。原 main timeout / status failed / counts_finalized=false 保留；main_exit_code 原本缺省，不能改成 null 或 1。旧原外层终态没有原字，不声称已重新验证。

原截断 gzip 必须解出 1472 行完整 pair prefix：6549448 B、SHA a8295272853f7eb65e5e97c36f4485f9e4d6a09279ccd8c0321a2da7bcbc2cfd。完整 1536 行正文为 6836165 B、SHA 2aa75fc5305f33a7f99ddfa67d92d0ee107488ac8df5a46ee9b5955e1b5fc55f，严格保留 prefix 并只追加原固定 64 行。不得选择、重排或生成新行。

原 v2 main64 与 cold exit0、checker timeout −15、owner/external exit1 分开验证。RESULTS 必须保持 LOGICAL_UNIQUE_PANEL_PROJECTION_NOT_PHYSICAL_EXECUTION_RECEIPT，逻辑时间/RSS 为 null。逻辑 unique Core 252034 不替换实际累计区间 [252230,252426]。原 360 秒协议永久 CLOSED_FAILED。

原 v3/v4 部分原字证据未恢复；历史观察仅作为明确标注的成本记录，不能由标量重造 receipt。保留 v4 真实外层 exit0 的历史观察，不把它当作当前已实读的完整 v4 数值证书。v5 不继承旧数值证书，真实 109.15774568800043 秒属于独立 120 秒额度。

## 数值证书与新的独立来源准入

适配器必须实际读取全部 768 pair intent、768 pair certificate、6 family certificate，检查索引、执行/冻结/面板身份、reference/readout 累计计账、q 上界单调性及最后证书与原规则 final report 一致。只处理保存的证据和元数据，不重新求 exact_joint、不重放 generator/bootstrap、不运行模型/缓存 head。证书整数分式比较不冒算为新的历史参考求值。

原规则报告继续使用自己的 legacy schema，但角色明确为 ORIGINAL_RULES_NEW_EXECUTION_REPORT，不伪称旧 checker 完成。按原 binary64 阈值 1e-12 核 q，保留两表示歧义 0、exact-bank 决策改变 0、原六族十二质量门及两个 high-hazard 失败。

HIA 有限独审原字永久保留 full_archive_membership_verified=false 和 shadow_execution_admitted=false。必须另外有新 schema hepta.fresh-validation-composite-admission.bd7197.v3 的独立审阅：
- 完整原归档、768 pair、768 intent、6 family 已逐原字读取。
- 原 v5 整体协议及 strict guard 仍失败，4 条拒读路径仍 UNKNOWN。
- 明确审查“已完成数值结果能否作为独立离线 shadow 输入”的范围；这不是修改旧 guard 或旧执行结果。
- 数值/身份/来源/计账分别通过，只准原两个固定字段的 offline always-restore shadow。
- 原十二质量门完整保留；quality_adoption_admitted=false、production_adoption_count=0。

新的完整来源审阅缺失或不通过时输入拒绝。本源码草案不构成这种审阅。源码独审、source-only freeze、准确输入绑定、source-input freeze、唯一外层执行必须顺序完成。

## 原科学操作不变

仅原 HCSN 和 EWMA 两个 qualified joint-positive 字段，各为 2×48 F32、384 B；原 parent/control/candidate SHA 不变。新 high-hazard 四系数控制不进入本实验。

如果所有准入完成，计划仍为同一实际 target allocation 的 parent → stage → read → NDU → restore → restored read：9216 cached-head、18432 行 dot、4 field96 native、14 Q16 native。原 RULE_FREEZE 中的十二门、Q16 值域/误差、NDU gate 和所有 restoration 约束不变。正常和失败均恢复，生产采用 0。不声称 crash-safe 或 atomic；独占、稳定有效 live borrow、无 alias 前提不变。

预算仍为 CPU1、AS512MiB、science120s（100s 停止新工作、20s 恢复预留）、outer180s、ZIP32MiB。原科学循环保持原字。runner 的来源修改仅为 schema 与元数据绑定；原 EPISODES SHA 从已验证归档元数据取得，不能从逻辑成功字段推断物理成功。最终独审必须核对原 9 文件、核心函数和 runner diff。

v5 的 1536 references / 122880 events / 1474560 hypothesis updates、1536 generator replays、6 bootstraps、24576 enclosures 与未来 shadow 单独计账。明确 RNG 非零，raw bit-generator word draws 未测量。历史成本区间加新完成参考工作，仍注明历史部分并非恢复的原 receipts。当前 shadow 科学、head、native、训练、生产均为 0。
