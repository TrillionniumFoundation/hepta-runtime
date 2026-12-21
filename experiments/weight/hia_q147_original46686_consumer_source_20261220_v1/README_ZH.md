# 原46686保存证据消费者：新隔离owner版本的源准备

## 当前交付状态

本目录提供完整 Rust consumer、完整拟议 owner/adapter/tests 源和集成 diff。它们没有应用到活动 src，没有编译或执行测试，没有注册活动 MCP route。所有既有 native、模型、RN32、原门与 DP 均为 0 新执行。环境仍 offline；累计8轮的原始输出和新RN32继续等待原卷，不能由保存标量重建端点。

基线是 hepta-runtime commit `9b44effdde2fc586e5a385bd6a744210514f47da`。已全文读 owner、adapter、cohort事务、saved-head、Q147 KKT及server相关route；WSP独立读取owner/adapter，结论一致。

现有 `weight_gzip_f64_patch/subject/validate/restore` 已注册。原 `validate_owned` 把 gate 拒绝或 started 后没有 gate 的 UNKNOWN 记录为失败，使用稳定 inverse key 调原 `restore_owned`。原 `operate` 发现 native intent 没有 return 时拒绝重放。恢复是新建原gzip字节一致的不可变artifact，保留失败候选；没有更改运行中策略指针。

## 新消费者的实际范围

当前 AcceptanceGate 只有 HeadIdentity 和硬绑定旧13452状态/33world/14调用的 SavedPolicyIdentity。新增 SavedOriginalQ147Gate 消费已完成的首次原生单轮端点R1诊断，不把原46686误当policy identity。

本版固定producer protocol为 `c5072471d25e1006b4d51cc0daee7caeb99f53dd3b8390132b1f9bc6698a38fd`，只认旧 `native_outputs/26.bin`（129224 B，SHA `9860c4605d92e37e019dc6ca9142b685e4e166ac5fb9deca9011852c81ccc822`）及其绝对Q147（SHA `0a98bb8a23a8d1f3d81eb65010b087e30a24194ac422d47f9b0c056ab9507f77`）。

它不接受累计8轮ordinal215，也不接受字段相近的新producer。累计8的新consumer须绑定其真实RN32及审核后的producer版本。R1实际旧23/新4失败，此负结果不会因后续价值对照为正而改写。

## 字节、候选与终态

入口只收contract路径和完整SHA。contract为闭对象，列出18个角色；每件1..512KiB，总量至多4MiB；路径限定operator roots。全长SHA、重复JSON键拒绝和返回前逐字重读均在源码中。没有共享数学decoder、RN32、HIA、head或DP调用。

18角色：完整protocol、worker RESULT、原46686 exact RESULT、parameter domain、candidate binding、native binding、fixed constants/B trust、INTENT、ENTRY_RESULT、SUPERVISOR_RESULT、PROCESS_RECEIPT、原exec观察、ARCHIVE_MANIFEST、LOCAL_ARTIFACT_MANIFEST、完整OUTPUTS.zip、完整candidate gzip、Q147 lifted原字、原native Q147原字。

OwnedSubject必须来自原owner的read_artifact/projected，绑定完整source/target gzip、196字head、problem/protocol和已保护non-Q/B49。consumer要求原R3源、固定problem、候选gzip与科学结果同字，liftedQ147等于owner完整head前147字。不重新量化B49，不写checkpoint。

完整OUTPUTS.zip按全长SHA读取，并核supervisor/local manifest/archive inventory/worker清单与所用原件的链接。没有添加ZIP解压器，不宣称重新解析ZIP全部成员。完整archive和原manifest由冻结contract提交；checksum没有认证同UID写者。这是有界保存证据消费，不是来源签名或新的数学证明。

## False、UNKNOWN与质量

| 输入状态 | consumer | 原owner |
|---|---|---|
| 完整证据，原46686与outer box均通过 | gate_accepted=true，结构合同通过 | 记录研究证据；NDU与部署仍false |
| 完整证据，旧/新比较、R4或outer失败 | gate_accepted=false，完整失败索引保留 | 原stable inverse；失败candidate保留 |
| 缺失、hash、候选/终态不符或未知执行 | Err | 原validate_owned记录false后inverse |
| started存在而gate缺失 | 沿原UNKNOWN分支 | 原inverse，不重跑科学 |
| inverse intent已有但没有return | 原UNKNOWN拒绝 | 同key对账，不重放native |

46686=8865旧活动+4300新活动+11094旧常量+6022新常量+16404固定B trust+1完整196字R4。旧19959与新10322分别保留失败索引。outer box独立报告。此前tightened内域29负是另一合同，不清零，也不用它截断已经完成的原门诊断。

所有返回明确model_quality_admitted=false、NDU_or_root_value_admission=false、production_eligible=false。后续NDU gate必须另有候选/law/目标/完整价值链；另一个gate观察到正根值也不覆盖本版原46686失败。

## 新owner身份

owner implementation摘要包含原八文件。拟议修改会改变owner_identity，并把新consumer全文加入摘要。故这是新的隔离owner资格，不是历史artifact兼容升级。旧artifact必须由原binary/原八源恢复；不放松implementation、owner、kernel、generation或原gzip检查。

本目录只存完整副本和diff，不改活动路径。拟议adapter tests改名为新owner闭包检查，增加第九文件pin；不再假称八源未变，测试均未执行。

## 有限后继

原件/资源恢复后冻结真实18件contract；不能用公开scope版本代替私有协议。静审后root再准入新隔离owner构建和有限资格。

建议源码功能矩阵：R1负门保留23/4；错误model/head；错误producer/ordinal；partial terminal；返回前输入变动；原门true但outer false；原门false但外部正价值不能覆盖；schema封闭/旧owner不兼容。正分支合成fixture只验证控制流，不宣称新通过候选。

随后单个隔离owner可用现成候选：1 patch、1 gate消费、实际原门失败触发1 inverse并核全gzip。上限2 HIA patch，0新模型/优化/矩阵/RN32/原门/DP。此处仅待审计划，没有可执行请求或运行资格。

## 来源与保存

- [原owner](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9b44effdde2fc586e5a385bd6a744210514f47da/src/mcp/weight_artifact_f64_gzip.rs)
- [原MCP adapter](https://github.com/TrillionniumFoundation/hepta-runtime/blob/9b44effdde2fc586e5a385bd6a744210514f47da/src/mcp/weight_gzip_tools.rs)
- [原R1 worker](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/24e3135b80b1e82159fa55996d9be43cd14fd6b7/qualification/wsp_research_continuation_20261220_v39_6016/native_endpoint/original_preparation/source/native_endpoint_worker.py)
- [原R1实际结果](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/24e3135b80b1e82159fa55996d9be43cd14fd6b7/qualification/wsp_research_continuation_20261220_v39_6016/native_endpoint/RESULT.json)

原R1完整私有包在Library `libfile_fde3_f-534eab4548208191bd97d61fbb7d90fb_8da960a3c0b48191a74898256d846263`，6875643 B，SHA `a7bad7f6db0cd18cdb2258e588ee95af876c9f5748467b404b7ec72db24e158a`。新源暂由Git/functions store保全；offline期间不声称已写入Library。
