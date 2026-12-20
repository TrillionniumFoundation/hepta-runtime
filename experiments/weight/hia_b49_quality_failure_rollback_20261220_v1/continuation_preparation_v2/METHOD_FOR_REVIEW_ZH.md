# B49 条件回滚：保留首次失败、仅续剩余逆变换

## 已发生的事实

原 key wsp601614-belief49-quality-failure-rollback-20261220-v1 只执行一次。job 1a2950da7f9-d253-a7e 返回 exit2；一次 HIA49 patch 已成功生成并完整核验 b980 固定候选。保存质量验证在行身份结构检查失败，完成数0；没有 inverse。原 MCP 正常 EOF，原全部输入不变。完整62成员原 owner ZIP 与外层工具、日志、成本和来源合并归档已保留，不能删去或覆盖。

原校验器将全部行当成 design161 的四字段格式。实际 first1387 design 行为四字段，后901 fresh128 行为六字段，额外保留 source_policy/world。这是新实现缺陷，不是原数据质量问题。原失败代码、协议、请求、claim、RESULT、审计与候选工件均保持原字。

## 最小源码修正

validate_saved_quality_v2.py 只修行身份校验：design161 四字段，fresh128 六字段；共同整数标识保持非负 int；fresh source_policy 限 BP4、COMPLETE_CK_V1、FORCED_WAIT_V3、SQ，world 限 iid_00..63/ood_00..63。类型、值域以及完整原文件 SHA 同时绑定，没有删除额外字段或放宽成任意 metadata。

原保护规则、2288行顺序、两臂动作/标签/mask/match字节、所有摘要与失败位置、原 R4、原 SAME50、候选/父checkpoint均不改变。没有重算 head、argmax、sigmoid、body、law、DP 或训练。新 validator 尚未执行。

## 续验流程

新阶段 key 是 wsp601614-belief49-quality-rollback-schema-continuation-20261220-v2；它显式继承原失败 key，属于同一编辑事务尚未完成部分。它不是用新key重跑原patch。原 process_start 参数不重新发送；原 candidate artifact_id 固定为 wc1_858717eca24534568ba7bf371a07151b34250bc7c284a987c00415339ac414ee。

新 create-only 目录在原研究根的 schema-continuation-v2 子目录。首先核原完整65文件prefix，包括原32assets、配置、失败状态和日志、候选、审计/journal、原ZIP、最终receipt以及原94MB executed-mcp。实际目录集合在执行前也必须完全相等（只排除新阶段目录）。原二进制直接全SHA复用，不再复制94MB、不构建、不重新加载不同profile。

程序完整校验原已经执行的21934B driver源后，仅加载其 helper定义和原client；__name__ 不是 __main__，并移除main引用。不会调用原main或原patch路径。复用其 environment、verify_owner、RecordedMcp、close 语义，原helper文件导入前仍校原SHA。原actor/artifact identity留在原工件和逆向manifest中；新validator的修订单独由continuation protocol、源pins和新quality receipt绑定，不改写历史objective。

复核原失败RESULT、正常EOF、计数和全候选工件后，运行一次修正后的保存质量验证。此时原patch已真实存在且重新全字核过，新MCP尚未启动。只有实际完成的保护规则拒绝才启动一个新MCP并调用剩余inverse：

1. initialize；
2. tools/list，确认原closed restore schema；
3. 唯一 tools/call weight_cohort_restore，使用原协议中从未使用的 restore_request_id 和同一已创建 artifact_id。

此新程序没有 weight_cohort_patch 调用。若修正后的门意外接受，保留原不可变研究工件且不启动MCP、不inverse，本固定失败案例的资格记失败；接受分支不据此获得执行资格。若证据解析错误，继续保留技术失败，不把它替代成86次质量回退。

恢复后核原native profile、ffi return、49records、原exact step norm、原parent_artifact_id、完整canonical inverse request及全17592B BP4。所有65原prefix文件必须仍全字相同，新restore只追加原owner的不可变工件、审计和journal；原候选保留。继续不修改 incumbent 或生产文件。

## 预算与累计计数

新阶段最多1个MCP、3个JSON-RPC request、1个initialized通知、1次restore工具、1个HIA49 batch、1次保存质量验证。新patch为0；模型、argmax、body、law、DP、solver、优化器、训练和build为0。

若续验成功，累计是两次MCP会话、两次保存质量尝试（首次在元数据中部分失败）、一次完整质量验证、总两次HIA49编辑。首次失败成本永久保留，不能合并成“首次即成功”。

沿原正常desktop封套：CPU每进程45/46秒、AS1GiB、cgroup MemoryMax1GiB、CPUQuota100%、单核affinity/nice15、外层120秒。每RPC最多30秒、全局85秒、EOF10秒。CPUQuota是单核带宽，不冒称45秒aggregate quota。保留 parent、reaped child、归档前cgroup快照及durable job终态，重叠成本不相加。

## 保全与 unknown

每次新验证和inverse前写intent；原failed root不可覆盖。结束后通过正常EOF核原prefix和全部新源不变，将原root所有小文件与本次原件完整打包，唯一排除原94MB执行binary（其完整SHA前后必核）。原failed ZIP也纳入合并包。若MCP状态未知，归档只称snapshot。RESULT与归档完成的COMPLETION_RECEIPT分开。

未知状态只读对账原continuation job、审计与原计划restore request_id，不改key重发。源码准备不授权新执行，必须等待root审阅完整源、65prefix绑定、protocol、实际argv/stdin和Library保全。

功能成功只表示“已知保存质量失败触发原owner逆变换”。它不会提高候选能力，不改变原PAIRED2288的5修复/86回退，也不证明production、crash recovery或NDU全局控制已经完成。

