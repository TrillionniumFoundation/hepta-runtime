# 真实证据接线合同与待决定的实测

本文件是接线计划，不是已执行控制器结果。截止本源码准备，没有加载新 controller image、checkpoint 数组或运行任何模型/solver/native。已有研究结果仅作证据身份设计和源码阅读；不重复计为实验。

## 1. 不依赖四臂未知结果完成接口

优先准备两类真实候选：

- 已有 Q26 在已绑定有限 world/profile 下的完整实测通过证据；
- 同 fit53 家族实际失败的 readout，例如 WSP22 direct_ridge。

每个事务单独绑定原目标、law/world/profile 与原注册证据。不能因为都是 fit53 就共用一个过期 H 或 profile。Q26 也不能与 WSP22 positive_margin_qp 仅凭名称相似就视为同一候选；只有 canonical 和 physical payload 身份完全匹配才能建立别名。

四臂 v3 曾处于运输 unknown；已知控制层可能通过原子 exclusive gate fence 排除其越过科学门，但这仍不是四臂模型结果。任何 fence 成功都只产生可信 host 控制见证，不能填写 forward/objective PASS。具体候选文件、STORED_WORD_EDITS、COMPLETE_FORWARD、RESULTS 尚未得到完整权威回执时，接线保持 UNVERIFIED。

## 2. 三层 artifact 对接

输入 manifest 须明确每个文件的 bytes、SHA256、原实验 protocol/source/runtime profile、私有/公开属性。完整 checkpoint 私有，公开材料只保留身份和必要计数。

| 输入 | 要求 |
| --- | --- |
| 父本完整 artifact | 原 `.json.gz` 或原 JSON 字节，独立 whole SHA |
| 父本 canonical | source-bound canonical JSON 规则和整模型 SHA |
| 父本 196-word payload | `<196d`，每行 48 权重随后 1 bias，共 1568 字节 |
| 候选 artifact/canonical/payload | 分别与原完整评估结果绑定；不从一个 B49 hash 推定整个 head |
| 支持集 | Q 为 indices 0..146；B 为 147..195；联合为 0..195，仅在各自原合同允许时使用 |
| forward/inverse | 从实际 stored word 比较形成严格升序 `(index,old,new)` / `(index,new,old)` |
| 目标 | 原先冻结的数值界、正确 law/world/state/profile、目标函数及全部门，禁止看到结果后放宽 |

`fit53_adapter` 不重新拟合、缩放、混合或选择参数。它从目标的实际存储词构造补丁，native 输出必须与那个完整目标一致，才重用保留的候选容器。只改 B 的四臂候选要由父本完整头补上其余 147 词，再算完整 head SHA；`B_binary64_sha256` 仅覆盖 49 词。

原始 gzip 已在 inspect 时原字节保全。回滚先 native inverse，再检查完整 canonical，最后 host IO 从保全 artifact 复制完整原字节到返回文件并核 whole SHA；三项分别出具回执，不能混为一个“恢复”。

## 3. Owner 的实际义务

`EvidenceOwner.verify` 是明确留下的集成接口；源码没有一个读取任意 `passed:true` 就返回成功的默认实现。下一步必须提供 source-bound、根审过的具体 owner，并冻结它的 verifier manifest 和 owner context。

该 owner 每门至少需要：

| 门 | 必须核的证据 |
| --- | --- |
| ARTIFACT_READBACK | 本次实际 native edit 转录/回执、head 完整字节、原/目标 whole/canonical 身份、合法支持集、完整母本存档和逆向程序 |
| COMPLETE_FORWARD | 原完整 Policy.predict 的执行回执；所有指定 state 的输入顺序、profile、合法 mask、score/action/H 或原协议规定的输出身份；无缺行、无只用缓存冒称新执行 |
| FROZEN_OBJECTIVE | 同一 action vector、law/world 和完整范围下的已审计精确价值证据；所有原目标门均满足，或明确 FAIL/ERROR；不能只填 root gain、最小 margin 或 Brier scalar |

每门返回一份 `wsp-offline-owned-evidence-v1` JSON，包含控制器给定的完整 request、backing manifest SHA、manifest 内真实权威执行回执 SHA、owner context、verifier manifest 和 `verification_mode="retained_verified_execution"`。outcome 可为 PASS/FAIL/ERROR，不能是 UNKNOWN→PASS。原始文件 manifest 完整校验由接口执行；其科学真实性和完整执行来源由注册 owner 判断。

已有实验结果回放必须标明没有新 forward/solver，以及它所证明的原平台/原数据范围。若目标要求新 profile 或新数据，旧报告不满足该门；该事务应保留 UNVERIFIED/ERROR，之后回滚或隔离。

goal/objective/law/world/evidence owner 的冻结要早于候选 outcome。HIA 只能保证 INSPECT 后其摘要不变；真正的时间顺序需由原预注册 protocol、公示 commit 或可信 journal 提供。把已见结果用于接口回放，可以研究事务机制，不能改称新的预注册效能检验。

## 4. 已有 WSP22 具体接点

源码固定于研究 commit 8df42761de8904b6261dde4774263268606f9bd1 的
`examples/wsp22_offline_weight_transaction/run_transaction.py`，SHA256
78d3b597f202f5ee020220db8ddaacfb0807800c5ebb2057f68bca0bd7f9334f。

原 protocol：
cc213e5bc43a32fb7d3bf2976d65ce5edf016aebb77427552d8520317db4e3fd。

本次只读的原公开 RESULTS：
14517 bytes，SHA256
fc43d5a9a2942e68408bcfc4cf6e5a79e8ca310a34a2bbb7e19ae8034a8bd226。

其中 direct_ridge 的实际候选 canonical：
624046187a4d2144dabd92dec970ccb71b47abbd610f6dab2e51c330010c6a4e。
原结果是 147 词变化，norm gate 失败且 28 个 state-law delta 为负。
这是真实质量拒绝，不是人为抛异常的 control fixture。

原父本 canonical：
a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2；
196-word parent payload：
cd5aaef2fef36f1185d6f433c01c6fd538e49342d1311824aae24422948f9e44。
父本 gzip SHA 必须从实际完整保留 artifact 和原受信 manifest 获取，不能用 canonical SHA 代替。

positive_margin_qp 原候选 canonical：
56ce773e13bfa97e8a35266dacb1b222b24380195967adaa8b89e839274f4ad2；
head：
bfa9f6c4dd2088957228f69609488aa660e9339ca9d78512ba182923598957b2。
其 98 词、原有限图 gate 通过可作为备用已知通过路径；不自动等同 Q26。原脚本还含故意 validator_exception，源码完整保留，但本次不需要把它重新运行或算作模型质量失败。

公开计数和 accepted 字段本身不足以授予新 owner 科学权限。下一步应同时绑定原完整报告、其 source/protocol、独立 review 及所需私有回读材料；根审过的 owner 对原合同做完整重核或引用经过独立复核的权威执行证明。

## 5. 四臂未来字段（当前仅接口）

冻结四臂源码的 `STORED_WORD_EDITS.json` 在 B35/Q26_B35 下提供：

`checkpoint_gzip_sha256`、`canonical_checkpoint_sha256`、
`B_binary64_sha256`、`actual_B_delta_*`、
`outside_B_canonical_content_unchanged`、`Q_words_unchanged`。

`COMPLETE_FORWARD` 的 world/arm 记录提供实际 score/action/returned_belief/logit/H 身份。`RESULTS.status="measurement_complete"` 只说明测量完成。原四臂协议明确 `efficacy_selected=false`，因此 owner 仍须执行事先注册的接受政策；不得将 measurement_complete 转成 accept_local。

应保留 normalized Fraction 图、literal stored-word 图、原 float DP 的不同语义。固定 point-law 的全态验收与一般 NDU、未知 law 全局策略和真实市场收益分开。

## 6. 最小后续执行提案，尚未授权/封成运行请求

准备完成、根审具体 owner、完整输入和 goal manifest 后，可只用两个已知真实候选执行一次控制集成：一个限定范围的通过路径、一个真实 readout 拒绝及整 artifact 回滚路径。若采用固定三个门，正常通过需要 9 次 controller transition 和 1 次 WSP18 patch；第三门拒绝需要 10 次 transition 和 2 次 patch。两个案例合计最多 19 次新 controller 调用与 3 次既有 patch 调用，0 model/solver/train；实际准确预算须随根选择的案例重新冻结。

这个提案不含任何新 toy、不重跑旧 39/94 等资格、不搜尺度或目标。新 controller 的构建和必要 ABI/拒绝资格是独立工程门，尚未执行，不能由这两条预期路径提前声称通过。构建最多一次 shared API（内部 object/link 如实记录），之后由根绑定实际 image 再给一次必要执行 GO。

若 evidence owner 尚未实现、私有 artifact 缺失、原 profile 无法绑定或运输仍未知，不能通过填几个 metric 绕过；保留明确阻塞，继续完成可做的源码和证据工作。
