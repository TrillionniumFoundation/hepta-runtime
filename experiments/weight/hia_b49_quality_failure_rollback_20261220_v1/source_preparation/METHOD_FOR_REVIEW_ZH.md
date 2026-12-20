# 由真实保存质量失败触发的隔离 owner 逆变换

## 目的与资格边界

这一步检验 AI Agent 控制层是否能把真实保存的质量拒绝连接到已经资格合格的原生 HIA owner 逆变换。固定候选仍是 b980a64de159f9f6c1b7aaf4881d088c62a5e64599d76549b46f4b0950635feb，原 BP4 为 1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134，都是原 17592 B F32 safetensors。没有生成或优化新候选，也没有重新执行 PAIRED2288、head、argmax、sigmoid、DP、训练或旧 native 资格。

原 PAIRED2288 完整执行和 root 保存输出复核已证明：BP4 2267/2288，候选 2186/2288，5 次修复、86 次回退，原 SAME50 仍 46→50。新工作必须保留这一失败；功能成功的含义是流程实际拒绝该候选并恢复完整 BP4 字节，不是模型能力提高。

本次使用独立研究 state 根，创建两个不可变工件；不触及正在训练的 checkpoint、生产 owner 或 incumbent 指针。不声称已经实现全 HIA planner、通用 NDU 优化、未知故障的 crash recovery 或在线生产回滚。质量判定在有界标准库控制器中运行，实际 49 词应用和逆向编辑通过原 MCP owner 调用已资格的 HIA 内核。

## 固定实现与既有工件

复用原 installed-mcp 94763328 B，SHA b2eacdf7e84af91e89ce0e393fa292f79a811539d64bfa760263a50f884e4351；复用 f32_patch_batch.so 22248 B，SHA 3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b；profile 504 B，SHA c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56。不重编译，不加载另一内核，不改变旧 F32 profile、owner lock、journal、quota、审计与规范排序。

新 driver 从原已实际通过的 run_b49_owner.py 18778 B / 57d66b07c008c7fdd5028e0a0e21cac1e805ef4f6f2428aeece720eb5070365b 生成，完整差异保留。bootstrap 只改变新独立 key/root 和新 driver 名。原 stdio client 全字复用，导入前仍校验原 SHA。

原 ELEMENT_EDITS、EXACT_BINDING_RESULT、tensor/dependency map 和已资格 build/source 清单逐字保留。49 个 before/after F32 词及原 owner step 半径 1.5 复用；它与原全 196 词到 R 的 R4 半径是不同门，两者分别绑定。没有把旧 50 状态理想区间结果解释为全 2288 质量通过。

## 条件状态流

1. create-only bootstrap 建立新研究目录，核完整输入包、冻结 protocol、全部源和工件，再同 PID exec 控制器。所有原科学输入只做字节身份校验。
2. 复用已安装研究二进制，完整流式复制并校验 SHA，在新配置根启动一次 MCP。配置没有可执行远端 host；两个工具请求不能选择内核路径。
3. initialize、tools/list 后只调用一次 weight_cohort_patch。参数保留规范 tensor_name/index 顺序，严格比对完整 owner receipt、before/source SHA、49 词原生返回、精确 step norm、全 17592 B 候选和 manifest 原请求。
4. 工件完整验证后写 POST_PATCH_STATE 和 QUALITY_VALIDATION_INTENT，才调用一次 validate_saved_quality。没有在准备阶段计算该函数，也没有在 patch 前预先计算其返回值。
5. 保存完整 QUALITY_VALIDATION_RESULT 后，只有 decision 为 rollback、绑定验证通过且 label_gate_passed 为 false，才进入 weight_cohort_restore 分支。若保存保护门通过，代码保留不可变研究工件且不调用 inverse；由于此固定案例原结果为拒绝，意外接受会令本功能资格失败。接受分支此次不获得执行资格。
6. inverse 必须指向刚才实际返回的 artifact_id；核 owner manifest 的 parent_artifact_id、restored_source_sha256、同 identity、固定 request_id、每词 exact inverse、相同精确步长和完整 BP4 恢复。候选不可变工件和原父文件均保留。
7. 正常 EOF 结束 MCP，再核所有源/输入和执行二进制的完整字节。功能 RESULT 与最终归档 COMPLETION_RECEIPT 分开；归档失败不抹掉已经发生的功能或错误事实。

## 保存质量验证的具体合同

validator 仅使用保存的 uint8 动作、标签、mask、匹配标志和 JSON 来源，不执行浮点 head 或 argmax。完整绑定包括：

- 完整候选和 BP4 字节，且实际应用工件必须逐字等于该候选；
- 原 paired protocol、完整原 RESULT、原 paired worker 源、root 保存输出审阅；
- 原 2288 行顺序、全部 labels/masks 和两臂 actions/matches；
- 原 profile before/after 全字相同，以及原 RESULT 中完整执行、候选结构/R4、scope 和各输出 pin。

逐行检查合法 mask、两保存动作与目标合法性，并直接比较 action==label 与原匹配标志。重新计算完整变化、修复、回退及两类失败位置，逐项等于原 RESULT；全域、design161、历史 fresh128、原 SAME50 的摘要均需同时等于原科学结果和 root 审阅。历史 fresh128 已曝光；这不是新 OOS。

冻结保护规则为：零基线正确目标回退、总匹配数不下降、原 SAME50 全通过、原 R4 门通过。决策从这些验证后的实际布尔结果产生，源码没有把回滚作为无条件第二调用，也没有以 status 字符串或硬编码数字 86 直接代替判定。5/86 等原结果只作为被逐字绑定且需完全匹配的实际证据，若证据不一致则验证异常，不能伪装成已完成质量失败。

该规则能拒绝坏候选，不构成 NDU 价值或部署的充分准入；所有 NDU/生产标志始终 false。动作标签的一致性不等于端到端收益。候选已知质量差，因此本功能实验也不将它送入生产。

## 固定工作量与资源

最多一个 MCP 进程、一次 initialize、一次 catalog、两个 tools/call，共四个 JSON-RPC request 和一次 initialized 通知；最多两个 native batch、每个 49 records。实际拒绝分支应有两个工件及完整逆变换。validator 最多一次、固定 2288 个原始行与 4576 个 action-label 等式；其固定摘要聚合另有四个 summary 调用，不把它们的逐项循环伪称为零成本。

新编译、KKT、模型、raw Actor、argmax、sigmoid、DP、candidate、solver、训练和旧资格重跑均为零。只读来源和归档 I/O 单独保留。

沿原正常 desktop process_start 的有界封套：单核 affinity/nice15、CPU per-process 45/46 秒、AS 1GiB、cgroup CPUQuota100% 和 MemoryMax1GiB、外层120秒；RPC 每次至多30秒、全局85秒，正常 EOF 等待10秒。CPUQuota 是带宽限制，不是假冒45秒 aggregate CPU配额。保存真实 parent CPU、reaped child CPU、cgroup cpu.stat/memory.peak 和终态。完整复制原94MB二进制只在原 desktop 的新研究根进行，不复制到本地 workspace。

## 失败与 unknown

任何未绑定/损坏输入会拒绝。若在 patch 后 validator 异常，没有完成的质量判定，就不会把异常冒充86回退并调用本合同的 inverse；不可变候选不会改变 incumbent，原输入和日志保留以供只读对账。本资格只覆盖已绑定质量失败触发的回滚，不声称所有未知控制器故障都有自动恢复。

每次工具调用前保存 intent。超时、断线或进程未知不换 key、不重启整个会话、不重复科学效果。只回收原会话/日志/owner journal。只有观察到正常 EOF 的归档才称 quiescent；否则明确是可能不完整的 snapshot。未知事件中的 started/intent 不等于实际成功 native 次数。

以上仅为完整源与执行合同准备。必须在 root 审阅最终源、protocol、实际 request 和 Library 完整保全后，才可发出唯一正常 process_start。

