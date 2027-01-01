# 原生 Weight-Space Programming shadow：v3r2 准备完成，尚未派发

**发布时状态：READY_BUT_NOT_DISPATCHED。** 原两个 joint-positive 字段的来源、完整输入及执行绑定已经独立审阅；root 的科学命令在派发前因环境离线中断，未创建执行 driver、未启动科学执行。新增 cached head、row dot、field96 native、Q16 native、训练和生产采用全部为 0。root 保持唯一科学执行租约。

## 已经实际完成

- 19 个源码文件完成封存和独审。原 9 个科学文件保持原字；四个核心单元的 AST 与原版相同，实际 head 消费和恢复循环保持原字。
- 原 v5 ZIP 的 1647 个成员、1552 项实际清单、92 项冻结输入、768 pair intents、768 pair certificates、6 family certificates 已独立逐字读取和核验。
- 新来源 metadata preflight 真实 exit0，3.201896586 秒，RSS 56049664 B，没有导入 NumPy/模型，没有重新求历史参考、重放样本、缓存 head 或 native。
- 5 个外部来源角色、10 个原生资产及3个审阅/冻结角色组成18项输入。完整 C.load_inputs 已真实通过，source-input freeze 的真实工具 exit0 已保存。
- 最终绑定审阅已通过。根目录 READY_STATUS.json 给出各项字节数、SHA256 和明确的零科学计数。

源码在 source_v3_r2/；完整冻结、审阅、实际 metadata 回执和输入绑定在 metadata/。preserved_draft_v3_r1/ 保留最初 source-only freeze 和当时草案：它在独审时因把 v5 四键绑定条目误判为三键而被阻断，未运行 origin validator 或科学。r2 只修复该 metadata 键集及 roles 的类型/唯一性检查，其余18源码原字不变。

## 结果边界

v5 原规则数值报告确实完成了1536行检查，但 v5 leaf/owner/external 全部 exit1。严格 guard 有4次拒读、路径 UNKNOWN，因此旧 v5 protocol/strict-guard 失败记录永久保留。原360秒协议仍 CLOSED_FAILED。有限独审 a030… 和完整归档补充37a33…原来的 shadow=false 字段保持原字；新的 v3 来源准入作为独立文件解释当前离线消费范围。

原12个质量门仍为10过、2拒：HCSN/EWMA 的 markov_high_hazard 均失败。完成数值或来源资格不等于模型收益提升，也不等于生产采用。旧 metadata 会话57228仍 UNKNOWN，不重放。

## 唯一待执行的原科学计划

若原字输入仍可读、最终绑定仍成立且 root 在可用宿主上持有唯一派发租约，计划为同一实际 F32 target allocation 的 parent → stage → read → NDU → restore → restored read。只使用原两个2×48、384B固定字段，不加入新的 high-hazard 诊断控制。

计划量是9216 cached heads /18432 row dots /4 field96 native /14 Q16 native；这些数不是当前实际计数。原十二门、Q16值域/误差和恢复约束不变。任何失败均保留真实终态并恢复；成功也恢复，生产采用0。不声称 crash-safe 或 atomic。CPU1、AS512MiB、science120s（100s停新工作、20s恢复预留）、outer180s、ZIP32MiB均不变。

本目录是准备和来源证据，不含一份虚构的科学执行结果。公开提交包含源码、方法及合成实验的元数据；原始Pocket业务数据、完整生产checkpoint、凭据和完整v5 ZIP没有嵌入。完整数据归档由已授权的本地/Library证据保存；其中原始路径仅作来源追溯，移到另一宿主必须重新建立明确的输入绑定，不能把旧运行身份当作新运行。

PUBLICATION_MANIFEST.json 覆盖本目录除清单自身外的全部文件，记录实际 Git blob、字节数和SHA256。源内的早期 DRAFT_STATUS 是当时的状态快照；本次发布状态以 READY_STATUS.json 为准。
