# Pocket 768 字 SDK 接线与 HMM 解析 planner

本组件保留独立 SDK 源、正式源审、勘误与物化 UNKNOWN 原件。原 Pocket 因子输入已在相邻 pocket_scorer3_factor_owner_v2 冻结；本组件尚无新 metadata/资格/事务执行。compiler492源固定329f并已原字物化；最终SDK源stager响应超时无job id，不能推定成功或失败，也未重复派发。

源码使用原service.call、真实SQLite/store及租约，不自行伪造runtime效果。资格4 VM/4 native/4编译链接；随后事务10 native、2原parent有效F32范数并恢复完整9988字节。五个非A因子包括B。metadata含原构造器discovery验证与assembly round-trip，零声明限目标emit/encoding/VM/native/lease。

[源审](independent_review/INDEPENDENT_SOURCE_REVIEW.json)、[原件勘误](preparation_observations/ERRATA_ZH.md)和[UNKNOWN观察](preparation_observations/SOURCE_STAGING_CONTROL_OBSERVATION.v1.json)分别保存。后续实际结果必须另存，不覆盖历史UNKNOWN。

相邻hmm_threshold_planner_v1新增精确整数阈值源，双重mask使全部u64输入的中间量小于2^48；9源及两份原证明独审通过。它只在已知对称HMM、均匀初态、固定终点纯误判收益下提供解析剪枝，默认无真实语义issuer仍NOT_COVERED。12原生case与10host case仅为待执行合同，不能当测试通过。

两个组件均未宣称Pocket金融收益、原生F32范数、生产owner或并发/崩溃恢复已闭合。当前研究继续推进，既有C=1/Q29实际资格不改。
