# Observable GRAPH audit：冻结源码，尚未执行

本包审计原 WSP30 两份 GRAPH，核全部 1004 状态的可观测投影和 WSP33 全部73对冲突，再对45个有 continuation 状态构造一次布尔共同策略保证判定。原即时标签矛盾保持不变，STOP不算成功，允许不晚于tick6提交。

入口为 run_audit.py；先执行一次17项tiny控制资格，再读取唯一原ZIP中的两GRAPH及两件 provenance JSON。全程1CPU、512MiB、55秒工作/60秒程序上限，磁盘准入256MiB；无模型、NPZ、oracle、expm、价值DP、LP/QP、BP、参数写入或新test。

- PROTOCOL_FROZEN.json：准确输入、源码SHA、数量与语义。
- EXECUTION_REQUEST.json：固定未派发 Mac→rog-ts 请求；不含 Mac 不支持的CPU/memory字段，实际限制由ROG程序设置。
- MATH_AND_SCOPE.zh-CN.md：YES/NO单侧证书、UNKNOWN、商图及NDU边界。
- observation_contract.py：原已审只读观察投影，未改数值模型。
- graph_core.py：原图/时间/支持逐项核验及唯一布尔逆归纳。
- qualify_edge_cases.py：17项预先固定toy检查，当前尚未执行。
- AUTHOR_STATIC_CHECKS.json：只记录AST与源码身份，不冒称测试通过。
- STATIC_PEER_REVIEW.md：独立静审仅覆盖core和qualification。
- INPUT_RECOVERY_SCOPE.json：原440923B ZIP与两gzip身份及实际查找范围。

当前h工具内部错误，原图尚未恢复；已查本地/tmp、当前workspace和两个私仓提交，未找到原ZIP/两GRAPH。没有重新计算或换输入。源码可先审阅和发布；执行仍需要root单次GO及原输入可用。

全部实际状态、histories、reward gaps和policy/counterpolicy明细仅写private/；公开RESULTS只含汇总与来源账。AUDIT_COMPLETE不等于45条全部通过，必须阅读YES/NO/UNRESOLVED计数。

本包尚无scientific execution、资格执行或ref更新。NO保证证书不是NDU期望收益上界；后者另见后续纯理论推导。
