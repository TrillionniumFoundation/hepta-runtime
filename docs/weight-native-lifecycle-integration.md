# 后续 Runtime 接点

生命周期代码与 q4 真实资格已经交付；本文件描述尚未完成的整合，不混入冻结的 Rust close v2。

## 管理员 profile

当前 WeightWorkerProfile 没有 native service authority 字段。需要管理员固定的 manifest 路径、SHA256、Hepta package/source pin 和允许的 provider；旧 profile 序列化应保持兼容。manifest 固定两个 service state roots、implementation identity、三个 role 的 slot/generation/artifact、函数白名单及 program/control/parameter/evidence 版本。caller 的 model 参数不能替换这些权限。owner 名称和 digest 是身份，不是鉴权。

q4 actual-native 案例的 `session/role-plan.json` 是可审查的具体 profile，权限仅指向隔离 u8 数据库，不能作为生产 affine159 的 manifest。

## typed Session 路由

现在 Dispatcher 固定构造通用 Session，后者无条件初始化 Torch，inspect/probe/patch/query 也使用 tensor 方法。新 factory 必须由管理员 profile 选择，先恢复计数和 pending fence，再允许 native acquire/invoke。

NativeOwnedSession.dispatch 额外要求独立的 `request_id` 关键字参数；原 Dispatcher 只传 op/params，必须明确修改这个调用点。原 request ID 不能从 caller 的 params 取值。旧 Tensor Session 的两参数调用、None-return close 可以保留。

_abort_open 目前清空 provider/store/policy。native 路径必须保留完整 role journal 和 service binding，不能只依赖 provider 内存字典。切片已在任何 owner/acquire 之前持久化这些身份。

## close fence 后的状态观察

首次 `.done.json` 应答继续不可变。新增受限 cleanup_status operation，绑定原 session/profile/close intent；同 observation key 返回历史结果，新 key 才产生新只读观察。Rust 当前 WeightOperation 与 close fence 尚不支持这个入口，不能通过笼统放开 fence 后 probe/patch 来绕过。

首次 false ACK 已返回时，status 绑定应来自原 close client 的完整可信输出。ACK 缺失时，只能从原 admission/role journal 与确定 session 路径恢复身份；caller 自报 digest 不是原关闭证据。

status 只读，不负责 release。需要释放时，由独立显式 resume_original_close 执行原意图下的有限下一 attempt；不重放未知 invocation 或信号。缺 owner、错 manifest/generation 或 pending invocation 继续 UNKNOWN。

Rust 接受 cleanup status 后还需独立确认原 worker 终态。只有 cleanup confirmed 且原 worker 可信 running 才进入受限停止流程；取消回执不是终态证明。v2 原取消意图/完成记录可复用设计，但新增 receipt 要分版本。

## 科学 owner 单独准入

confirmed_owner_v3 backend 当前仍用 legacy acquire/invoke/release，且仅准入两个旧候选与旧控制 profile。适配必须把 role/subcall 与新 owner keys 绑定，保留原质量决定和逆修改回滚，不能直接注册实验对象就宣称 resident 完成。

η1 + READ bias 不在旧 allowlist 中，需要新的完整控制 manifest。episode 根门是另一个 operator，不能偷并入原三 lease 合同；其 episode/manifest/request 与联合采用回滚边界也要明确。u8 lifecycle 资格不会自动授予上述科学资格。
