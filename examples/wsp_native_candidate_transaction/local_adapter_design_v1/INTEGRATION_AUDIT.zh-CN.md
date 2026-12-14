# HIA 候选事务与 MCP：固定源码接线审阅

固定 runtime commit：`fdc3534b27b5114e5f2ca50cd3a506118921c079`。本轮核对 23 份源码/契约的完整字节与 Git blob，没有调用 weight 工具、编译、模型、solver、DP 或新 native。源码阅读不等于本轮测试通过。

## 注册与实际可见性

`src/mcp/server.rs` 的 tool_router/tool_handler 注册 17 个 weight 入口；`src/mcp/mod.rs` 引入相应 Rust 模块。完整调用链存在于源码，不自动证明部署二进制或连接器可达。[固定 server 源](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fdc3534b27b5114e5f2ca50cd3a506118921c079/src/mcp/server.rs)

| 入口组 | 实现 | 限定范围 |
|---|---|---|
| artifact patch/restore | weight_tensor、weight_artifact | safetensors F32/F16/BF16；expected-old/整文件逆恢复，无行为验证 |
| cohort patch/restore | weight_artifact_cohort | 多 tensor 身份和联合预算；objective hash 不等于科学通过 |
| linear forward | weight_forward | Rust 顺序 F32 单层计算 |
| guarded linear patch | weight_guard、weight_guard_journal | 固定提供行的 MSE/action-value 与约束；持久恢复，非全局 NDU |
| ridge plan | weight_ridge、QR、trust-region | 有限监督线性问题，非全网络最优 |
| Bellman plan | weight_bellman | 提供的有限 DAG；不认证环境、不归一化概率 |
| continuation certificate | weight_certificate、exact | 固定 H/标签/系数域，非完整网络不可达 |
| semantic replay/certificate | semantic core 与 join | Rust endpoint 重建及证书，非 HIA 事务 |
| profiles/open/call/status/read/close | weight、weight_config、weight_native | 管理员 profile 与持久原作业，不自动继承新事务资格 |

本次会话目录仅暴露 artifact_patch、artifact_restore、linear_forward 三项。未调用探测，不推断其余入口永久不可用。源码 list_tools 会在 weight_workers 为空时隐藏六个 worker 工具；runtime 配置缺失还会隐藏 runtime 工具。部署版本、连接器过滤、profile 是不同层次。

读取的 18 个 weight*.rs 非测试模块及 semantic core 没有加载 wsptxv1_f4/word_patch 镜像，亦未连接 Q32。它们的 native 实现是 Rust。HIA 控制器已在真实检查点离线资格中运行，但仍位于独立 examples；没有上线 MCP 或生产采用。另一路 hia_emit/adopt 是代码产物合同，不能视为模型权重采用。

## 不可直接拼接的边界

现有 cohort 元素词最多 8 个 hex 字符；fit53 是 196 个 binary64 词，每词 16 个 hex 字符，外层 gzip JSON。舍入为 F32 或重新压缩不保留原身份/回滚合同。[cohort 源](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fdc3534b27b5114e5f2ca50cd3a506118921c079/src/mcp/weight_artifact_cohort.rs)

目标合同实际是 `weight_semantic/target_contract.json`，无同名 .rs。它声明 deadline6 endpoint、current-at-due、只修传感器而不重置潜状态、风险中性终端奖励减费用；明确不是 First-Passage/latent Reset 或一般 NDU。[合同](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fdc3534b27b5114e5f2ca50cd3a506118921c079/src/mcp/weight_semantic/target_contract.json)

semantic core 的 rounded binary64 和未重新归一化的分支，不等于 WSP32/FourArm owner 的 normalized stored-word exact Fraction 世界。不能通过同为 fit53 或 hash 字段相似来继承旧科学证明。新的 verifier 必须另外绑定二进制、算术 profile、目标和状态覆盖。

SemanticReplayParams 的源码/请求 hash 不认证外部来源；cohort Identity 不认证科学含义；调用者提供的 ActionValue 也不等于已验证全局价值。摘要 PASS 不能进入 objective 门。

## 最小 local-only adapter 提案

复用 WeightCallParams 四字段外壳 `session_id/request_id/op/params`。初版仅接受现有枚举中的 patch 与 query：patch 在一个受限进程执行已注册单候选的完整 inspect/plan/edit/verify/accept_local 或 rollback；query 只读原记录，零 native。内部完整状态和 ledger 保留，不假装支持任意跨崩溃恢复。[请求 schema](https://github.com/TrillionniumFoundation/hepta-runtime/blob/fdc3534b27b5114e5f2ca50cd3a506118921c079/src/mcp/weight.rs)

本目录的 JSON 契约/registry 为待实现、待审的本地协议，**不是已部署 MCP schema**。完整执行 adapter 尚未实现，本轮只交设计及源码定位。外壳兼容不授予 profile、MCP 或生产权限。

session_id 的拼写采用现有 `ws_` 加 24 个小写 hex；request_id 采用现有允许集合中的 64 个小写 hex 子集。本地 namespace 独立，字符串相同不认证现有 MCP session。schema 不能表达的跨字段身份一致性、完整文件读取和权限由 host owner 单独检查。

| 复用的身份词汇 | 必须绑定的内容 |
|---|---|
| code_sha256 | adapter、owner、原科学源码、核心合同清单 |
| tensor_map_sha256 | 模型 schema、196 词布局、147 Q / 49 B 支持集 |
| data_manifest_sha256 | world、law、H、完整特征管线、profile、输入和执行证据 |
| objective_sha256 | 事前 goal recipe；不是一般 endpoint 描述 |
| dependency_manifest_sha256 | 父/候选、源码/协议/原生镜像、全部证据 |
| training.policy | inference_only，不继承 optimizer，不训练 |

请求还需父/候选 artifact/canonical/payload 三重身份、forward/inverse、owner、原执行 receipt 和完整 manifest。调用者不能提供 PASS、指标摘要、源码、任意 executable 或镜像路径。文件位置和镜像由只读 profile 解析。

初始 registry 仅有 Q26/WSP32 current-profile 原合同，以及 B35/FourArm v4 加明确披露的事后 all-state non-drop 回放政策。新候选、目标、H/profile 或 law 不能借用旧证据；B35 原 measurement_complete 不改名。

### 完整特征管线，而非仅权重 hash

特征缓存的身份必须覆盖：checkpoint、state schema/encoder source、输入预处理及其配置、tokenizer 或明确不适用证明、projection/feature layout、宽度、运行/缓存 generation、world/law/causal state IDs、数值库和 CPU/profile、完整 H 字节、原执行来源。fit53 无 tokenizer 时使用有类型的 not_applicable 和依据，而非空字符串或默认为已绑定。

新 CI Stem binding 的提示是“兼容身份不授予权威”。本方案遵守该语义；不移植或运行 CI 代码，不把可匹配缓存升级为 objective PASS。缓存匹配只是允许读取旧证据的必要条件，科学门仍由单独 registered owner 验证。当前实现证据中的旧 H 与 current H 差异必须保留。

已独立读回 CI `3e707fb72e3b2170d53d7a5e874d3213908b41b1` 的 [stem_feature_binding.rs](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/3e707fb72e3b2170d53d7a5e874d3213908b41b1/codex-rs/hepta-infer-core/src/stem_feature_binding.rs)。其 pipeline digest 覆盖 model id/generation/width/weights/tokenizer/preprocessor/projection；feature ref 另绑定 scope、principal、authority epoch、lease、input 和 feature digest，最后仍返回 AuthorityPosture::DENY_ALL。本地适配器也要隔离 scope/principal 和缓存 generation；这些身份与兼容检查不能替代 host 最终使用授权，更不能将 F64 feature 改称 Q24 或导入其未授予的权威。

## 持久控制与失败语义

完整请求及 operator 选定 profile/registry 先封存，再 create-only 认领目录。同身份不同内容为冲突；同内容已终态只核验返回；非终态、缺返回转录或输出不全为 INDETERMINATE，不重执行。缺 job 目录不证明从未运行。

每次 FFI 前 fsync intent，返回后保留完整转录、状态与 receipt 链。HIA 管不可变身份、顺序、三门和终态；host 管 hash、gzip/JSON、owner、磁盘及请求认领。hash 不是签名；信任假设是原科学执行者加完整字节认证。

FAIL/缺证 ERROR 都执行真实 native inverse、完整 canonical 验证、原 gzip 全字节恢复。任一层未确认则为 QUARANTINED/INDETERMINATE，不能返回 ROLLED_BACK；没有生产指针或持久多写者 CAS 的资格。

后续单候选提案上限：11 controller、2 patch，1 CPU、256 MiB、CPU30秒、outer60秒，无自动重试。**不是新执行授权或完成测试**。旧三路径/14原生拒绝不用重跑；实现后只验证新增 admission/journal 边界，是否实测另行独审。

## 源码位置与关闭标准

建议新增 `examples/wsp_native_candidate_transaction/local_adapter/`：adapter.py 解析请求，registry.py 绑定证据，journal.py 管认领和原记录查询。既有 controller、fit53_adapter、artifact_store、patch_backend 和 retained owner 保持冻结字节。server.rs、runtime 配置和生产指针不改。

本地接线完成标准：工具形状的请求进入已资格 HIA，目标/身份不可替换，原请求可只读取回，失败完整恢复，未知不重执行。MCP 注册及部署、通用 scientific verifier、自治电路发现、最优规划和生产采用仍需独立完成。
