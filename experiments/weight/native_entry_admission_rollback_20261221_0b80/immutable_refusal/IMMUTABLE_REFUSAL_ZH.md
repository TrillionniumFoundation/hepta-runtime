# 正式 HIA immutable data receipt：真实 A 拒绝结论

已通过已发布 `hia_artifact` 的 UTF-8 入口实际封存，并通过已发布 `hia_read` 完整读回 **10,128 B**。读取返回全部 UTF-8 内容，`next_cursor=null`；原输入、服务器返回 SHA 和读回字节三者一致，并非仅检验 metadata。

- Artifact ID：`a-8611bfba06e443d39cfa80749bf85e48`
- SHA256：`e03ecf28ea8d1985900befa764866e76ca2b8849d985963b18e4cf3243c990b7`
- 服务器返回 URI：`hia://artifacts/e8c867524c694492bd431dc5d113b7a6`
- 原封存作业：`x230:1a299f788ee-d253-537b`
- 原读回作业：`x230:1a299f891a9-d253-538e`

[CLIENT_REFUSAL.json](CLIENT_REFUSAL.json) 包含完整 subject、E6 parent、研究客户端 generation/epoch、source/输入/科学与数值结果的身份、严格客户端决定，以及已实际运行的 MCP 适配器协议/二进制/工具合同/patch 与 restore 回执身份。客户端使用同一已冻结 `admission.assess` 核对已有记录，不运行 Actor、DP、VM、native 模型或 `hia_evaluate`。

subject 是 research v9 完整 Q 置换源 `4f07bcb0a674b56e28dfb406dd5760b583e26b417b7326413fb4075b486eef7b`，parent 是 E6 `e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4`。generation=1 和 epoch=`semantic177-fixed-parent-cache-49d0b2e009d14242` 是**研究客户端 slot**，没有声称它们是 live HIA 的活跃生产代际。

拒绝保留四个原因：完整 Q 源 schema 不在普通 live v8 支持范围、borrowed-bytes ABI 未在普通 scalar profile 发布、independent law 的 4 个负根/660 个负状态、真实 NDU 成本未定价。原数值资格仍为 true，科学质量、已定价净收益和生产接纳均为 false。

回执另外绑定已执行的 80 B F32 接口事务，但明确该夹具与 semantic-program subject 不同。其成功只证明实际 MCP 编辑/拒绝/逆补丁/隔离文件恢复机制，不提供 A 或 LP 的模型质量证明。

**准确边界**：服务器只按 artifact profile 保留输入原字并计算其 SHA；源码 `_hia_artifact` 使用 `store.put(data, "input")`，不理解或强制执行本外部质量 schema。返回值明确 `content_admitted_as_program=false`、`execution_authority_granted=false`。此 immutable receipt 没有授予执行权、没有调用 adopt，也没有替换任何运行代际。它把已有客户端拒绝决定与证据链固定成可读回数据，仍需后续服务端可信注册及质量/NDU 强制准入接口。

实际读回见 [READBACK_RESULT.json](READBACK_RESULT.json)，完整请求和读取内容见 [RETAINED_TOOL_RECORDS.json](RETAINED_TOOL_RECORDS.json)。前一集成提交为 `6d3cb6c9e5c203e328075000e5767193668c6ace`。本回执限于已冻结的 A 客户端 schema，不是全 Runtime 的 UtilityContributionV1 聚合或定价实现。

