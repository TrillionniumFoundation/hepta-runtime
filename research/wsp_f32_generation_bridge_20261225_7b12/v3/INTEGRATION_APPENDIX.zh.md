# 对 integration_gap_v1 的追加状态

`integration_gap_v1` 的原 hash 保留。它是在本轮 v3 实际执行前冻结的，所以其中“待执行”的状态不能覆盖本文的后续事实。v3 现在已完成 44 项实际拒绝路径、12 次 native、6 次 VM、完整新实例加载和六租约释放；公开结果 SHA 引用由本目录 provenance 固定。

下一实现复用 hepta-runtime `4e0225bf4d426743ee800189d326e4d68fed0a59` 既有模块：`src/mcp/weight.rs` 的 profile/session/request 绑定和 supervisor、`src/mcp/weight_guard_journal.rs` 的原意图及恢复协议、`WeightOperation` 的闭合操作枚举。已有 journal 不能被描述成不存在；它的历史完成分支会重做完整 guard，因此也不能当零成本缓存。

最小新增域拟为“受信完整 generation 的类型化命令”，采用引用而非在 64KiB 请求中塞入模型：prepare、observe、validate、publish、reject、fence、recover-parent。完整快照、LoadProfile、当前 generation/epoch、原 request、实际质量 authority 与代码 artifact 必须由现有 session 的配置及持久日志绑定。摘要字符串本身不是 authority，复制数据库和调用者的 true 不能开通权限。

需要移入 HIA 的是一个有界的 generation 状态 reducer：校验当前状态/动作/票据与有限 flags，返回明确的拒绝码或下一状态、单调 generation/epoch 更新要求。宿主继续负责完整字节哈希、外部 IO、受信证据和单 SQLite 提交。打包的整数状态不能证明完整图、模型或 source 身份；这些前提必须在调用前后由 owner 检查。原有 trajectory reducer 和现有工具目录应优先复用，不另建 supervisor。

当前实际安装版的 catalog 是 scalar ABI，不能承接本轮 P321 的两个 buffer。当前 MCP 控制端的 artifact 路径也曾在 Linux guard 前拒绝，工具本身没有任意 host 参数。上述离线副本成功没有修改这两个安装态事实。源码入口补丁的编译/资格、实际安装、正式配置授权和一次真实 session 调用必须分别记录，不能以实验 harness 冒充已安装子系统。

正向发布和发布后恢复另立有限合同：必须先有可授权的完整候选，发布时新 worker 及父快照同时绑定；失败后先 fence，再以新单调 generation/epoch 装载完整已验证父，旧票据不得跨 epoch 交付。由于本轮真实候选都失败，若使用独立 fixture 或字节相同 noop，只能证明事务机制，不证明模型能力收益。新的源、唯一预算和执行意图将在额外资格前冻结，本包没有执行这些新步骤。
