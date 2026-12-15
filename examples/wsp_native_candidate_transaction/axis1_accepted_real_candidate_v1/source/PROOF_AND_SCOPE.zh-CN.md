# AXIS1 真实候选的沙箱接受与逆编辑合同

## 固定对象和既有事实

本包只使用已完成的原 Actor 任务 `1a27ae6211a-10ced-1e343` 的参考提案 index 1。它是 READ 的一个 bias 词，物理索引 97，新词严格为 `bf8480383956717e`，存储值差为 `-96541551871737311/9223372036854775808`。候选完整 gzip 的 SHA256 为 `cce00df90ac3363ba777d1c0cea4491c91a9d64ce0d64ae6bdf580f95e8e17c0`，canonical 为 `84686df0b9716ab436078484f54b2e5da7c273e9201e66574e1cf962f9763ee3`。这不是 PG3 的 ordinal 1，也不重新在区域内选择另一个词。

原任务完成两个固定候选以及 A 的 45198 次完整 predict、128 个价值和128 个风险递推。此事务只认证其保留输出，不执行这些工作。原候选实际动作与 exact-H 参考动作有一处差异，必须原样保留；实际动作决定价值与风险。原本的五项质量门已在实际任务之前冻结，本事务在看到结果之后冻结，因此属于已知成功路径的接线验证，不是新的科学留出。

## 三道证据门与信任边界

第一门在真实 native patch 返回后读取完整1568字节，检查只有第97词变化；重新构造整个 canonical，必须等于原已测量候选。其余195个物理词、49个 Belief 词和全部非head内容不变。完整候选gzip由已保留原字节匹配，不能以新压缩结果代替。

第二门先核原 H 权威成功终态、root GO中完整请求、请求原字节、原owner reaped exit0、31个原源加seal、四个原Actor源、172个原结果成员、前后数值profile、全部232原输入角色。新owner不重新导入 NumPy/scipy/torch，也不声称重新执行了原 BLAS。既有 OWNER_RESULT 与其原源、H/GO请求组成执行链；本包不声称独立重新读取原 OWNER_INTENT 或 CHILD_STARTED。原科学执行者仍是信任根，SHA不是签名。

第二门再检查 A 和候选全部30132个保留score行的 first-legal/first-index 规则、A六词与旧A吻合、STOP/双submit/B/representation不变；核64组完整价值与风险向量身份、60264条保留 primary/risk/fee/eta 恒等式。所有 reference/actual 分叉都计数，不能把分叉当失败而丢弃不利状态。完整原图通过其原来源/执行记录继承；本轮不另行做 graph DP。

第三门从原64个A根值、64个候选根值和128个原根分布独立做有限 Fraction 聚合。先每组混合16个完整分布，再计算下尾5%CVaR；不能平均每个world的CVaR。原五门为完整证据、严格正equal64主目标、四组主目标均不降、四组混合CVaR均不降、四组ES0均不增。它们的逐项结果必须和原任务吻合。不得以保留 `passed` 字段替代上述验证。

## 原生状态与恢复证明

原已资格 HIA `wsptxv1_f4` 只消费800字节state、768字节event和17项不透明SHA绑定。数学质量谓词由 source-bound Python EvidenceOwner 负责，未迁移成HIA数值证明。WSP18 `wsp18_patch_f0` 接收196词参数视图和24字节的一词 old/new记录。镜像、编译/支持源和真实资格身份都固定，不新编译或重跑旧fixture。

预计native顺序为 INSPECT、PLAN、BEGIN_EDIT、一次PATCH_FORWARD、EDIT_RESULT、BEGIN_VERIFY、三次VERIFY_GATE PASS、ACCEPT_LOCAL、BEGIN_ROLLBACK、一次PATCH_INVERSE、ROLLBACK_RESULT。合计11次控制器、2次patch。ACCEPT_LOCAL只产生该事务的隔离内存artifact handle；没有服务指针、模型缓存ID、generation、水位或注册表变化。第9个控制器返回为ACCEPTED_LOCAL；随后主动逆编辑使第11个返回为ROLLED_BACK，accepted handle清空。

每次FFI前先fsync一条intent，返回后保存完整输入/输出转录并fsync回执。pending返回不明时禁止再调用。全部26条ledger必须构成13个reserve/return对。父owner的第二实现不调用native，逐字重建11个800字节控制状态和两次1568字节patch输出，检查实际第9状态和候选handle；并重读全部196词、canonical及原162370字节gzip，与从未写入的源A逐字相等。整体gzip恢复由主机复制原容器字节，不能说HIA重新压缩了容器。

上述证明适用于完整成功返回及真实原件。如果进程崩溃/被kill/native结果不明，不产生恢复成功结论。exclusive新目录、稳定父目录及无外部删除替换是命名空间前提，不是跨崩溃原子事务或全主机静止证明。

## 与新192证书及真实交易模型的关系

Axis1的64primary+64LPMτA+64ES0新native证书是独立任务。本事务不消费尚未取得的证书，也不借用旧B4结果。此次目标门使用已完成实际Actor和风险原件。两任务不得彼此冒充已经执行。

本包对象仍是fit53的85→48→4研究Actor。它不是 pocket4 ModernBERT ACT 的实盘部署，不证明真实未知law、未见样本或全局NDU最优。正式Rust safetensors F32/F16/BF16工具、F32 linear工具与本研究F64 JSON-gzip/HIA路径的分工另见接口文档；没有因此声称所有MCP工具已接上本控制器。
