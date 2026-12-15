# AXIS1 已接受候选 → 原生逆编辑事务：独立静态审查

## 结论

在协议明示的“已知科学结果、隔离内存接受、正常返回后的完整恢复”范围内，未发现新的质量门、词映射、状态序号或转录重建阻断。结论是 PASS_STATIC_DECLARED_SUCCESS_PATH，不是本轮事务已执行或恢复已成功。本次只读 Git 原文并做字节身份/元数据计数核对：没有 H、native、Python 导入/AST、模型、DP、solver、构建或资格运行，没有移动 ref。

审查对象是 Runtime manifest d069c6bfce5982a32422aca58d7530bd175cc8ee（7622 B，bd9721b7389d6de28eb6881ce79daf46bbeacb497e836cea909bf402f0fcf48b）。5 个 source parts 的完整字节、全部 26 源、25 个 seal 成员、24 个 protocol base 源均独立匹配。另读取原 core commit 96aa83b3b0d0eb65018a38d716c7066163b507b2 的 contract/api/controller/fit53_adapter/artifact_store/patch_backend/transaction.pseudo，并对照原 c55cf6… SOURCE_PROTOCOL 的 SHA。没有仅依赖作者 reuse_map 的布尔断言。

## 具体通过项

1. **来源闭包与实际策略。** binding 的218件合计11147085字节：B174件（172原输出加MANIFEST/COMPLETE）、source32件（31源加seal）、actor4件、reference6件、request/owner各1件。Authority 在首次 native 前逐件核字节。原 H 成功终态、完整 root GO 内请求、实际 request stdin/摘要、owner exit0/reaped、源seal、原前后profile均交叉绑定。原232输入角色的完整字节读取在gate2完成；它们不是额外218件输出的别名。6 reference roles先读，其余2全局角色+32×7世界角色，恰232。

2. **reference不是actual。** reference只绑定原端点和参考动作；实际候选1与参考的1处分叉必须完整保留。第一合法、先索引的tie判断使用保留的实际F64 score；实际动作进入原价值/风险证据链。参考一致性没有被加回质量门。未消费原生192证书，也没有把B4的证书借给AXIS1。

3. **真实物理编辑。** fit53每头48权重+1偏置，索引97恰是第二Q头（READ）的bias。支持严格为(97,)，新word固定bf8480383956717e，exact delta固定为-96541551871737311/9223372036854775808。plan重建完整canonical；native输出必须等于原已测量候选payload，且完整候选gzip就是保留原容器。195其他词、49 Belief词和全部非head内容不变。正向/逆向各24字节(index,old,new)，不是浮点再相加。

4. **五门没有换目标。** 64个实际根逐Fraction聚合成equal64主目标；四组各16根。风险先等权混合16份完整分布，再算下尾1/20 CVaR；不是均值world CVaR。严格J增益、四组主目标非降、四组CVaR非降、四组ES0不升，加完整证据共五门。单个root/全状态非降未暗增。primary stored reward−fee 与 posterior Bernoulli±1/STOP0−terminal charge是两个对象，保留eta及terminal-reward校正恒等式。这里对原科学产出的完整向量做身份/恒等式/聚合核验，没有求第二次Bellman或distribution DP。

5. **控制顺序与计数。** 原pseudo确实允许VERIFIED→ACCEPTED_LOCAL→ROLLING_BACK→ROLLED_BACK。正常顺序为C1,C2,C3,P1,C4…C10,P2,C11，11controller+2patch。三门mask依次1/3/7，seq8 VERIFIED、seq9 ACCEPTED_LOCAL、seq10 ROLLING_BACK、seq11 ROLLED_BACK，失败标记保持0。ledger每次先reserve/fsync，实际返回后保存完整转录并fsync；pending不明时拒绝下一次调用，不能把尝试上界当已返回数。

6. **第二实现的字节审计。** terminal_audit不调用native，核26 ledger记录、13完整转录、800/768/800与1568/24/1568 extent、完整uint64返回码、输入不变与输出哨兵；独立构造11个完整800字节返回状态及两份1568字节参数输出。它检查第9份实际返回与保留accepted state/handle相同，再核196词、整个canonical和原162370字节gzip恢复。原gzip通过host复制/readback恢复，不假称HIA压缩重建。

## 必须保留的工程限制

- **不是任意异常下必然回滚。** 三门FAIL/普通校验异常走原controller的rollback/quarantine分支。但在ACCEPT_LOCAL已返回、随后保存accepted-state/handle的host写入发生异常时，外层直接记录FAIL_RETAIN_ALL，没有无条件再调用inverse。FFI pending未知时也明确不能重放。当前仅有成功返回链才声明恢复；源A一直只读，sandbox文件/句柄不等于生产指针。不能把本次正常接受后逆编辑证明扩大为跨崩溃原子事务或“所有失败已自动恢复”。

- **时间预算的精确含义。** 有45秒子进程验收检查、60秒child timer、65秒subprocess.wait参数、5秒kill/reap、80秒owner timer和90秒H外层。run_owner在wait正常返回后没有再独立比较monotonic≤65；因此65是等待参数而非已证明的严格观察截止。当前其他边界仍在，不应把它写成任何调度情况下65秒硬验收保证。如日后要求该更强表述，需要窄代码修正，而不是靠当前PASS摘要推出。

- **信任根仍在host。** HIA只比较opaque绑定和状态顺序，不独立认证原科学执行者或重新证明浮点模型。父转录审计重构native状态，并检查初始绑定之后的恒定性；它不是另一个独立的科学EvidenceOwner，也没有逐一从外部权威重导全部17个初始digest。源绑定的Axis1Owner、原H/GO/owner记录及稳定目录假设仍需可信。原OWNER_INTENT/CHILD_STARTED未在本轮独立重新打开，文档已正确声明。

- **恢复成功需要组合终态。** child COMPLETE之外，还必须有父TERMINAL_AUDIT通过、同一直接child exit0/reaped和权威H succeeded/output完整持久/terminal确认。磁盘拒写、进程被kill或结果不明只能保留失败/未知，不以目录不存在推断恢复。只kill/reap固定直接child；没有全主机quiescence声明。

- **新算术范围没有扩大。** 98个保留gzip解码、30132实际score行、60264保留校正恒等式和8个root混合属于本次host核验。原模型45198 predict、128value/128risk DP均只继承原执行证据。本轮协议不消费后来成功的AXIS1 native192，故不存在事后偷偷增加其门槛。

## 接口与采用结论

原HIA controller/patch镜像分别固定5f0530d4…与a84a6279…，不重建、不复跑旧资格。native patch证明F64参数视图；host负责原gzip容器。当前Rust safetensors F32/F16/BF16工具、F32线性工具、HIA opaque事务核与Python质量owner仍是不同层。ACCEPT_LOCAL仅是隔离保留artifact handle，后续inverse清空它；没有服务checkpoint、模型cache、generation、撤销水位或注册表写入。

本结果足以支持根节点按已冻结上限决定一次正常接受/恢复接线执行；它不支持新的留出、生产部署、未知law、整个NumPy参数域最优或一般NDU最优声明。
