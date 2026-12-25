# 完整两策略根彩票：独立持久 owner 域 v1

## 适用域与三个不同参照

本域只接纳本任务已冻结的旧第一开发世界、完整 396 节点的 support-safe 与 global 两份策略。原 E6 gzip 全字、解压 JSON、世界、全控制图、15841 个原始参数区间、四份概率闭包、六份完整支付分布、研究协议、独立审计和全部策略字共同组成 33 件、2559918 字节的完整输入。`MANIFEST.json` 缺件、额外件、重复/更换内容均拒绝。此包没有调用原 Actor、重新运行 DP 或重新挑选最优格点。

三个参照必须分开：

| 用途 | 固定参照 |
|---|---|
| 两 law 的 mean/CVaR95/calls 硬预算和 J 增量 | 原 E6 完整策略 |
| 事务父版本及回退对象 | support-safe，控制参数 k=0 |
| 从已冻结可认证族选主候选的目标 | learned law 的研究 J 最大化 |

研究目标是 mean − CVaR95/4 − calls/100，计算价格和彩票开销没有被计价。主候选 k=23357967425323；分母严格为 2^48。相对 E6，原统计给 learned/archived-independent 的 ΔJ 为 +0.12261043755445335 / +0.12095938375172417；相对当前事务父 support-safe，则是 +0.00011043755445335023 / **−0.0015406162482758242**。相对 support-safe，风险和原策略调用数都增加。本 owner 的接受是预先固定的 E6 预算研究资格，不是两 law 都优于当前父策略，也不是生产采用或总体最优性证明。

两 law 都用于设计；archived-independent 不是新鲜确认。此 family 不等同于并行组的全 276η occupancy LP、其 K32 策略或原固定 159 decoder。原 E6 网络参数没有变化；改变的是新完整策略控制程序的一个 F64 参数字。

## 原生根选择、精确随机格点

`hia_root_lottery396_v1` 的两 buffer ABI 输入 9760 B、输出 3296 B。输入包含固定头、owner/完整 bundle/两个完整策略/模型/世界的六个 SHA-256 身份、396 个 legal mask 和两份完整 396 动作表。输入、输出 buffer 必须不重叠，输入在调用期间不可变；正式 Runtime 外部 buffer 接口提供该边界。核不自己计算 SHA；宿主在入口和发布前校验全部实际字节，核校验身份字段非零并保留身份。

F64 参数保存的是整数 k 本身，**不是 k/2^48**。所有 k≤2^48 可逐整数精确表示。原生核直接解码符号、指数和尾数字；拒绝负零、非整数、NaN、无穷大及超界值。没有 float 随机阈值比较。每个 episode 只调用一次 `os.urandom(6)`，little-endian 解码为 draw∈[0,2^48)，再由 HIA 以严格整数 `draw < k` 选 global，否则选 safe。理想均匀 OS 字节假设下，选 global 的概率恰是 k/2^48。

所有 396 个 mask、两份策略的全部动作先验证，之后才开始写输出。核复制整个所选策略，而不是逐状态重抽。固定用例中的 draw=0、k−1、k、2^48−1 只是边界资格，不是假称随机 episode。31 个正式 case 覆盖合法端点及畸形头、非法 F64、末行非法动作、缺失身份和错 extent；每 case 有 baseline/candidate 工作负载及一次未来 lease，共 93 次实际原生调用。原样参数编辑器另有 7 case、21 次调用；原样 Q32 核两 law 有 6 次调用。

本 profile 保留 64 KiB 单 buffer 和 10M-step 预算，无安装或限额调整。根选择只有两个长度 396 的单调循环；每基本块的动态访问最多 397 次，可由生成文本给出保守静态步数上界。有限差分资格不等于全硬件形式化证明。

## 新质量 authority 与事务发布

新 `QualityAuthority` 只从完整已审计 PMF 证据构造原 `budget_contract` wire，不接受调用者给出的 mean/risk/calls 或通过 flags 伪造 authority。Q32 算术核、147 维旧 owner 和安装中的工具范围均不修改。`required_flags=7` 本身没有新域权限；完整 owner/source/候选参数/父版本/研究域绑定在核外完成。原 primary 的两份 wire 必须与数学阶段保存件逐字相等。

`RootLotteryOwner` 使用独立物理目录/设备/inode/SQLite inode/UUID 身份。复制数据库不会产生另一个同权 owner。实现源码及三份正式代码 qualification 身份都绑定到该 owner。父、候选和 quality 的完整字节按内容身份存放；SQLite 的一次事务同时发布新 generation、更新 head 并写完成回执。generation/epoch 先保留、单调递增，失败也不复用号码。

编辑意图先持久化，再通过原样 `wsp_f64_words_stage_v1` 对完整旧 F64 字作比较和暂存编辑，再执行两 law 原生门；结束前重新校验全 manifest、所有文件和 expected-current。落盘完成回执与 head 在同一事务中。丢失回复后的相同 key 冷重放只读回执与完整性信息，不重新执行 native/evaluator/RNG；它返回历史回执和目前 head，并不把历史接受说成仍然在用。

主矩阵先把 k=0 父按同两 law 原生门验证，然后接纳冻结主候选。k+1 是已预定的边界负控：learned 的外向风险差上界为 +1 个 Q32 单位，应拒绝且原 head/参数不变。这只说明不满足该保守数值门，不声称其精确 PMF 必然越过真实风险预算。

## Episode、一次动作 ticket 与故障恢复

episode key、owner、世界、generation、epoch 与完整 manifest 绑定。抽样意图先于 OS 调用，draw 在 native 选择前持久化。崩溃或故障留下 `entropy_intent`/`draw_persisted` 时，不以相同 episode key 再抽样或重放未知调用。成功 root 选择保存整份策略；各步只读取该完整策略和合法观察图，不调用随机源。动作 ticket 与 cursor、节点、完整策略身份绑定，一次完成；更换已完成观察、跳节点、重新绑定 key 均拒绝。外部实际环境必须把其唯一 episode ID 映射到此 key，本包没有接管真实交易或生产环境。

正常发布后旧 reader 可完成其未 fenced 的固定 generation。发现已经发布的参数字与原 SHA 不符时，原 owner 先保存真实触发内容和原身份，再 fence 失败 generation 及未完成 episodes/tickets。它仅能恢复原已验证的完整 safe-k0 父，重新执行两 law 门，并用新的 generation/epoch 一次发布，不能把把字改零单独称为完整策略恢复。

资格中的发布后故障只损坏新建隔离 owner 的 8 B 参数对象；原私有输入、生产数据和已发布源保持原样。原坏对象保留。并发恢复请求由原 owner fence 拒绝；恢复丢回复以原 key 冷重放。裸 bytes 或已经执行的外部动作不能被召回，原 Runtime 必须在实际执行/完成时消费并验证 ticket。

另建故障 fixture 检查抽样前/抽样后中断及 gate 后文件替换。它保留未知记录并拒绝自动重试；这不是伪造缺失/释放/完成。全部正常 native lease 依照原正式 owner 释放。所有源、意图和完整结果在实际执行前后分别持久保存。

## 信任与边界

这是本地隔离 Python/SQLite 持久层加 HIA 参数、数值和选择核。整个 WSP 控制面尚未全原生；本包没有升级 live scalar-only MCP profile。可信宿主、Python implementation、SQLite、不可变 artifact 服务及 OS 熵是显式边界；fault hooks 只用于这一隔离资格。

记录实际 native 次数、宿主 CPU/wall 和 child 生命周期 CPU；API 未暴露纯 kernel CPU 时保存 null。原模型 forward、梯度、新世界、科学支付抽样均为零。图上的观察路径是固定合法 fixture，不能从少量 episode 推出新的质量统计。
