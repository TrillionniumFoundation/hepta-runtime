# B05 下一步：固定私有快照上的聚合分类方案

状态：仅静态方案，0 次新读取金融 payload、0 编译、0 分类执行；不属于已完成 R5 的追加调用。

## 已知条件和仍未知的事实

原条件是 `accepted && !completedOrders.contains(order) && !zeroFillCancellations.contains(order)`。R5 已证明该条件在固定上下文中至少命中一次。由于原函数立即返回，hook 次数不能给出所有未闭合提交的数量。

`completedOrders` 仅在原身份/执行量/方向/基线/风险检查后，处理满足原全量条件的 execution 时写入。部分执行可以进入 `economicEvidenceOrders`，却不会自动完成生命周期。`zeroFillCancellations` 仅在 Cancelled/ApiCancelled 身份、零量价格、剩余量与矛盾证据检查全部通过后写入。到达 B05 表明此前显式失败分支未返回；不能据此从空白输出推定实际市场成交、取消或账户余额。

仍未知：未闭合集合的大小；其中哪些有被原前置过滤忽略的 execution；哪些只有部分经济证据；有哪些状态类型和身份匹配类别。即使得到这些聚合信息，也不会自动取得原生产启动授权。

## 可执行准备方向

复用 R5 已冻结的远端私有快照，逐项核现有完整 SHA 与文件身份，读取原 journal、baseline、checkpoint 和派生 context。新事件不读取 live 金融文件，不重新 snapshot，不读取新的 EnvironmentFile，不连接 daemon/broker/socket。

保留原解析器、原完整 Replay 验证和原函数运算顺序。仅在已经确定的 B05 返回点附加只读观察器，读取现有 `submitted`、`completedOrders`、`economicEvidenceOrders`、`zeroFillCancellations` 和已收集事件向量。原返回值及 reason 继续保持 false/原错误码。观察器独立遍历这些已解析对象，输出聚合计数，不修改任何集合或记录。

拟定输出只有：submitted/accepted/completed/zero-fill/unfinished 的总数，未闭合组内“有经济证据/没有经济证据”的计数，按原 execution 前置谓词的第一不匹配类别计数，以及按预先固定状态类别的计数。聚合计数可以重叠时须明确标识；互斥分区须核总和。命令、账户、instrument、order/trace/correlation ID、价格、数量、余额、时间戳和逐事件摘要均不输出；也不输出这些字段的可链接哈希。

观察器应以原谓词逐字投影和无修改引用传参为基础，保存静态差分与独立审阅。需要证明原 R5 548 字节结果的业务字段仍逐项相同；若 journal/source/context 不匹配或出现其他分支，停止并保留，不选择新快照、不放宽条件、不重复尝试。任何新计数不应被命名为“修复成功”。

## 拟定边界，待根审阅冻结

一个新独立事件；最多原样 8 次 GCC driver（依赖投影1、6编译、1链接），构建累计已回收 CPU≤30 s、wall≤45 s。一次分类，CPU30/31 s、wall60 s、AS1 GiB；stdout/stderr各≤16 KiB。单个受管研究单元 1 core、1 GiB、RuntimeMax190 s/停止宽限10 s，owner同原180 s接受界。输出总量≤16 MiB；金融字节仍仅在 Pocket 私目录，公开产物仅代码、哈希、聚合布尔/计数与完整资源回执。

计算范围为固定 journal≤64 MiB、≤65,536 records，原独立 Replay 上限和 schema 保持。新增观察器按已有 order 索引构建聚合表，避免为每个未闭合对象反复扫描全日志。实际源码、字段清单、输入 pins 和 exact 请求尚待编写及审阅；本文件不授权执行。
