# F32 多页原子参数所有者

## 冻结边界

本扩展复用已经过独立审阅的 owner v2 元数据事务：完整 canonical JSON 比较区分 `false`、`0`、`0.0`；先查完成请求再访问外部质量服务；持久化 intent 后的未知结果不允许换 key 重放。原文件逐字复制保留 SHA，不修改历史版本。

一个所有者绑定一个不可变 F32 原始张量及其名称、shape、完整 SHA。上限为 1,048,576 个字（4 MiB），完整写入集合不超过 8,192 个唯一升序坐标。页为至多 1,024 字，页面只影响分批执行，不能成为发布单位。目标资格包括 768×768 张量、旧支持 3,070 个撤销字和另一个支持 3,072 个写入字。

## 原子性与回滚

`stage` 首先对完整父对象做 CAS 并保留独占 reservation。每页 native 输出只进入隔离候选内存，当前 active artifact 始终为父对象。所有页面通过并核对完整 candidate SHA 后，才将候选标为 quality pending；此时 active artifact 仍未改变。可信质量回调必须绑定同一父 SHA、候选 SHA 和完整评估。

质量通过后，一次 SQLite 事务发布完整候选并增加 generation。质量拒绝则用同一保留代码 lease 对完整候选执行反向位串替换，核对完整父字节逐位一致，再清理 pending。失败页面不能发布成功前缀；失去确切执行结果或反向失败保留原 reservation，禁止自动重放或宣称已回滚。

## 两种真实执行路径

1. Scalar 基线：复用既有 v8 的三个 u32 输入、一个 u64 返回函数。每页在一个受限、可确认终止的 native 子进程中执行每个字的调用；报告实际 native 调用数与宿主开销。这是完整写入集合的语义对照，不是批处理性能终态。
2. Borrowed buffer：v9 核在每页一次调用中完成 u32 位检查（以四个既有 byte 访存展开，不添加 u32 opcode）、完整页面快照比较、有限值检查和 CAS 写入。所有检查先于首个 output store；任何拒绝保留整个 output 的填充字节。单次输入最大 24,640 B，输出最大 4,096 B。

两路均保留代码 lease、输入完整身份、全部写入集合和完整父 SHA。Scalar 批方法使用与原 invoke_lease 相同的 profile、lease、ABI、context、预算门；不改安装服务，不把新方法冒充现有 MCP 接口。Buffer 使用现有 invoke_lease 的真实 borrowed-buffer 路径。

## 资格与限制

资格需覆盖末页失败、错误父 SHA、重复或越界坐标、非有限字、错误候选 SHA、并发 CAS、调用者别名、完成请求 replay、未知 reservation、质量拒绝、代码 slot 回滚后 lease 保留和 release 后拒绝。合成结果与实际 Pocket 已冻结字节的零 forward 参数事务分开记录。

这是原始张量 owner 的机制资格。真实 checkpoint 容器 header、整个父文件、模型载入和生产质量证据仍需单独绑定。Pocket 来源需注明 original_torch_effective_norm_anchor、nested_factor 和 inference_equivalence_attested=false；逐位恢复不证明任意 B(Ax) 与合并 BA 的前向等价。规划、SQLite 所有权、SHA、质量判断和发布为宿主 Python；只有位检查与替换是 HIA 原生。现场默认 backend 当前可观测 v8 scalar，v9 buffer 是固定编译器的隔离资格，不宣称默认入口已支持或全 HIA 自举。
