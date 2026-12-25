# 原 weight session 的类型化 generation 接口：v2 有限资格

本包把候选接口接入原 `WeightOperation`、Rust MCP 路由和 Python `Session/Dispatcher`，并把 generation 的有界状态判定交给 HIA。唯一隔离资格回合已经完成：63 项检查通过，226 个固定输入各做 baseline/candidate 原生与 VM 求值，共 452 次 native、452 次 VM；另有 10 次 owned 原生调用与两次零新调用的完成重放。10 个 lease 都有原释放回执，原 owner 已关闭，回收的数据库中没有活动 lease 或 pending owned invocation。

这次没有运行 Rust 构建、启动真实 MCP/Unix socket/stdio 服务循环，也没有执行真实 ROCm generation adapter。没有导入 Torch、模型 forward、梯度、科学世界、模型 publication 或生产改动。此前两份真实模型候选仍被原质量门拒绝；接口资格不改变该结论。

## 修改与边界

产品基线为 `hepta-runtime@4e0225bf4d426743ee800189d326e4d68fed0a59`。`candidate/` 保存六个修改文件与三个新增文件；`EXACT_PATCH.diff`、`PATCH_PINS.json` 绑定原字和候选字。默认 worker 没有 generation authority，明确返回 `GENERATION_UNBOUND`。可信 embedding 必须先绑定原完整 owner、receiver、LoadProfile、代码与质量来源。

`weight_generation` 复用原请求 ID、session/profile、effect-owner fence、durable job 和 status/read 路径。generic `weight_call` 使用同样的闭合参数验证。wire 不接受模型路径、factory、代码、quality=true、native facts 或 caller 自选 authority。inspect/observe 返回历史描述；它们不会加载模型或签发执行 ticket。

三字 HIA ABI 为两个 u60 状态字和一个有界 opcode/facts 字，返回一个 u64。197 个操作、13 个块，无循环、buffer 或模型计算。状态字携带 phase、28-bit generation 和 28-bit epoch；完整模型、图、质量和日志身份由宿主验证。HIA 返回条件成立时的状态提案，SQLite 仍负责原始意图、全 descriptor CAS 和持久提交。

进入实际 effect 后的异常、响应编码失败和完成回执写失败都保留原 pending/UNKNOWN，不因新请求而重复执行。v1 在执行前发现关闭窗口，因此没有派发；v2 在 owner/provider 清理未确认时保留原 binding。已确认的 native close 被缓存，provider close 没有返回则不隐式重试。最终 detach 只有在两者确认后发生。

## 本轮验证覆盖

真实 Python Dispatcher/Session 使用显式无模型 provider/executor，覆盖闭合请求域、已完成重放、冲突、generation 独占、执行后未知、冷恢复、响应与持久化失败、关闭期间历史观察，以及不重复 unknown provider cleanup。另有五个 SQLite 元数据 CAS 反例，证明只匹配 head 而忽略 reservation/published metadata 不足以接受旧提案。

HIA 的 226 个输入由独立表规则生成，覆盖 phase/opcode、精确 facts、错误优先级、高位、stale expected 和 counter 耗尽。正式 baseline/candidate 为同一新代码，不是性能优胜比较。原始 452 次 VM 的步数范围为 23–199，未提高既有 64 KiB / 10M-step 上限。有限表一致不等于全域 lowering refinement 已证明。

`EVIDENCE_AUDIT.json` 是完成后的只读交叉核验：167 个原捕获文件逐 SHA/size 通过，34 个 RESULT 引用工件完整；所有 452+452 返回逐行对应冻结输入，10 个 owned 返回与原数据库记录一致。读取复制数据库使用 `mode=ro&immutable=1`，前后文件 SHA 不变；恢复这些字节不恢复 owner 执行权。

原 `Evidence.finish` 先写 RESULT，再把 RESULT 的 SHA 记录加入 SUMMARY 并刷新成本窗口。因此二者不应被错误要求为原始字节相同。审计器第一版的这个错误断言及更正保留于 `AUDIT_CORRECTION.json`；更正版核全部非成本/工件字段一致、精确追加原 RESULT 记录和单调成本窗口。没有为修正审计而重跑任何原生调用。

## 成本

| 阶段 | CPU | wall | 范围 |
| --- | ---: | ---: | --- |
| 同 PID 解包/源准备 | 0.087854497 s | 0.088752664 s | 572 文件；driver 进程 hard limit 包含此前消耗 |
| driver 宿主 | 2.341806076 s | 5.669267806 s | 原 RESULT 截止窗口，末尾持久化不在内 |
| driver 子进程 | 3.297328 s | 包含于上行 wall | 正式 VM/native 及 owned 执行 |
| guard/Core assembly | 0.844399319 s | 0.845210395 s | 15 次；已包含于 driver 宿主，不能再次相加 |
| 完成证据归档 | 0.045827547 s | 0.046511258 s | 只读 167 文件，0 新 native/model |
| 完成后只读核验 | 0.025228347 s | 未作在线速度声明 | 0 新 native/VM/model/DP |

正式 native 452 次的记录调用耗时合计 208,649 ns，包含 FFI；这不是整个 pipeline 的 CPU 或 wall，也不能据此宣称相对训练或完整系统的加速比。完整原调用、版本、artifact 和 owner 原字只保留在私有证据包。

## 仍待闭合

下一步是在隔离完整 Runtime checkout 中应用这九个产品文件，按原 AGENTS 的 dev-host 要求做 Rust 格式、构建和对应必要测试，并测试真实 socket/stdio 请求生命周期。已安装工具的 catalog、controller Linux 能力、provider CPU/ROCm 限制与 trusted binding 仍需各自资格；本包没有修改它们。

正向 F32 模型 publication、发布后已验证父代恢复和实际 generation ticket dispatch 也没有被这次有限菜单覆盖。可以另设显式 synthetic fixture 验证成功事务机制；真实模型质量为 false 的原记录必须保持不变，fixture 的成功不能变成能力提升证据。

公开包保存源码、完整合成输入和聚合回执；源 ZIP、原 H 请求、数据库、完整原生 artifacts 与捕获日志在 Library 中持久保全。公开投影明确绑定其私有原件 SHA，不发布账号、主机内部路径、私有权重或撤回过的原始科学数据。
