# Typed gzip / F64 原 Rust owner：真实发布与自动逆操作

本次已闭合一个实际格式与事务 blocker：既有 Joint196 gzip 模型可以通过原 Rust artifact owner，调用已资格化的 HIA literal-F64 patch，将 R3 的 Q147 修改为既有 `57645267…4156` 候选；缓存资格门通过后，预定的错误绑定门触发自动逆操作，恢复文件与最初 R3 gzip **全部字节相同**。原模型、候选和线上指针均未改写。

本次是工程事务资格，未增加模型能力结论。新增 Actor、native head、价值 DP、优化器调用均为 **0**。实际入口是 `examples/weight_gzip_f64_hia_owner.rs` 调用真实 Rust owner；这版尚未注册该格式的 MCP tools、dispatch 或 operator 配置项。完整的 Agent/MCP 闭环仍有明确接入工作，见 [MCP 接入方案](MCP_INTEGRATION_PLAN_ZH.md)。

## 1. 真实模型事件

固定输入为 R3 完整 gzip `90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff`，162,023 B；固定目标为此前已严格验收的候选 `57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156`，162,025 B。目标仅 Q147 可用 binary32 精确表示；Belief49 与上游仍是固定 R3，不是全模型 F32 资格。

| 固定顺序 | owner 结果 | 新 HIA patch |
|---|---|---:|
| 发布 R3→576 | 完整目标 gzip、196 字头、全部非 Q 值逐项绑定 | 1 |
| 原 saved-policy 门 | 原 worker、supervisor、外层成功终态三层回执全绑定，通过 | 0 |
| 预定错误动作哈希门 | 拒绝并保留失败证据；同一 owner 自动逆操作 | 1 |
| 同 key 回收拒绝终态 | 复用既有拒绝与恢复结果，不重发 native | 0 |

实际总数为 **4 次 owner 进程调用、2 次 native patch**。4 次均已启动、已完成、返回有效对象；无“已启动但未获得有效响应”的遗漏。2 个 native intent 与 2 个持久返回一一对应，最终没有未知完成状态。故意给错预期动作哈希只是绑定拒绝测试，**不是模型质量下降**。

driver wall 2.276404534932226 s，已回收子进程 CPU 1.646241 s，自身 CPU 0.452585 s。外层 supervisor wall 2.6920891092158854 s 包含 driver，不能再相加。实际运行由独立 systemd cgroup 持有，验证 `KillMode=control-group`、`KillSignal=9`、120 s、1 GiB、CPU 100%、affinity `{0}`；没有进程组 fallback。最终完整输入身份再次核验通过。

原始私有 RESULT：14,633 B，SHA-256 `639b8b258512722d3ca520d9fea923bb03add50d7454d803ef674e0e685a07f2`。外层终态：1,069 B，`9867e95e9fc2a1144677e5c9face95f9454429e4dc54916c5cefd2d447004b33`。这些原件保留完整私有路径与日志，公开 [AGGREGATE.json](AGGREGATE.json) 是明确的脱敏结果重述，未冒充原 RESULT 字节。

## 2. 修改及其保证

新增 codec 严格接受单个完整 gzip member、有界展开、递归唯一键、有限数值，以及原 Actor 的 `joint-policy-v1`、public 43、head `[85,48,4]` 结构。4 行各 48 个权重加 bias 投影为 196 个 literal binary64 字。前三行 Q147 可编辑，Belief49 和所有非 Q 原 JSON 值保持不变；完整 gzip 与完整头各有独立绑定。

原 HIA ELF 仅编辑 196 字参数头。Rust 负责 gzip/JSON、精确有理数预算、原 owner guard、effect fence、共享 store 与 quota、文件锁、持久日志、staging/fsync、排他原子发布和读回。这项实现没有把 JSON/gzip 解析伪称为 HIA 原生能力。

Q 距离使用 binary64 的 `2^-1074` 整数格点精确累加平方，再与有理数预算交叉相乘。其中心是本次 source R3，**没有重新计算原训练 parent 的 radius4**。原候选的研究质量与原 parent 半径约束仍来自既有冻结研究事件。

native 调用前持久化 intent，返回后保存完整返回字。只有 intent 而无持久返回时拒绝重放；完整返回已保留时可以继续 publication 而不重调 native。原 gzip 压缩字节作为私有快照保留，逆操作直接恢复原字节，不重新压缩。失败候选保留，恢复产生新的不可变 artifact，不切换生产指针。精确论证与限制见 [PROOF_ZH.md](PROOF_ZH.md)。

## 3. 已保留的失败、修复与必要测试

R1 编译 owner 成功，但 lib-test 编译缺少 75 个原始 include fixture；0 个测试执行、0 次 native。补齐同基座最小编译依赖后，R2 的 9 项新测试实际执行，7 通过、2 失败。失败暴露了真实集成错误：原 F32 元素的 4 字节 hex 解码器被用于更长的 SHA、头和 gzip 字段。

R3 增加私有、按字段长度上限检查的 hex 解码器，原 F32 解码器不变。编译成功，**9 项新测试与 6 项原回归测试全部通过**。新测试覆盖完整投影与零语义、预算边界、gzip/重复键、九项 native 绑定、非 Q 与 Belief 不变、完整终态链、日志和 gzip 身份。原回归覆盖 sealed loader、持久边界、调用取消后的 owner guard、共享 store。精确测试名称与源码身份列在 AGGREGATE 中；未宣称全仓 CI。

随后执行的合成资格为 16 次 owner 调用、4 次 HIA patch，覆盖 literal 非 F32 值、符号零、预定拒绝、完整恢复、同 key、UNKNOWN 禁止重放与保留返回后恢复发布。人工删除日志记录是状态分支资格，**不是真实崩溃或断电测试**。既有 27 fixture 与 13,452 状态 native 资格没有重复。

| 事件 | 终态 | 计入 wall / s | 已测 CPU / s | native patch |
|---|---|---:|---:|---:|
| Build R1 | lib-test 编译依赖失败，0 tests | 419.533172 | 553.774841 | 0 |
| Build R2 | 7/9 通过，解码边界失败 | 252.788231 | 324.740446 | 0 |
| Build R3 | 编译成功，15/15 通过 | 283.613473 | 330.074071 | 0 |
| 合成功能资格 | 16 调用通过 | 1.856296 | 0.960351 | 4 |
| 真实 R3→576 事务 | 4 调用通过、逐字恢复 | 2.276405 | 2.098826 | 2 |
| **以上有界事件累计** | 失败全部计入 | **960.067576** | **1211.648535** | **6** |

此成本口径是这些 driver/build 的已测运行成本，不含准备、文件恢复、传输、打包、人工审阅和其他线程的旧科学成本，不能当作整个研究项目耗时。CPU 可大于 wall，因为编译使用两个核。

## 4. 缓存资格的正确范围

SavedPolicyIdentity 绑定原来已完成的 13,452 状态、33 world、14 次 native 调用（7 head + 7 argmax）及其输入、协议、worker/supervisor/外层成功链。该旧事件的全部动作与原 Actor 一致，而有 30,254 个 Q 分数字不相同；因完整策略相同，可继承旧 66 law / 26,904 value 的结论。这不是分数字级相等，也不是本次重新算出的质量。

本次不新增 world、不读取新测试结果、不重新选择候选。它不解决其他 BP4/F32/frozen2288 域的不可行性，不证明 fresh 根收益，不改变 NDU 目标。HeadIdentity 仅是功能身份门；缓存门仅消费其固定证据域，也不提供同 UID 任意文件篡改对手下的认证。

## 5. 保全与后续

源码准备包、资格化二进制包、完整合成证据、完整真实 prelaunch 均已在首次相应执行之前保全；本次真实终态的完整 72 文件证据也已保存。归档内容、原结果及源码的精确 SHA/大小见 AGGREGATE 和 [复现说明](REPRODUCTION_ZH.md)。模型、H、私有原始结果和主机路径没有进入 Git。

下一项工程工作是用新增 JsonSchema wrapper、operator 固定安装配置和 server handlers 将同一个 owner 暴露到隔离 MCP 服务。应保留现有核心实现身份和原资格历史，再单独核验 MCP 的目录、schema、禁用语义、请求分发及拒绝恢复；本提交没有冒充这些后续步骤已经完成。
