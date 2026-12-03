# Rust Weight-Space Programming 完整事务接入方案

状态：只读源码审计与实现设计；尚未实现本方案、运行新优化、修改当前部署或宣称端到端目标已闭合。

## 已存在的能力与部署边界

本次重新读取的 Runtime main 是 `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`。PR304 仍是 open/draft，head 为 `e2fd68d325ceb783010cfc66ba0e7e74c3c185d7`，base 是 PR298 的 `52a899ca9888f50103f4bef2ed44926ff6eb0a72`。下面区分该研究分支的已实现源码、已执行资格和本轮可调用目录。不能把未合并源码等同当前运行服务。

| 阶段 | 已实现接口与范围 | 尚未闭合之处 |
|---|---|---|
| 容器检查 | `rea_model_session_open/query/read/list` 捕获完整 SHA 绑定的 safetensors/GGUF 快照，保留张量/metadata 页和分块身份；完整模型最大32GiB、页/读操作有界 | 容器/张量声明不等于神经电路含义；此解析器不接 cce6 的完整 JSON 架构 |
| 原生语义检查 | PR304 栈中的 `inspect_neuron_charge244` 重新 admit 完整模型，给出 W1[:,3] 的48词和4×49读出的196词映射，保护其它完整语义，验证序列化再读取 | 当前检查输出尚未形成给 Agent 的完整、按角色标记的 circuit descriptor；不得泛称能解释任意模型 |
| 原生提案 | `plan_neuron_charge244_q147`：完整 original anchor、固定 B49 条件、有界 QR、最多2048个 supplied affine rows、15秒内部时限；给出5条 typed ISA program、完整候选SHA、精确存储词成本和 supplied-row slacks | 半空间的神经/图语义推导真实性尚未由此接口证明；数值KKT不是精确最优性；现接口要求 session parent 等于 original anchor |
| 原生修改与验证 | `transact_neuron_charge244` 接完整 parent、独立 anchor、typed program、图/X85/有序state IDs；重算隐层、读出、策略和精确图价值，检查相对原anchor的两个精确预算，返回完整候选或逐字恢复的parent | 外部要手工取提案、重新组装transaction；当前caller可把 `require_all_states_nondecreasing` 设为false；新自动流程必须强制true |
| 持久 owner | PR304 栈中的 `weight_program_execute/plan/query/read` 经过 operator auth、effect-owner admission、持久intent、隔离worker、完整reply校验与私有terminal publication；同request冲突拒绝、UNKNOWN不重执行 | inspect/plan/transaction是分离阶段，未有单个不可替换的跨阶段程序身份和自动状态机 |
| 通用字节编辑 | `weight_artifact_patch/restore` 可对一个safetensors张量做1..1024个F32/F16/BF16精确字节替换，整个文件SHA、前值CAS、逆补丁、另存私有artifact，源不覆盖 | 其通用字节修改没有自动获得 Laya 全模型/交易价值验证；不能接一个线性层proxy就称完整收益门 |
| 局部求值 | `weight_linear_forward` 支持有界F32线性矩阵、文件/私有artifact、显式bias；`weight_guarded_linear_patch` 有有限数据目标与局部精确范数门 | 非完整Laya/HeptaNeuron前向；caller动作价值不等同由图重算的NDU |
| Agent 可调用目录 | 本轮可调用h目录确实包含model-session、artifact patch/restore和linear_forward | 本轮目录未见 `weight_program_*`；main的mcp目录也未含 `weight_program.rs`。研究分支的源码/CI通过不能宣布这些新入口已部署 |

已执行证据包括 fresh128 中9个事务接受、119个完整回滚；它证明这些固定输入上的实际验收/恢复能力。它不能替代未执行的自动跨阶段流程，也不能证明泛化收益。PR298 原唯一CI已实际覆盖 async durable query/read，原803捕获回复 replay 仅证明owner一致性层；合成worker frame不证明实际auth/seccomp执行。

## 最小实现：一个复合原生 operation，复用原 owner

推荐先加入独立的 `plan_transact_neuron_charge244_q147` typed operation，而不新建另一套容器会话、worker管理或私有存储。它仍通过已有 `weight_program_execute` 的完整SHA绑定bundle、auth、effect-owner fence、durable intent和worker入口。

```json
{
  "operation": "plan_transact_neuron_charge244_q147",
  "anchor": {"sha256": "...", "bytes_hex": "..."},
  "summary": {
    "fixed_b_words": ["..."],
    "problem_wire_hex": "...",
    "problem_sha256": "...",
    "sources": [{"name": "...", "bytes": 1, "sha256": "..."}],
    "summary_binding_sha256": "..."
  },
  "gate": {
    "graph_wire_hex": "...", "graph_sha256": "...",
    "feature_f64_le_hex": "...", "feature_sha256": "...",
    "state_ids": ["..."], "state_order_sha256": "...",
    "feature_binding_sha256": "...", "minimum_gain_word": "...",
    "require_all_states_nondecreasing": true
  }
}
```

第一版刻意保留现有planner的原义：**parent 等于 original anchor**。不在适配层偷偷把 current-parent、原norm anchor、step objective center 合为一个SHA。后一种多阶段优化需要另立typed接口和资格；本方案不把单次成功说成自动支持该推广。

完整program含以下固定步骤：

1. 同一个捕获bundle被解析为 `deny_unknown_fields` 的typed请求。拒绝全状态门关闭、超界/不匹配的模型、图、X、顺序、numeric profile。能在无神经计算时完成的结构/身份检查应置于提案之前。
2. 从完整anchor调用现有语义检查，生成有界电路描述。限定为已admit架构：X85→48维tanh→三Continuation Q及一个Belief读出；W1[:,3]是本profile的charge-column可编辑视图，其余W1/b1受保护。描述绑定完整模型与source/profile，不宣称恢复任意真实因果电路。43public/33mass/9bank的语义归属须引用已恢复生产者源码，producer执行真实性仍明确false。
3. 调用一次现有有界Q147 planner。原数值proposal、精确词预算、固定B、temporary-restore语义全部保留。ABSTAIN不产生未经验收的候选。
4. 只有proposal-ready且精确预算通过时，从**内核自己生成的program** 构造transaction；caller不能在两个阶段之间替换program、parent、B49、gate或source summary。记录program SHA及planned-candidate SHA。
5. 复用现有完整transaction，重算实际X85→H、两组读出和两次exact DP。强制所有状态不减并遵守既有严格根收益门。原始anchor范数/结构预算仍在内核用实际存储词重算。
6. 接受时只返回/保留私有candidate artifact。失败时保留完整原因并恢复parent全部字节。只有完成对应核验的结果才标记ACCEPTED或RESTORED；传输/worker/输出验证失败保持UNKNOWN/UNCONFIRMED，不能冒称已完成数学回滚。

复合响应采用新schema `hepta.weight.native-plan-transaction.v1`，含完整inspection、planning、transaction子报告与跨阶段绑定。planner-abstain时transaction为null、final为逐字parent，状态为 `PLANNING_ABSTAINED_PARENT_RETAINED`，不伪称执行过一个失败候选或全状态DP。

owner应该把现有“已验证worker外层frame”与“operation子报告语义检查”拆成可复用函数，**外层frame只验一次**，随后分别校验plan与transaction子报告。不能给子报告拼造新seccomp/auth frame并把它当第二次实际隔离执行。跨阶段必须核：同anchor/fixed语义、program SHA、planned与actual candidate SHA、完整final字节SHA、所有条件/非生产flags。复用现有terminal存储、query/read、quota和fsync，不增加live pointer或授权能力。

## 自动状态机与失败边界

| 状态/事件 | 允许后续 | 私有结果与恢复语义 |
|---|---|---|
| 未admit/身份或全状态门错误 | 拒绝；0planner/NN | 源未改；不能报告已执行rollback |
| 已持久intent | 最多一次worker调度 | RPC断开仍由原owner持有；同request只reconcile |
| planner ABSTAIN或精确预算拒绝 | 不调用transaction | 保存完整提案诊断和parent；不丢弃失败成本 |
| planner ready | 唯一派生transaction | program/anchor/gate绑定不可由caller中途替换 |
| 指令或预算失败 | 原生精确恢复 | 保存失败指令、候选身份如存在、全部parent字节核验 |
| 全状态或根收益失败 | 原生精确恢复 | 保存negative states/value trace，不把root改善掩盖状态损失 |
| 全部质量门通过 | 私有terminal artifact | accepted-on-supplied-evidence；不自动部署、不修改生产指针 |
| 超时、kill、丢reply、校验失败 | 只观察原request | UNCONFIRMED；不重跑、不改key、不猜是否成功 |
| terminal已发布但delivery失败 | 同identity query/read | 复验持久artifact，不能再修改一次 |

候选episode的策略须固定。两个各自全状态≥KEEP的完整policy不能任意逐步混用。以后若支持链式编辑，需在current-parent全状态不减和CAS下递交，或每步从同一common-floor充分动作族选择；当前whole-policy证书不提供任意中途切换权。

## 不应该顺手扩大的范围

- 保留现有16MiB输入/输出、worker≤25CPU、60秒transport、内层15秒planner，以及2048 affine rows上限。超域拒绝，不能删研究约束来凑上限。本轮某些全16世界充分域系统有3247行，**不能直接塞入该planner**；其solver/证书接口需独立扩展与成本资格。
- 不把 supplied affine-row hashes 当语义推导正确。当前全状态gate独立重算给定图的value，但图/X的真实生成语义仍依赖producer闭包；root正在做discrete层checker，mass/bank浮点闭包还需另行资格。
- 不把这个cce6固定additive DAG profile推广成任意reset/NDU aggregator。一般单调递归聚合器需要明确新的typed数学/单位/舍入profile。
- 不把Laya六张量inspect、ACT独立无可达性证书和线性artifact patch组合后就称完整321M收益验收。Laya全模型、PRICE/ACT耦合、后端算术和经济目标仍需各自实际验证。
- 不发布/激活新的MCP服务来掩盖源码分支与部署差距。新源码可draft PR、CI和本地资格；真实服务接入另有现有发布/授权流程。

## 资格计划的最小集合

先测试跨阶段有实际意义的路径：proposal→接受、proposal→全状态损失回滚、指令/预算失败恢复、planner abstain、all-state=false在planner前拒绝、program/anchor/candidate身份串换拒绝、同request/UNKNOWN不重复调度。逐项复用既有kernel和owner测试fixtures，不重建整个Runtime来测一个纯子模块。

随后冻结一个真实原803图的完整协议。优先复用已经保存的native planner输入/提案证据；如原提案不在2048-row现域内，明确BLOCKED，不截行，不用mock充实际。任何新的planner调用和full-network/DP调用必须预注册并计入总成本；旧fresh128的20/128等回放不作为新增泛化样本。actual资格应同时展示完整私有final字节及根/全状态门，而非只报告optimizer或tanh次数。

此复合operation最先闭合的是 **Agent递交一次不可变数学program后，Runtime自动执行提案、成本检查、完整价值验收与失败恢复**。它仍不提供外部半空间语义认证、任意模型电路发现或非凸全局最优性。下一步可增加“消费已持久plan receipt”的无重复优化入口；该扩展必须绑定原terminal/report/request SHA和当前owner/policy，不能再次用一个不同key执行不明原计划。

## 本次源码证据

完整抓取的PR304源码在 `source_pr304/`，Git blob与完整SHA清单为 `source_pr304/SOURCE_PINS.json`。其 `server.rs` 中已有auth/effect-owner前置及工具描述；`rea_model_session.rs`、`weight_artifact.rs`、`weight_forward.rs` 与 `weight_guard.rs` 的边界如上。

固定native源码在 `/tmp/wsp-20a6-runtime/cube_source/crates/weight-program-native/src/`：`request.rs`、`full_network.rs`、`full_network_planner.rs`、`full_network_gate.rs`、`transaction.rs`。它们属于已资格的named manifest `4ba03981a7d65c50e2b2c0c4e04d7b52157a83e1e3a5be4dcb7bb9971aec6ecd`，本次cube扩展没有改变这些文件。owner源码在 `/tmp/wsp-20a6-runtime/owner_source/src/mcp/weight_program.rs`、`weight_program_worker.rs`、`weight_program_store.rs`；PR298的原CI已通过，本文没有重跑它。
