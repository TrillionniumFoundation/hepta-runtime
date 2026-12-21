# 已保存真实价值拒绝与 typed owner 原字恢复：源准备

## 本次实现与执行边界

本目录提供一个实际 Rust 保存证据消费者、单个 retained owner 事务、完整拟议 owner/adapter/server 源，以及相对于 runtime `bf6114fabeaa41f2aadf0911abb9b433fd610c2b` 的差异。它们没有应用到活动 `src`，没有编译、测试、注册、调用 MCP 或 HIA。原真实 24 图、原 46686、Actor、DP、候选量化和训练均没有重跑。

原 24 图已由 root 唯一执行成功，并完成全部原件保全。该结果证明原单轮存储候选 `fcfcab250494f24bdbf63d086aa6b8246ac35e13f4978cfb432eb033feb29348` 在三个固定已曝光世界的六个共同 law 根上严格劣于 R3；它不是新 e6 候选的结果，也不是候选自有 law 的结果。本次只把这一已完成的负结论接入既有恢复事务。

## 现有源码接缝

活动 `weight_artifact_f64_gzip.rs` 已有 `operate`、`validate_owned`、`restore_owned`、`read_artifact` 和 `retained`。原实现拥有完整 gzip/F64 投影、non-Q 与 B49 保护、精确 step 预算、native intent/returned、不可变发布、owner/kernel/implementation 检查和固定 inverse key。其 `AcceptanceGate` 只支持 HeadIdentity 与旧 13452 保存策略同一性，不能直接把真实 24 图损失当作验收依据。

此前 source-only 原46686扩展 `0663223ca357517b67bb16e555f9dfb84a711b31` 已把已完成的结构拒绝表示为 `Ok(gate_accepted=false)`，并沿原 inverse 路径恢复。本次在这个尚未应用的完整拟议源上增加 `SavedRawMassRootLoss`。新消费者的完整负结果同样是 `Ok` 加 false；缺失、冲突或 UNKNOWN 是 `Err`。原 owner 将这两类分别记入 gate，然后都进入同一固定 inverse。

新增 `weight_gzip_f64_value_transaction` 的完整拟议 route 和 adapter，使外部 Agent 可以一次提交该研究事务，而不必在两个独立请求之间承担恢复衔接。外层只调用一次原 `retained`；内部先 `operate`，再 `validate_owned`，最后逐字验证恢复 gzip。没有第二套参数编辑、预算、native 调用或 artifact 发布实现。

## 保存证据入口：固定结果，不接收 pass 布尔值

`weight_saved_rawmass_value_gate.rs` 只消费这一已经完成的 producer。21 个角色的长度和 SHA 固定在 `weight_saved_rawmass_value_pins.json`，一起进入新 owner implementation 摘要。调用者只提供这些角色的绝对位置和完整 contract SHA，不能提供 `passed`、`allow_loss`、模型质量、native 来源资格或替代 kernel。

21 件完整原字合计 1,824,145 B。单件至多 2 MiB，总证据至多 4 MiB，contract 至多 128 KiB。每条路径必须符合现有 absolute-normal-path 与 operator roots 规则。读取后核完整长度/SHA，重复 JSON 键由现有 parser 拒绝；返回前再次逐字读取全部 21 件和 contract。科学计算次数为零。

这些角色包括完整私有 actual ZIP、完整 archive 字节复核、worker/roots/calls/graphs/source/profile、完整外层终态/launch/completion/mirror、原 protocol/request/root admission/root byte review，以及原单轮的 46686 exact、candidate binding、parameter domain、worker 和 Q147 lifted 原字。

本消费者核完整 ZIP 的已冻结长度/SHA，但不新增 ZIP 解压器、不重新读取 ZIP 内全部 214 payload。原 ZIP 的全部成员验证已经完成且对应复核原件也固定。这里明确依赖已审实现中的固定原件承诺；不能把它说成新的 ZIP 成员验证或来源签名。面对可替换二进制的同 UID 写者，checksum 不是身份认证。

## 模型、owner 与代际的绑定

`OwnedSubject` 只能从原 owner 已验证的 `Manifest` 构造：先经过 `read_artifact`、完整 gzip 投影、native 回执和 non-Q/B49 保护核验，再把 owner、implementation、kernel identity、patch request id/digest、完整 source/target gzip 与 196 字 head、non-Q commitment、problem/protocol 及代际交给 consumer。

contract 中的 expected owner 与这个结构逐字段相等。source 必须是原 R3 全模型 `90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff`，target 必须是原 fcfc 模型。原精确问题必须是 `f5bc58a5959ea82b20a766c6ed68a58dd047f029dec7a9feb65ee863a8799cef`。完整目标 head 原字 SHA 另核，原 R1 lifted Q147 原字必须等于目标 head 前 147 字。

原生 forward 的 source generation 为 0、direction 为 0；发布后的候选 artifact generation 为 1。这两个量不能混称。逆向操作使用 source generation 1、direction 1，产生 generation 2 的恢复 artifact；其完整 gzip 必须逐字等于最初保留的 R3 gzip。该新 artifact 的代际并没有回退，恢复的是模型字节。原失败候选和全部失败证据保留。

新 owner 摘要闭包有 12 件：原八件、此前原46686 consumer、本次 value consumer、固定 pins JSON 和 transaction 模块。任何一个变化都会改变 owner identity。历史八源 owner 的 artifact 仍须原 binary/owner 恢复；本版不能接管旧 artifact。将来 qualification 必须使用新隔离 state，不能把旧 owner 通过结果迁移成本版资格。

## 六个损失界如何驱动拒绝

consumer 核原 worker 与实际外层 exit0、完整 completion、167 件原 inventory、固定 root byte-review、原 archive 与 24 个实际调用记录的互相链接。每个图的 case、law、R3/R1 arm、lower/upper 顺序都固定；核原实际返回 0、全 workspace/reference 同字、readonly/canary、MXCSR/x87 恢复、每行通过、原 native 四个资格 flags 仍为 0。所有 12,968 行及 6,676 边计数完整。

根结果必须恰为三个原世界×两个共同 law，各依赖同一次实际运行的四个图，root 都是 0，网格为 2^-45。`r3_lower_minus_r1_upper_grid` 必须是规范的正 u64 整数字符串。因而每个保存的结论具有方向：

`V_R1(root) - V_R3(root) <= -p * 2^-45 < 0`。

这足够拒绝该固定候选。consumer 没有新的“质量通过”分支：完整证据返回 `value_rejection=true`、`gate_accepted=false`；完整结构结果同时保留旧 23 个、新 4 个失败索引，R4/outer box 通过状态也原样保留。结构失败不被价值字段覆盖，价值拒绝也不被结构摘要替代。

原完整 raw-mass 核对 source/whole-DAG/NDU/production 的四个 flags 全为 0，本消费者不会把摘要匹配转换成这些原生资格。它只说明指定已保存策略与共同 law 的原件已被消费，不能声明新平台 Actor 前向、候选自有 law、全部 177 世界或生产收益资格。

## 单个研究事务与失败路径

请求包含总体 request id、原 typed PatchParams 和 value contract。forward 子键固定为 `SHA256("gzip-f64-real24-transaction:forward:" + request_id)`，validation 子键使用同前缀和 `value-validation`。inverse 仍由原 `validate_owned` 根据原 validation request digest 导出，未新建第二种 inverse 规则。完整外层 request 在开始时写入原 journal，重用 id 但改变参数会被原记录一致性检查拒绝。

```mermaid
flowchart TD
    A["固定请求与新 owner"] --> B["原 forward intent / return"]
    B --> C["fcfc 不可变 artifact"]
    B --> U["native 终态 UNKNOWN"]
    C --> D["原 validation.started"]
    D --> E["完整保存证据：六根严格亏损"]
    D --> F["证据冲突或完成状态 UNKNOWN"]
    E --> G["原固定 inverse key"]
    F --> G
    G --> H["R3 全 gzip 同字恢复 artifact"]
    G --> U
    H --> I["保留候选、gate 与完整 outcome"]
    U --> J["同 key 只读对账；禁止重放未知 native"]
```

forward 完成而 validation 尚未开始时中断：同总体请求重新进入原 `operate`，读取旧完成结果，native 次数为 0，然后继续唯一 validation。validation.started 已写但 gate 缺失时：原 UNKNOWN 分支拒绝并走 inverse，不重新消费科学结果。gate 已落而 inverse 未完成时：沿原稳定 inverse key 对账。native intent 没有 return 时：原 kernel replay barrier 拒绝新调用。恢复完成而最终外层 outcome 尚未落盘时：重新读取原 artifact/validation 终态和完整恢复字节，写同一稳定 outcome。

外层 outcome 不包含本次调用的时间或 native 调用数；这些易变字段位于响应外层，避免成功对账时改写历史终态。失败状态可为 `KNOWN_STRICT_COMMON_LAW_ROOT_LOSS` 或 `UNKNOWN_OR_INVALID_SAVED_EVIDENCE`，后者不会冒充科学上重新证明了亏损。

## 资源与后继资格

这次只有源码和原件字节复制，0 build、tests、MCP、native、model 或 DP。将来单个完整研究事务的调用上限为 1 forward HIA patch + 1 inverse HIA patch，0 raw-mass value target/reference、0 24 图重跑、0 原46686重跑、0 Actor/DP/训练。现有 owner 的 retained/fence/store quota/300s 响应截止语义保持；这不是本版已获准的执行封套。

先静审完整源与实际 21 角色 schema，再冻结新 Rust build、operator profile、新隔离 state、实际 expected owner 和两 native 调用资格。应覆盖完整已保存负证据、错误全模型/head/owner/generation、缺件/字节变动、UNKNOWN gate、已完成结果对账、forward/inverse intent 未知和完整原字恢复；任何 UNKNOWN 不自动重复 native。

`UNBOUND_VALUE_CONTRACT_TEMPLATE.json` 刻意保留不能通过验证的 owner/patch 值，不是可执行请求。patch protocol 应先独立冻结，之后绑定 gate contract，最后冻结外层请求，避免 contract SHA 与 patch digest 相互引用形成循环。活动路由保持原状；没有发布或修改生产 pointer。
