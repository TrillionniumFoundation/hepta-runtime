# WSP 原生域接线片段：Rust 宿主适配与 HIA 判定分开

状态：源码提案，未注册、未编译、未测试、未部署。6个Rust文件只实现类型/owner准入与恢复决策、原runtime job的只读真实性接线，以及严格受门控的既有native/jobs调用缝；没有实现新的模型服务、评估器或生产adopt。

## 可以审查的新增代码

| 文件 | 已写出的行为 | 不应声称的能力 |
|---|---|---|
| owner_contract.rs | 明确私有Snapshot与公开DomainRequest；十进制u64不经JSON浮点；generation/epoch/revocation/pipeline/profile/whole artifact一致；pending原key只观察，禁止replacement；accept后host异常的恢复决策表 | 该纯函数不取得文件锁、不保证fsync、不证明passed事实；不是可自行造证的store |
| native_receipt_adapter.rs | 只接受现有NativeTerminalOutput；核原ProcessStart完整request digest、终态/exit、完整stdout、严格JSON字段、原字节SHA与64位返回；没有passed布尔字段；只读原job，无launch路径 | 原始证据的科学真实性仍须固定resolver核全ledger/实际Actor/风险/192证书，不由摘要SHA自行证明 |
| runtime_entry.rs | 新效果只经现有native::execute_or_observe_with_entry；原共享effect-owner fence必须required；global+model非clone guard移入原transport owner；未决通过observe_request | 这个seam没有真实ModelStore实现。不能用测试stub启用，不能说model generation的并发/掉电保证已实证 |
| mod.rs | 可应用的disabled-default handler明确返回不可用与0native | source上架不启用profile；不是生产WSP注册完成 |
| 两个外置tests.rs | 22个准入/恢复+8个原始收据解码单元测试源 | 未执行；没有用mock宣称全owner闭环 |

真正的 HIA 判定源另已封存 runtime manifest da13988d996eaf104d85fafb58bc68d6bdf7e143，协议214db76bd9443fa92df354c5eea9ecdef1d35c6f929ca8836d4743a127bda985。它实现1024/2048B域门、完整controller state、24身份、固定NDU多风险整数界与generation/revocation。该新image还没有build或52资格结果。Rust自身不是HIA。

## 对实际main的最小合入位置

只读main f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9；不要将研究分支不等同的hia_provider覆盖到main。

1. 在隔离dev工作树将6.rs复制到 `src/mcp/wsp_domain_owner/`，在 `src/mcp/mod.rs` 加单行pub(crate)模块。无需Cargo依赖变更。
2. 对 `src/mcp/server.rs` 的OctofsServer tool_router应用附带disabled handler片段，用现有owner_binding.resolve取得credential scope；公开请求只能提供profile/key/opaque manifest/expected handle/观测超时，没有host、argv、路径、风险数值或passed。
3. 先用disabled handler做真实crate编译和30测试。不要把预期通过当实际通过，不要启用任何新effect。
4. 真正开启前必须接入下面的三个**尚缺实现**：ModelStore持久writer fence、固定EvidenceResolver、单次domain gate runner。当前仓库既有Core HIA catalog不能代替它们。本片段没有假造可调用的enabled endpoint。
5. 只有真实store/owner恢复资格与新HIA资格都被operator安装合同绑定后，才能构造QualifiedRoute。生产模型/CNS/cache采用仍是独立任务；本研究profile不能自动影响服务。

精确主线接口：`src/native.rs` blobdcb0c9af1dd1a8959d1d68cd8485792c28bdf0db；`src/native_observation.rs`2851c4327d37128b9a02475ea9de3b2cdaed67c4；`runtime/jobs.rs`e95517d52f6ff0ca822184c889c4d2088d740571；`effect_owner_fence.rs`1eafd5b8813095cb0e4ae5ebc448cf8357c42a6d。新的Rust代码保持这些接口，不再造SSH/queue/router。

## 需要落地的store合同，不能由纯函数或字段标记代替

- registry按operator-private稳定目录、model identifier派生，不接受客户端文件路径；所有writer和handle消费者必须同一锁/epoch。仅invalidate/unregister发现索引不构成writer fence。
- 锁内核旧packet完整SHA与handle的generation/epoch/revocation、pipeline/profile/artifact，原模型不得被另一入口绕过。
- 在native前create-only保存原request/key/event/before-state及逆编辑计划，并flush+fsync文件/目录；再发布pending记录。同key改payload冲突；新key遇pending不能另起效果。
- entry callback在原SSH spawn前再次核已持久intent与锁身份；独立transport owner持有guard至原transport child reap。此时科学job可能仍活着，因此pending记录还必须阻止其他writer，不能把guard释放当科学完成。
- 原job端到端输出/ledger及whole artifact回验后，才原子替换新packet+registry。每次句柄使用重查epoch/ revocation。多文件发布需有一项原子authority记录与可恢复的不可变日志，不能只用前后stat相等作CAS。
- 接到UNKNOWN/连接错误或ACCEPT_LOCAL后host写失败：保留pending。只观察原job，不补跑native。经认证可重建原输出才修复元数据；重新publish前撤销/隔离旧handle。inverse intent一旦存在，未知时也只能观察原inverse。
- inverse完成后验证196词、全canonical、原gzip字节与SHA，再给父内容分配fresh generation并增epoch/revocation。只恢复数值而未核原gzip不够。
- 任意无法认证、部分写、counter耗尽或旧owner无法停用，保持隔离。这里没有声称能在任意掉电/主机丢盘后自动回滚；ROOT刚发现的AXIS1正常链之外异常路径仍需真实恢复资格。

## EvidenceResolver的最小固定角色

参数身份：parent/candidate gzip、canonical与physical196、允许support、forward/inverse、feature-pipeline与F64实际profile。pipeline包括encoder、tokenizer或typednumericNA、preprocessor、projection、width。

行为身份：原complete实际Actor/actual actions、固定world+law数据、原权威H结果和所有分片SHA/计数；不能用retainedH当完整forward，不能把原reference一处动作分叉抹去。

目标身份：既定四组root primary、先16root混合的lower5%CVaR及ES0、当前候选独立native192的raw uint64回执、向外有理区间、exact-zero证明和fee/terminal atom解释。tuple同时包含goal在候选结果之前冻结的原件；不同候选的证书不能复用。解析完成后才产出24项event binding和Q32 outward bounds，不从passed字段生成权威。

科学scope：有限已曝光fixed-law研究；不是unknown真实law、fresh泛化、pocket4 ModernBERT ACT实盘收益，也不是全局权重最优。

## 资格与验收

当前30个Rust测试仅决策表/解码。真实注册准备需遵守AGENTS，在既有ssh dev上核Rust1.95.0/nextest0.9.137和确切crate，然后使用既有locked deps。不得本地Rust编译或制造stub来声称owner闭环。

建议第一门（尚未执行）：`cargo +1.95.0 fmt --all -- --check`，`cargo +1.95.0 check --locked --all-targets --all-features`，`cargo +1.95.0 nextest run --locked --all-targets --all-features --test-threads 1 --retries 0 --no-fail-fast -E 'test(mcp::wsp_domain_owner)'`。crate为binary，不使用不存在的--lib。还需仓库规定的clippy/两feature组合/发布门，本文不声称完成。

启用前真实owner必要资格：两个并发同model writer只有一个跨入effect门；重复原key仅观察；stalegeneration/revocation拒绝；每个intent/publish/inverse持久化边界受控失败恢复；accept返回但状态未落盘；inverseUNKNOWN不重播；全196/canonical/gzip恢复；cancel/reap的原句柄身份闭合。只用小公开fixture，不增加模型训练/评估。完成合同冻结后才给独立执行GO。

## 最终源级恢复收紧

恢复决策表的 PublishVerifiedFreshParent 还必须保留原始调用已认证终态、原 native 返回及状态完整、重建状态已持久且仍受模型写入 fence 保护。即使 inverse 摘要和最终字节看似齐全，原调用未定或重建 fence 未证也继续隔离。两个新增纯源码单元用例覆盖这两个拒绝分支。本包共30个测试函数，实际执行仍为0。

HIA v2 的 INSPECT 是绑定完24角色之后的事务打开动作，不具备自主规划；旧 controller 的早期回滚 seq8/9 本版桥不接收，不能把这两种拒绝解释为错误恢复通过。真实interval encoder尚需先检查有符号范围和精确向外舍入，不能以合成wire.event的modulo打包替代。
