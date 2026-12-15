# 真实 pre-COMPLETE 窗口：实际 READY 绑定包

## 本包状态

已把原始 metadata proposal、实际 activation 和根端完整 READY 读回绑定到冻结的执行源码。唯一剩余请求槽位是 `H_REQUEST_COMMIT_PENDING.json` 的 `args[-1]`：根端发布本包并明确给出 native GO 后，填入该次完整 40 位提交身份。当前没有 native GO，没有派发，没有远端探测或重新执行；ROG 与 Mac→ROG 链路的当前不可达状态仍需根端处理。

`ACTUAL_BINDING.json` 中的 `ROOT_REVIEWED_READY_AND_EFFECT_APPROVED` 是冻结 launcher 要求的待批准效应状态。此包仅提交确切可审阅字节，单凭该字符串、`EFFECT_ADMISSION.json` 或本次元数据组装不产生执行授权。READY 的语义审核已完成，native 效应仍等待根端独立 GO。

## 实际证据与回执

原 metadata 请求来自 runtime 提交 `0a1ff79d71e519104403ae04b2785c920450b823` 的 `examples/wsp_native_candidate_transaction/local_adapter_v2/post_fence_metadata_v1/ACTUAL_REQUEST.json`；原 activation 请求来自 `9f32ad2e97e9209f3b8dd96890dae4038c92bf10` 的 `examples/wsp_native_candidate_transaction/local_adapter_v2/metadata_activation_v1/ACTUAL_REQUEST.json`。两者完整文件 SHA、字节数、原 job 与源码 GO 身份逐项保存在 `BINDING_PROVENANCE.json`；文件 SHA 不冒称 H 服务的 request digest。

activation authority 的 completion receipt 采用提交 `6739845064fa5f7718ba3a45b039b1dc19ed22e9` 中根端 `ROOT_READBACK.json` 的完整 SHA（`00716bcc8b587dd9b424e6c33a765e3ad5fd852175b0c07e0fef70e8e09a803c`）。它证明实际三个文件已全量读回且 READY 通过检查。执行前的 `ACTIVATION_EXEC_INTENT.json` 只作为来源链，不能替代 completion receipt。

原 proposal 实际读取 22 个输入文件，共 1,236,788 字节；READY 注册 27 个角色。二者不同。额外角色是 retained numeric profile、adapter protocol、pipeline、registry 与 review，不把 27 写成“≤22”。tokenizer 的 typed NA 仅适用于已冻结的数值状态推理路径，不泛化到所有 Hepta 模型。该完整来源链信任原 WSP32 当前 H 执行者的既有科学计算，本包没有重新验证逐态 forward 或价值递推。

## 固定的一次执行

这是**一个**真实工程故障窗口，总计 **11 controller + 2 patch native 调用**。不是 13 个故障案例。源码、原 image、注册 goal、固定 law/world、完整 feature pipeline、owner 和资源上限均不改动。

正常路径先完成 Q26 的 9 次 controller 调用与 1 次 forward patch，在原 `Journal._publish_complete` 发布 COMPLETE 之前注入一次固定 OSError。随后 2 次 controller 调用和 1 次 inverse patch 恢复全部 196 个参数词及完整 canonical checkpoint。host 另用保留的原始 gzip 整体字节恢复文件，不重新压缩；参数逆程序与 whole-artifact 恢复分别取证，生产原文件从未被替换。

固定正常成本包括 7 次 checkpoint gzip 解压、14 次 canonical JSON 重建解析，共 21 次完整 checkpoint JSON 解析，4 次 checkpoint_facts，以及 59 个保留 ZIP 成员的字节认证。此未来真实资格不是 metadata-only；不解 NPZ 数组，不作模型 forward、DP、求解、训练或构建。原 28/8 host 与 48 native 资格不重跑。

只有精确返回 11/2、一次注入、ROLLED_BACK、全部词/canonical/原 gzip 恢复、COMPLETE 始终未发布且完整 ledger/transcript 持久保全，才满足本窗口通过条件。原生未返回或持久化不确定保持 INDETERMINATE；不猜测 inverse，不重试。看到 COMPLETE 后只读协调，不追加 inverse。

## 本次准备行为

`assemble_binding_metadata.py` 仅解析已取回的不可变 Git 文本，验证源码与实际证据 SHA/交叉引用，按冻结 materializer 的 JSON 规则组装请求；没有导入或执行原 runner、materializer、adapter、native 或模型。完整输入原文保留在本地独立目录，公开出处足以逐字恢复。其结果是 `BINDING_PREPARATION_RECEIPT.json`，不是科学执行收据。

原最早 metadata operator 历史仍为 UNKNOWN。已经成功的应用输出门禁仅在固定源码、稳定父目录和无外部删除的条件下排除原业务写；本包不声称 operator 已退休或系统全局静止。新请求仍需在执行时重新核固定门禁两文件与目录 identity。

## 根端最后一步

发布本包和明确 native GO 后，仅将请求 `args[-1]` 的 `__PUBLICATION_COMMIT__` 替换为此次 GO 的完整提交，使用冻结 materializer 的 `encode()` 规则生成新的实际请求文件并记录其 SHA：键排序、两个空格缩进、拒绝非有限数，并在 JSON 后追加一个换行字符。其他字节不变，stdin 保持 `EXECUTION_PACKET.json` 原文，唯一 key 不变。恢复链路后才考虑唯一派发；UNKNOWN 只协调同身份。

