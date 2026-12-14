# 离线原生候选事务控制器：源码准备版

本目录实现一个 HIA 状态机及最小 Python 接线层。目标是把一次已指定的权重编辑约束为 inspect → plan → edit → verify → accept_local / rollback，并让每一步携带同一个父本、候选、目标、数据和证据身份。

**当前仅完成源码和静态推导。没有编译本控制器，没有执行其状态转换、原生补丁、toy、模型、优化器或训练。** 已有组件的历史资格不自动成为新控制器资格。后续构建和实测须先由根代理固定完整请求、源码及预算；本目录没有默认运行入口，也没有后台任务。

## 已有能力与这次增量

WSP22 已实际完成 Python 主控下的 HIA 参数写入、完整 NumpyPolicy 前向、有限图精确价值验收和原生逆向恢复。新控制器不把这些既有结果重新命名为新实验。新增部分是把阶段顺序、固定三门、序列号及 17 项身份绑定的比较写入 HIA，并为 fit53 容器增加完整原始文件保全和独立整文件回读恢复。

| 层 | 实现 | 本目录中的职责 |
| --- | --- | --- |
| 阶段、顺序、绑定比较 | 新 HIA 源，尚未构建 | 三个门固定顺序；全部通过才能接受；失败后进入恢复或隔离 |
| binary64 196 词编辑与逆向 | 已有 WSP18 HIA image | 完整校验记录后写入；逆向比较期望旧词；本轮未调用 |
| fit53 schema、canonical JSON、gzip | Python | 读原文件、构造物理头视图、从实际原生输出重建完整 canonical 模型 |
| 整文件保存与恢复 | Python 文件 IO | 保留原 artifact 全部字节；恢复时复制原字节并核整文件 SHA 和逐字一致 |
| 完整模型 forward、有限图价值/费用/校准 | 注册宿主 verifier | 实际结果或被验证的既有完整执行证据；无默认 PASS |
| safetensors artifact patch/restore、单 F32 linear | 现有 Rust runtime | 不冒称 HIA；其 dtype 合同不接受 fit53 的 F64 JSON/gzip |
| LDLT、margin、Bellman row、Q32 | 现有 HIA 数值组件 | 分别拥有自己的有限数值合同，不代替完整目标验证 |

精确源码和 Git 身份列在 `COMPONENT_INVENTORY.json`。runtime Rust 阅读固定于 afa46b43a4c305079911666f87dbf8f8729a525f；研究基线固定于 8df42761de8904b6261dde4774263268606f9bd1。不同 Git 身份分别记录。

## 固定状态与三门

状态包括 INSPECTED、PLANNED、EDIT_PENDING、STAGED、VERIFYING、VERIFIED、ACCEPTED_LOCAL、ROLLBACK_REQUIRED、ROLLING_BACK、ROLLED_BACK、QUARANTINED 和 CANCELLED。三门固定为：

1. **ARTIFACT_READBACK**：实际原生参数视图、完整候选和父本读回、许可支持集、逆向程序。
2. **COMPLETE_FORWARD**：同一模型、world/law/state 顺序和运行 profile 的完整前向执行证据。单 tensor linear 不能替代。
3. **FROZEN_OBJECTIVE**：事前注册验收目标要求的完整范围。对于既有 fit53 有限图合同，可包括所有指定 state/law 的精确非退化、固定预算和结构要求。根节点一个数值变好不足以通过。

每门保留 UNVERIFIED、PASS、FAIL 或 ERROR。未收到证据、证据格式错误、执行未知或只有摘要相等，都不会变成 PASS。失败门与此前通过门在回滚后保留；回滚本身失败另记，不能把原科学失败覆盖掉。

`accept_local` 仅返回隔离候选的本地句柄。它不更改训练任务、Runtime registry、交易系统或生产采用指针。`plan` 接受一个冻结的既有参数程序，不搜索权重，也不宣称最优。

## 三种身份与两种恢复

每个父本和候选分别绑定：

- 原始完整 artifact 字节的 SHA256；
- 规范化完整模型 JSON 的 SHA256；
- 原生 196 个 binary64 物理头词的 SHA256。

gzip 头部、时间信息和压缩布局可能不同。因此 196 个词恢复、canonical 模型恢复以及整 gzip 文件恢复是三个不同结论。

失败流程先使用 WSP18 逆向程序，从实际候选 payload 恢复全部 1568 字节，并从该输出重建完整 canonical 父本；随后宿主从 `parent_original.bin` 读出保存的**原 artifact 字节**，写入独立 `returned_parent.bin`，fsync 后整文件读回。只有原生词、canonical 和整 artifact 三层均匹配父本，HIA 才收到恢复成功事件。不会依赖重新 gzip 的结果等于原文件。原候选和失败证据保留，生产源始终不被写入。

若原生调用未返回有效输出、候选状态未知或恢复失败，保留隔离状态；不能仅凭“准备回滚”的事件报告已经恢复。

## 证据所有权边界

HIA 比较 256-bit 摘要的四个 u64 词；它不计算 SHA256，不验证数字签名，也不判断一个报告的科学结论是否真实。Python 接线要求显式 `EvidenceOwner`，且没有默认科学 verifier。它必须核完整 backing manifest、权威执行回执、注册 verifier 源和目标、world/law/profile 身份，再返回精确绑定的判断。

直接实例化一个会撒谎的 Python owner 或自行伪造一份合法 state，能够破坏外部前提。此 API 没有宣称防御恶意调用者的权限隔离。条件定理要求受控、单一所有者的真实状态链和可信 verifier；后续接入 Rust 持久 journal/CAS 时仍须审查权限与崩溃恢复。单独 HIA 状态机不会自动获得这些能力。

当前文件存储是 task-owned、create-only、完整读回的有限宿主实现。文件写入错误保留部分现场；没有宣称多文件 crash atomic。状态链尚未做持久 CAS，旧 state 的克隆重放必须由外层所有者阻止。

## API

先使用 `Snapshot.read` 检查父本和已保留候选容器，再使用 `fit53_adapter.plan` 从精确旧/新词构造 forward 和 inverse。许可支持文档、目标合同、law/world 数据 manifest、schema、verifier 和 owner context 必须在 `inspect` 前冻结；候选身份在 `plan` 时固定，后续不可更改。

在已固定且核验构建绑定的独立执行中，调用顺序是：

```python
tx = OfflineTransaction(
    kernel=controller_image, patch_backend=qualified_wsp18,
    evidence_owner=registered_owner, parent=parent,
    context=frozen_context, read_parent=readonly_parent_loader,
    artifact_store=new_task_owned_store,
)
tx.inspect()
tx.plan(fixed_plan)
tx.edit()
tx.verify(complete_retained_evidence_by_gate)
if tx.status["phase"] == Phase.VERIFIED:
    isolated_candidate = tx.accept_local()
```

这段仅说明 API，没有在准备阶段运行。`verify` 的 FAIL/ERROR 自动走逆向和完整 artifact 恢复。外部 owner 或证据解析异常也走同一路径；没有实际编辑输出时直接隔离。Native transition 失败保留转录和宿主隔离，不猜测是否完成。

## 尚需根审决定的下一步

源码准备不等于实测通过。可用已有 Q26 限定有限 world 通过证据和同家族失败 readout 验证实际事务接线；必须核原 artifact/canonical/payload、原 profile、原注册目标和完整证据，不把旧平台报告挪到新平台。四臂 v3 当前运输未知，不得用其计划字段填入科学结果。

接线细节和剩余缺口见 `REAL_EVIDENCE_WIRING.md`；HIA 逐项 ABI 与条件证明见 `MATH_AND_ABI.md`。没有运行新训练、模型、LP、候选搜索或新的 toy；没有关闭一般 NDU、自主发现电路、全 HIA 推理或全局最优规划的剩余缺口。
