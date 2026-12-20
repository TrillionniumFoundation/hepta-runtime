# 实际 ACT：缓存质量门与原生恢复

**该 Python-only consumer 已准备、测试，但没有执行 owner，调用数为 0。** 远端写入/启动通道受阻后，保留其协议和审阅记录，转为独立本地 HIA-gate consumer。本文描述其消费合同；它不构成已执行自动恢复的证据。科学输入均为已经曝光的原 Torch 四臂缓存。

## 已有证据与本次新增

[已有 4-call 事件](https://github.com/TrillionniumFoundation/hepta-runtime/tree/ef8b257314fb1fea91807264da6b711e8e7e20fa/experiments/weight/hia_act_cohort_actual_20261220_4e1f) 对 `direct_unprotected` 完成 patch、同请求 replay、restore、同请求 replay，验证真实参数输出、完整字节和幂等身份。该事件的恢复是既定调用顺序。

本事件使用已经测过的 `direct_protected` 候选，先认证缓存，再实际 patch 并核对候选产物字节，然后执行质量谓词。只有谓词返回拒绝，程序才形成 restore 请求。它在新独立 state 中复用原 owner、原 artifact store/journal 实现和原 HIA patch kernel；旧事件产物保持不动。

## 固定身份

| 对象 | SHA256 |
|---|---|
| consumer 源码 | `8767b7c627181daf9145bdb6a571992646a580ac22c4b44a5d903b926d61209d` |
| 已准备协议（未执行） | `5581c82459842f3f24a155bababb878f2d4fddf49c59f4de515081ab41523bbb` |
| 原 owner | `0657c7512c07bedbf641e0a7a72bd9435f5a6b412551fadfaaa9b5eec7b91c9e` |
| 原 12-call 资格 | `c31045225fcedf3fb562726b017155152d194bbd265ccdab92451bba81922ad1` |
| 原 kernel | `3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b` |
| 原 kernel profile | `c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56` |
| source，9988 字节 | `94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0` |
| protected，9988 字节 | `b8ed910f31b153e3de09efb87e095b368be866986718d392c349084aa737fef5` |

最多 2 次原 owner 调用，每次 20 秒，总软预算 90 秒。缓存或身份预验证失败时调用数为零。正向质量通过最多保留隔离 artifact，没有生产晋升能力。

原 helper `native_act_transaction.py` 的 SHA 为 `b9cdb95d6fd796723d499f076859b8f543e2587aca84c0f143168be4ced72f5f`。新 consumer 复用其解析和精确预算原语，没有改写其 direct-unprotected 常数。protected 独立生成 A 的 64 词和 B 的 2 词修改，并完整重建 adapter。

首次准备协议 `be480d37163a00468389d22f48e876433f4fcd8a3b68b4f3607d9aa1e9164482` 写了不存在的 helper basename。独立审阅在任何 staging/owner 执行前发现；仅将路径改为实际部署的 `native_act_transaction.py`，重算 dependency identity 和协议。原版本、原 builder 和修正收据保留，不冒称首个协议执行成功。consumer 源码未变。

## 质量谓词

认证链包括原 RESULT、DETAILS、FROZEN_INPUTS、capture、source binding、snapshot manifest、完整 candidate/config 与五个原执行源码。原 DETAIL SHA 为 `2291b2e6433187b1b7473c6ad4726db6aee768cc213942d6daabc8935a7d05dd`。

程序验证 72 行顺序和逐行隐藏量/logits 摘要，以及当前 source/candidate 与原测量对象的完整 SHA。同一原推理函数缓存的 recommendation 与 capture 的 `parent_correct` 标签用于重新计算 40 个 ACT 行的成本。32 个 PRICE 行标签不参与该计算。

成本使用有理数：

\[
\bar c=\frac{6N_{\mathrm{wrong\ accept}}+N_{\mathrm{escalate}}}{2N_{\mathrm{ACT}}}.
\]

严格条件同时要求：双方非空 ACT 行数相同；候选成本严格小于 noop；32 个 PRICE 输入上的 64 个原双 linear F32 ACT 输出词不变；双方原完整三层 `norm_report` 均通过原逐层和全局限额。代码不读取旧 `quality_admission: false` 来代替这一判断。

实际缓存双方均为 0 次接纳、40 次升级，成本精确为 `1/2`，保护漂移为 0 词。原 global relative L2 为 noop `0.00033133503415104575`、protected `0.00038658303714661274`，三层及全局门通过。因此拒绝原因由严格成本不等式失败产生。

这里认证和消费原完整范数结果，不重新调用范数函数。protected 存储因子绝对半径为 A `0.09862997606022736`、B `0.7212201143915761`、整体 `0.7279329128296365`，整体位型 `3fe74b39f6c9213d`。它与原模型 effective 层/全局相对预算是不同约束。

## 实际控制流与失败保留

patch 返回后，consumer 验证 artifact 的完整 9988 字节、真实返回 ID、66 条 HIA 记录、FFI=0、原 profile identity、精确预算及 native manifest identity。通过后才把这个候选与缓存绑定，计算并落盘 `GATE_DECISION.json`。

拒绝分支用真实返回 ID 和 gate 收据 SHA 生成 restore 请求，由原 owner 执行。恢复再次要求完整 source 字节、同一 HIA identity、相同精确预算及原 source 未改变。没有合法返回 ID 时不猜测；失败保留原请求与错误，不更换请求 ID 盲重试。通过分支只保留隔离 artifact。

9 项软件测试全部通过、零 skip。包括真实缓存成本/保护、真实 66 词预算、篡改缓存和错误候选预拒绝、成本公式与 PRICE 标签排除、相等成本拒绝、合成严格改善仅隔离保留、逐个 guard 拒绝、非法 recommendation/空 ACT 拒绝。合成正分支测试不是实际正收益实验。

## 证据范围

协议不是盲预注册：科学输入、原输出和成本相等结论在冻结前已曝光。没有新增 encoder、Torch 前向、optimizer、完整模型范数计算或独立样本。保护仅覆盖 PRICE 输入上的 ACT 输出，不能称为 PRICE 预测质量或 NDU 改善。

本事件的质量谓词在 Python 有理数层，原 HIA 负责参数修改和恢复。另行增加的 HIA 质量谓词属于另一独立事件。本事件没有解决模型能力提升、未曝光数据上的严格质量改善、自主最优权重规划，也没有把固定 H 的 ACT64 结论扩展为全三层联合编辑不可达。
