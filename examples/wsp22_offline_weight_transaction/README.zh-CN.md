# 离线参数事务：HIA 写入、实际价值验收与自动 inverse

本模块把之前分别验证过的步骤连成一个实际运行的离线控制流程：**HIA 写入候选参数 → 原始完整网络前向 → 已知有限图的全状态价值验收 → 失败时自动调用 HIA inverse，并从恢复后的 buffer 重构返回模型。**

全部案例在执行前冻结，只复用已暴露的 IID/0、OOD/0 共 1,004 个状态。这里检验流程的行为，不提供新的 holdout 效能估计，也不改变 Kaggle 五臂实验、候选参数或生产模型。

## 1. 三个预声明案例均按预期结束

| 案例 | HIA 实际写入 | 价值/验证结果 | 控制器返回 |
|---|---:|---|---|
| 原 direct ridge | 147 words | 两个 world、两种 law 合计 28 个状态×law 对的完整价值下降，且 exact norm cap 未通过 | 自动 HIA inverse，返回原 A |
| 预封存 positive-margin QP | 98 words | 2×2 组评价全部状态价值不降，实际范数和完整身份通过 | 保留隔离候选 artifact |
| 显式 validator exception 控制 | 98 words | 写入成功后按协议抛出验证异常 | 自动 HIA inverse，返回原 A |

第三个案例是**人为声明的流程故障控制**，不是一次自然模型质量失败；它没有执行新的质量评分。第一个案例则是真实固定候选同时触发范数与价值拒绝，不能把自动恢复归因于仅质量失败。原结果的 `rolled_back_quality_rejection` 是当时的状态名称；其准确解释是整体验收拒绝，两个失败原因都在原始结果内。

第一个案例在 IID/0 的 independent root value 仍增加约 `.220485`，但有 3 个状态下降；OOD/0 independent root 下降约 `.110353`，9 个状态下降。单看一个 root 的正收益不足以通过本次预定的全状态约束。两个 law 的负状态数相加为 28，不能写成 28 个互不重复的状态。

positive-margin 候选在 IID/0 learned/independent root 的增量为 `.2478874281 / .2555097609`，OOD/0 均为 0，复现旧发展样本的结果。它仍然只对当前两个已暴露 world 通过；Kaggle 新场景的回退结果由另一个实验独立报告。

## 2. 自动恢复实际核对了什么

执行共调用原生内核 **5 次**：三个正向写入、两个失败路径的 inverse。两个失败路径都满足：

- 返回的完整 196-word head、共 1,568 bytes，与原 A 相同。
- 返回模型由原生恢复后的 buffer 重构；其完整 canonical JSON 与原 A 相同。
- 原始完整压缩 checkpoint 文件始终未改变。
- 被拒绝的候选保留为带拒绝状态的私有审计 artifact，不作为返回的可接受模型。

原 A canonical hash 为 `a8ee86a325ff01069177f33b3c7f617d5d2fa7135336779d99a261e43a1a3ea2`；其原始非 canonical JSON 的 hash 是另一项身份，不能混用。

完整结果见 [RESULTS.json](RESULTS.json)，执行前的案例及要求见 [PROTOCOL_FROZEN.json](PROTOCOL_FROZEN.json)，源码封存见 [SOURCE_SEALED.json](SOURCE_SEALED.json)。本轮总 CPU 约 4.55 秒、wall 约 4.56 秒，未训练或选择新候选。

## 3. 价值验收与实现边界

候选先由固定稀疏程序产生独立预期值，再由 HIA 写入；控制器从**原生输出**重建完整模型并序列化重载。验收使用原始 `NumpyPolicy.predict`，包括表示、tanh、head、sigmoid、合法动作 mask 和 argmax。随后用原冻结两种 law 的 row-normalized exact rational DAG，计算候选相对 A 的每个状态完整价值，不使用近似误差容限掩盖下降。

这只是两个**已知** law 的精确评价门，不能代替未知 law 的覆盖保证。全状态价值 gate、范数/schema/支持与 hash 绑定、模型前向和文件操作都在宿主 Python；HIA 负责记录验证、参数写入和 inverse。调用了原仓库已有的已资格化 HIA primitive，没有将宿主计算伪称为原生数值实现。

本控制器只保证其正常执行期间的质量拒绝和声明的验证异常路径。它不是 crash-atomic journal，未测试或承诺进程被杀、断电或持久化 I/O 故障后的自动恢复；inverse 本身若失败会抛错并要求隔离，而非宣称恢复成功。现有 Rust artifact/journal 仍是独立的生命周期实现。

**没有 live pointer、production adoption 或生产 rollback。** `accepted_isolated_artifact` 表示本实验范围内保留一个隔离候选，不能解释为新场景或线上使用已经批准。

## 4. 重放

需要先按 [wsp18 原生 patch](../wsp18_native_word_patch/README.md) 重建已资格化 image，并按 [wsp19 历史来源说明](../wsp19_checkpoint_research/neuron/fresh_law_audit/README.zh-CN.md) 准备原始 audit 目录、两个旧 world 和固定候选程序。源文件、checkpoint 与 image 的 hash 都会检查。

```sh
python run_transaction.py \
  --audit-root /absolute/path/to/neuron_math_audit \
  --private-out /absolute/path/to/new_private_transaction_dir \
  --report /absolute/path/to/new_transaction_report.json
```

私有输出必须是仓库之外的新目录；报告也必须为新路径。公共交付只含代码、协议、hash 与统计，完整模型、正反向参数 buffer 和候选内容不在公共目录中。
