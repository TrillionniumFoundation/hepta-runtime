# HIA 原生 NDU 选择与 Q147 持久参数事务（工程修订 2）

## 已完成的工程增量

本批在 HeptaRuntime main `4e0225bf4d426743ee800189d326e4d68fed0a59` 的能力审计基础上，复用 PR558 `afe5365a0f21b9175c641c9ca5d23ce53da6a53d` 的不可变参数 owner 和 HIA 字级补丁，新增多项全局研究 NDU 选择核与证据绑定回调。没有重造 Runtime 已有的 safetensors patch/restore、linear_forward 或模型 session 工具。

实际编译器是 Hepta `62649f3b05e84ef1309837de52958ca6df8fb923`。所有编译器输入由同 commit 的现有 Git 对象恢复、逐文件校验；HIA 直接生成 x86-64 原生对象，再由系统 linker 生成共享库。owner 回路通过该版本正式 `hia_agent_worker` 的 describe/context/candidate/verify/emit/evaluate/adopt 接口完成代码资格与代码槽采用。此处采用的是隔离研究代码槽，不是生产模型 promotion。

### 原生 NDU 算术

每个评估律独立输入父模型、候选模型的均值、混合损失 CVaR95、期望调用数区间，以及显式冻结的非负有理数价格、预算和证据身份。选择核支持 1–128 个冻结候选。

研究目标为 `J = mean − gamma × pooled_loss_CVaR95 − call_price × expected_calls − edit_cost`。每个候选先满足均值、风险、调用和编辑成本硬预算，再要求保守收益严格超过 epsilon，最后在合格候选中选保守收益下界最大者；并列沿用冻结顺序。无人合格时返回父模型。

返回“最大下界”只比较已提供的有限候选，不能证明整个神经网络参数空间的全局最优；逐律合格也不等于跨所有未知环境的最优。

### 实际非零参数回路

输入是历史开发研究已产生的 `target_012`，完整 readout 为 196 个 binary64 字；只修改 Q 输出 rows 0–2 的 144 个权重以及 biases 192、193、194，共 147 字。Belief 的 49 字保持位级一致。父模型和候选的完整 JSON 也检查了其余字段不变。

旧开发集含 177 个世界、76,984 个状态。回调重新检查原始协议、数据集、评价源码、精确统计和模型哈希，使用原始混合分布 CVaR，未平均各世界 CVaR。合同价格与新的研究协议一致：gamma=1/4、call_price=1/100、edit_cost=0；零编辑成本是研究假设，生产计算价格仍未知。均值不得下降，pooled-CVaR 和期望调用数不得增加，两种评估律都须通过。

主 owner 的实际过程是：E6 → target_012，非零候选通过；再提交 target_012 → E6 的真实逆候选，由相同历史统计判为退化；owner 使用同一代码租约执行逆补丁，完全恢复 target_012。主 owner 参数代际为 0→1→2→3。第二 owner 独立完成同一既有正向候选，仅用于跨库绑定反例与合法完成控制。没有生成新的科学候选，没有新增世界、模型前向或梯度更新。

## 实际资格结果

| 项目 | 结果 |
|---|---:|
| 独立原生选择核调用 | 57 |
| 独立 Fraction 下界核对的候选行 | 2,062 |
| 畸形输入在任何写入前拒绝 | 33 |
| 正式 HIA Worker 工具调用 | 36 |
| owner 真实原生调用 | 10（4 次参数补丁、6 次 NDU） |
| 完成操作冷重放 | 4 |
| 冷重放新增 native / 证据服务读 / quality 回调 | 0 / 0 / 0 |
| SQLite 完整性检查 | 通过 |
| 两个已绑定 owner 未完成操作数 | 0 / 0 |

target_012 对 E6 的原生保守数值收益下界分别为 learned `+0.007398312678560615`、independent `+0.007342007244005799`。反向候选两律拒绝位图均为 30，即均值预算、风险预算、调用预算与正收益条件同时失败。

这些下界只包围有限开发统计的数值转换和运算误差，不是总体置信区间，也不是新确认结果。模型质量的新世界确认及同信息训练比较由独立研究线承担。

冷重放通过重新打开 SQLite、检查 `PRAGMA integrity_check`、读取完成请求与回执验证；把原生和证据后端设为不可用，确认不调用这些后端。它依然合法读取持久日志，并不意味着无需任何 I/O。

## 数值安全性

输入区间以 Q32.32 外向转换：下界向下、上界向上。令量化后的差为 `dm = candidate_mean_lower − parent_mean_upper`、`dr = candidate_risk_upper − parent_risk_lower`、`dc = candidate_calls_upper − parent_calls_lower`。原生整数计算为：

```
score = dm - ceil(gamma_num * dr / gamma_den)
           - ceil(call_num * dc / call_den) - edit_cost_upper
```

非负价格保持区间单调性；有符号除法的向上舍入使负风险差也不会被多奖励。该 score / 2^32 不大于真实区间最差收益。硬预算采用相同保守差，epsilon 向上舍入，因此原生通过蕴含原始数值合同通过。反向不成立：极小正收益可能因量化被拒绝，资格明确测试这种保守弃权。

单项输入绝对值不超过 2^40 个 Q 单位，差不超过 2^41，系数分子不超过 65535、分母至少 1；乘积小于 2^57，总分绝对值小于 2^59，处于 signed i64 范围。整个 header 与所有候选行先验证，再写输出；畸形末行不会留下前面候选的部分输出。

修订 2 把重复候选身份检查推进原生 raw-wire 边界：相邻、非相邻、128 个候选中最后一行重复哈希都在写出之前拒绝。校验对每行最多比较 127 个先前身份，所有比较均在输出阶段之前；Python reference 独立维护已见集合。旧 54 例的返回码与完整输出逐字节不变。

数值核验证身份字节和必需标记，但不凭空认证 Agent 提交的哈希、成本或统计覆盖。可信回调负责核验冻结材料与 owner 的当前完整 head，调用原生代码租约，再验证完整输入和输出捕获。未知价格、缺失绑定或缺失要求的 coverage 不被当作成功。

## 权限和当前边界

- 现有 owner 串行化同一个 SQLite 参数库的完整 head、请求键、代际、epoch 和保留工件。完成请求可重放；未知结果保留 reservation，不伪造释放。
- 新参数数据库在初始化前以 SQLite 独占事务生成并持久保存独立 owner ID；完整 head 和冻结 NDU binding 都包含该身份。两个真实数据库故意共享 namespace、父/候选、代码租约时，错误复用另一库 binding 在任何 native/工件服务读之前被拒绝。各库使用自己合法 binding 后正常完成；重启后身份不变、完成键不可跨库重放。已初始化的旧库不能事后补绑新身份，namespace 不能重新绑定。复制整个数据库仍属于显式迁移与 fencing：不能把复制保留的同一逻辑身份当作两个可并发实体的授权。
- controller 和可信证据解释仍是 Python；编辑与 NDU 核是真实 HIA native。未宣称整个 controller 已由 HIA 自托管。
- generic SnapshotOwner 是内部组件；调用者必须执行本批 147 字 domain 检查，不能把任意 WordPatch 调用宣称为 Q 域授权。
- 未修改生产权重、真实云 ledger、锁、任务状态或服务。当前 Runtime main 未合入旧 PR 的 `completed_absence.py`；新 `hepta-effect-ownerctl` 的离线 v4/v11 effect owner 协议不等于旧 Colab 队列 owner fencing。真实云占用完成仍需原 owner 的可验证排他终止记录，不能从本地资格或日志缺失推断。
- 历史 raw 权重、精确统计、数据库、worker 请求与编译器副本均不在发布 allowlist 中。

## 复现

提供固定 commit 的 Hepta checkout（或逐文件匹配附带 manifest 的源目录），不需要完整重建 Runtime。独立算术资格没有私有研究数据依赖：

```sh
python3 -B ndu_budget/qualify_ndu_budget.py \
  --compiler /path/to/Hepta-at-62649 \
  --compiler-identity COMPILER_62649_IDENTITY.json \
  --output /isolated/new-native-qualification
```

实际 owner 资格需要已有授权本地 QP archive 和数学线恢复的模型材料；脚本只读取这些路径，发布包不携带它们：

```sh
python3 -B owner/qualify_ndu_owner.py \
  --compiler /path/to/Hepta-at-62649 \
  --compiler-identity COMPILER_62649_OWNER_IDENTITY.json \
  --math-root /authorized/local/math-materials \
  --archive /authorized/local/qp_originals \
  --output /isolated/new-owner-qualification
```

第一次 owner 尝试在导入当前 upstream Session 时发现缺少同 commit 的 transport 支持文件，尚未执行任何 native 或参数修改；已保留失败记录，并补齐精确 Git 对象后使用新目录完成资格，没有覆盖失败尝试。
