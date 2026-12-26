# P321 修改、ACT2 质量门和逆向恢复的同一事务

本增量在现有 owned HIA 生命周期内加入显式 `hepta.weight.native-owned-transaction.v3`，只持有 `patch` 和 `quality` 两个角色。它把已登记的 9,988 字节六张量 F32 adapter、两个 ACT2 B 参数、72 行固定缓存与三个候选来源连接成一个可审查的事务。源模型文件不被覆盖；成功候选和恢复结果保留为新的不可变 artifact。

## 权限与入口

管理员 manifest 使用 `hepta.weight.native-transaction-authority-manifest.v3`，在原 `schema/provider/profile` 之外，必须提供 `quality_contract` 和 `transaction_contract` 两份完整固定文件描述。原 quality contract 与全部原始缓存检查保持原合同。新增 profile 同时绑定两份合同摘要，两个角色的 service、slot、generation、完整 native artifact 和允许函数。

调用仍经过原 `weight_call` 的 `analyze`，无需增加宽泛调用权限：

```json
{
  "analysis_kind": "act2_b_cache_patch_transaction.v1",
  "expected_contract_sha256": "<administrator transaction contract>",
  "candidate_ref": {"key": "<registered stage_actual key>"}
}
```

wire 不接受路径、补丁字节、代码、质量布尔值、任意候选或恢复 owner。原请求 ID 由现有 transport 单独传入。独立 `probe` 与独立 quality 入口在此 schema 下被拒绝，避免绕过完整事务。旧三角色和 quality-only v2 行为保持。

## 事务与字节来源

控制器在同一排他 lifecycle 锁内先核对全部合同、三个候选、输入来源、两个角色的代数、patch image 与完整 canonical metadata，并预留最坏路径的 218 次调用预算。72 行 parent 质量通过后，才进行实际补丁。

| 顺序 | 实际工作 | 最多 owned 调用 |
| --- | --- | ---: |
| 1 | 原 parent 的完整 72 行评价 | 72 |
| 2 | 官方 P321 `patch_f32`，核对原像和支持 | 1 |
| 3 | 从第 2 步实际输出构造候选，再评价 72 行 | 72 |
| 4 | 质量拒绝后，inverse 消费第 2 步实际保留的 payload | 1 |
| 5 | 比较完整 9,988 字节原文件，再评价恢复的 72 行 | 72 |

补丁包明确绑定完整 2,379 字 payload；只有 payload 索引 64、65 可以改变。原 472 字节 header 保持逐字相同。native 返回的 readbuf/mutbuf 必须有完整大小、摘要、原 lease、generation、artifact、function、argument 与 termination metadata。质量门的请求身份还绑定这次真实输出的 artifact 与 native response 摘要。预登记 candidate 只作为完整字节比较对象，不替代这次实际返回的数据。

第 3 步通过时返回 `STAGED_ACCEPTED`，保留独立候选，不发布到生产。第 3 步拒绝且第 5 步通过时才返回 `ROLLED_BACK`。原 parent 不通过时返回 `BASELINE_REJECTED`，尚未执行补丁。质量门仍是固定 ACT2 输出与历史 v2 来源合同；PRICE32 指 PRICE 输入上的 ACT2 logits 保持，不表示 PRICE 预测头质量。

## 未知结果与恢复

在第一项 effect 之前持久保存 transaction intent。调用返回前后、质量拒绝前后、逆向返回前后、结果编码或完成记录写入时发生异常，均不重发该操作。若效果或恢复状态不完整，事务保持 `UNKNOWN`；同 key 返回原记录，新 key 也不能绕过。

已完成同 key 精确重放不新增调用，同 key 改内容被拒绝。一个 session 只容纳一个已准入事务；已完成后换 key 返回 `NOT_EVALUATED / TRANSACTION_SESSION_USED`。这些返回描述原事务的历史，不宣称当前生产模型状态。

冷重建进程只得到原 owner 的恢复描述，不能重新执行旧 lease。只读 `inspect` 附带 transaction completion/UNKNOWN 观察。原 cleanup 与未知 owned call 围栏保持；新控制器没有解除、替换或自动重试未知 owner 的权限。`decision` 在事务尚未完整恢复时可保留已经证实的 stage 拒绝结论；消费者仍必须检查 transaction `status`，不能把 stage 结论当作恢复完成。

## 验证范围

新增 synthetic 回归覆盖完整拒绝→inverse→复验、接受候选、最坏预算、原像/完整恢复字节、metadata 变化、实际输出损坏、8 个 native 调用边界、质量拒绝后崩溃、inverse 返回后持久化失败、最后 commit 失败、同 key 冲突、冷恢复与互斥。它们不是模型收益试验。

原 quality 与 cleanup 回归继续单独执行。真实 HIA 资格使用官方 P321 和 RN-even `act2_b2_rne` 源码，但 72 行缓存与六张量 adapter 为公开 synthetic fixture；科学来源准入被明确限定的 fixture 替代。该资格可验证实际机器码、官方 owned lease、原生输出、质量门和控制器组合，不能替代实际模型的 48 角色数据准入、完整 Rust MCP/socket 路由、holdout 收益或生产发布。

基底为 Runtime `d3d7256cd3f08a7e2aa73f8962e61255d0d30750`；本增量没有修改 Rust/Cargo。结果与源码摘要由相应资格记录绑定，历史失败保留。完整真实数据组合和部署资格仍按独立来源继续验收。
