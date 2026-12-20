# WSP 当前研究入口：2026-12-20

本索引汇总4e1f本轮实际执行。解析模型、真实Laya检查点和公开Qwen属于不同证据线，模型、数据、数值精度和质量指标分别记录。

| 对象 | 实际完成 | 当前结论 |
|---|---|---|
| Pocket4 ACT头 | 30臂直接/梯度/置乱/随机、原图核验、条件恢复 | 固定表示与原预算下没有任务收益，不可达界解释同层加步无效 |
| Pocket4 PRICE头 | 24臂、4000梯度、原未合并图和全部保护门 | raw head均1/32；旧train-only校准9/32=先验9/32另留，无新能力收益 |
| Fit53 Q147 | 单次量化稳健LP、同点原Actor、49世界两law全状态价值 | vs576为560正/40624等/0负，6个根值改善；已曝光设计，泛化待验证 |
| Qwen p50c | Colab原重建和独立散射、BF16字节核验、两次谱分析 | 130188变化词精确重建，投影结构一致；质量和完整GPT搜索未复现 |
| HIA gzip/F64 owner | 真实编辑、绑定检验、拒绝与恢复 | 2次native补丁、4次owner；正式MCP仍在测试资格推进 |
| BP4/B49质量恢复 | 2288保存比较触发真实MCP/HIA逆补丁 | 5修正/86退化的质量拒绝保持；事务成功不代替质量改善 |

## 可达根收益

![939b相对576的固定环境根值变化](Hepta_Q147_939b_Value_Improvement_20261220.svg)

图从保存的49份精确价值汇总生成，没有新增Actor、DP或训练。3个世界两law根值均改善，其余46世界精确相同。原有理分数、全部49行和图源随目录保留。两law是配对条件，不能作98个独立样本；相对parent仍有128个状态×law负例，完整报告照录。

## 固定来源

- [PRICE24臂与raw/calibrated口径](https://github.com/TrillionniumFoundation/hepta-runtime/tree/9a3baed8f4b01ca1360e674d97a388a9ab676ea9/experiments/weight/laya_price_readout_20261220_4e1f/phase_a_r7)
- [939b路径保护、构造、失败与同点成功](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/df8bd02040d168edf127dfd1f97efbe75fe0773c/qualification/wsp_fresh5_q147_reachable_target_20261220_4e1f_r1)
- [公开Qwen字节复现](https://github.com/TrillionniumFoundation/hepta-runtime/tree/caadcdc05c7a70b5fea9fe8534f47d2c5c3f4d74/research/public_wsp_qwen_byte_reproduction_20261220_r2)
- [公开差分的谱分析](../public_wsp_qwen_byte_reproduction_20261220_r2/posthoc_spectrum/REPORT_ZH.md)
- [R3 gzip/F64 owner事务](https://github.com/TrillionniumFoundation/hepta-runtime/tree/be3e32f0db4f30dc1288b6ed3f80e9153b109f22/research/wsp_typed_gzip_f64_owner_20261220)
- [B49质量退化触发恢复](https://github.com/TrillionniumFoundation/hepta-runtime/commit/557e3739fd3b4c3d2b62391dcf309e76f9d7043f)

## 接下来的实质工作

固定939b后验证连续θ混合规律并预先定义新的未见评价。实际Laya先资格原scorer1→GELU→scorer3，再评估上游可达性。工程继续正式MCP stdio资格，以及规划、求解、模型计算和价值检验的HIA迁移。公共方法仍需实际质量复现；完整成本对照计入Agent搜索、激活捕获、失败尝试、验证与数据等待。

每项有限执行保留成功、失败和未执行阶段。不把求解器成功、CE下降、字节恢复或文档生成视作全部原目标完成。
