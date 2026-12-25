# 复用 P321 的完整六张量世代桥：执行前设计

状态：只读源审和接口设计，0 新 native、Torch、模型、样本或优化。等待 Pocket 的完整 matched 候选与原质量回执冻结。既有 29 合成 +4 实际副本资格不重跑，旧副本置零补丁不当作能力候选。

## 已核实的可复用接口

固定来源为 Hepta `efc25976cddc127aca6ec763aea404a723adc7e1/examples/hia_f32_patch`。`patch_f32(readbuf,mutbuf)->u32` 接收 P321、记录数、字数和升序 `(index,old_bits,new_bits)`。全部 payload 有限、所有索引/前像/新值通过后才写；正常拒绝不改变 payload。真实 Pocket adapter 共2379 F32字、9988字节，落在1..4096字域内。最大补丁49164字节、payload16384字节均小于64KiB；不需要提高本任务 buffer cap。

原资格绑定 compiler `4c1b7b8775acbbf4d68b36a42a313bb3a362e7a3` 的324个Python源。与本任务62649实际逐SHA对照：313相同，`hia_agent_service.py`不同，`hia_owned_leases.py`等10件缺失。62649没有`owned_slot_leases`，不能把已有旧lease资格称为新owned接口资格。原资格成功后删除temporary原store，留下SQLite快照和ELF；快照是取证材料，不可复制后冒用原owner。

新接合应复用4c版本`OwnedSlotLeases`的正式接口：

| API | 必须保留的语义 |
| --- | --- |
| `service.owned_slot_leases(owner,binding)` | 管理员选定的完整不可变会话；owner名字本身不是认证 |
| `acquire(key,slot,expected_generation,expected_artifact)` | lease及owner记录同一原SQLite事务；键不能换内容 |
| `invoke(acquire_key,key,function,arguments)` | 原intent先提交；complete回读，不重执行；pending拒绝且不释放 |
| `lookup` / `observe` | 原身份只读；missing不是已释放或已关闭 |
| `release` / `close_existing` | pending挡住释放；只经原owner正式收口，不能用legacy invoke/release绕过 |

可用新独立最小4c闭包，逐字复用313共同源并补齐11个差异/缺件；不改共享62649或线上安装。新代码owner的admission、实际新候选patch及必要逆验证须另冻结，不能把原33调用回执当新owner授权。当前尚未恢复/运行这套新闭包。

## 具体缺口：正常 prevalidation 不等于整组安装事务

Pocket已有`restore_prevalidation_v1`先检查全组并clone源，能防晚坏值、alias及转dtype非有限。第二个`copy_`若抛异常，第一个目标已改变，仍然是部分写入。`no_grad`、锁住写循环或事后逆拷贝都不能保证另一异常下的原子恢复。

接合必须不把current模块传入恢复函数。P321只写独立payload；新模型factory只加载到新独立实例/worker。全部六张量copy、设备同步、有限/形状/每字检查和质量门完成前，这个实例不出现在可读HEAD。copy2失败只丢弃候选实例；current六张量自始没有被写。这称为候选失败丢弃，而不是已经发布后的rollback。

发布后的失败另走原owner fence和完整已验证父世代恢复，generation/epoch单调增加。恢复的是冻结的实际Pocket父快照与执行profile，不能混称E6、预算anchor或别的原模型。

## 新域的四份类型化合同

1. **Snapshot**：完整safetensors SHA/长度；原header SHA与原字不变；payload SHA；精确六键、F32、shape、连续不重叠offset及每tensor原字SHA。父current=94a8…与预算参考52adec…分别标名，candidate另有自己的SHA。未知key、重复JSON key、重叠/缺口、别名、非有限或改变header必须拒绝。
2. **PatchPlan**：父和候选完整Snapshot、原代码image/source/catalog、允许tensor/坐标支持、按原数据offset排序的全部实际差异、完整P321 SHA、前/逆请求身份和完整模型/图/执行profile。原生输出重接原header后必须逐字等于冻结candidate，未编辑词逐字等于parent。反向只能作用于完全匹配candidate SHA的新私有副本。
3. **LoadProfile**：精确factory/AST/模块源、base权重、dtype、设备、原unmerged算子、Torch/BLAS线程和精度配置。六个目标storage互不重叠且不与current可写storage重叠。加载intent先落盘；每copy记录未知/完成区间；CUDA同步及全词回读通过后才给完整load receipt。任何中途失败不调用质量或发布。
4. **QualityContract**：冻结的matched候选选择/目标、预算参考、保护集、原head no-op及候选的真实ROCm验收、完整代码和数据scope。原72开发门不能升级为fresh、完整encoder或生产证据。未知成本/coverage和失败预算不当通过；P321正确性不代替质量。原Q147/root-lottery/Q48数值门不适用于这个F32模块域。

旧`maxaffine_generation_v1/manifest_contract.py`硬绑定33维F64向量与两种有限scope，不能把F32词填进去或扩旧allowlist来伪装复用。可复用它与`generation_recovery_v1`的完整manifest/单SQLite HEAD/epoch/fence思想及已审I/O辅助函数；F32需要独立合同adapter和明确源身份。不能称旧Q48模块已直接支持此新域。

## 对 Agent 的最小接口

`prepare_patch(expected_current,plan)`用新owned代码调用生成完整候选artifact，只写新路径。`load_candidate(stage_id)`由固定loader在未发布worker构造全组；请求不能接收任意可执行callback或current对象。`validate_candidate(stage_id,quality_contract)`只消费该候选及其已绑定实际验收证据。`publish(expected_current,stage_id)`在所有闭包重新核验后，只提交一个SQLite HEAD指向完整manifest。冷重放返回原结果，unknown不新建key绕过。

读者从HEAD取得generation/epoch/manifest和该generation独立worker句柄，完整前向固定一次。缓存worker不是第二个发布指针。候选半成品永不交付；已fence世代的执行ticket在结果交付前重新检查，裸对象引用本身不是执行权限。外部订单/服务dispatch不在此资格内。

`abort_candidate`只处理未发布对象；原owned调用UNKNOWN仍保留原资源归属，不能靠删除候选来谎称lease释放。`recover_published`需要已绑定真实失败触发、完整批准父快照和原owner CAS，恢复的是新generation的旧完整内容，不在current对象上倒序copy。

## 待候选冻结后的有限资格

先绑定真实current/candidate完整六tensor字及scope，不读新样本或重跑既有29+4。新原生调用仅覆盖本次完整candidate正向、原生实际输出的逆向以及必要的本域旧前像拒绝；确切次数、是否需要新的formal workload、来源与预算在dispatch前冻结。

加载故障矩阵必须包含copy2失败、加载后字错/alias、质量拒绝、发布前换文件、commit后丢回复、并发旧HEAD和已发布后fence恢复。成功或失败均核current完整六tensor不被未发布实例污染。真实Torch/ROCm执行仅在Pocket原环境预检和单次授权预算内进行；无需额外模型forward的安装检查不冒充质量结果。源/INTENT先Library，全部未知保留，不动训练/交易进程。
