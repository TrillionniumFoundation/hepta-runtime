# BP4 单点修复的原生闭包资格验证

唯一作业 `1a28834ea70-774e-4ad5` 实际通过，exit 0、输出完整持久、未超时。已有 HIA ELF 未重编译。161 世界、71433 状态、322 条 law 图、155240 条存储边；322 次原生调用全部返回 0，与独立原 JSON stack oracle 逐位一致，输入与 canary 不变。两条 law 分别闭包后取并集，共 1387 个保护状态。

π* 仅将 iid_45/local23 从 READ2 改为 WAIT1，其他动作字不变。完整 BP4 策略 SHA 为 `2fdea4188c14e79ffc9ed142061c34dc3d75a4005c1b008c03ec64982c9801f0`；π* SHA 为 `63b13d6f1d823560011194862fd22baaf0c7faf5b8ed8120d4fcafafa76101ad`。

worker 23.207 秒、supervisor 23.448 秒、RSS 34800 KiB；实测 affinity[0]、CPU 限额60秒、AS限额512MiB。Actor、solver、价值DP、编译和模型写入均为0。该结果仅证明调用方给定策略的正概率支持，不证明参数到Actor绑定、新候选质量或完整原生浮点优化器。

独立 Fraction 图预检的161个世界并集 bitmap 与本次全部一致。冻结 protected NPZ 的1387行按 hidden49字节、合法mask、固定终端score字分组，1387唯一key、0冲突；这只是必要性检查，不能推出一般Q147可行性。

完整文件均已通过SHA校验；SSH255只影响同版本分段取回，科学作业未重启。global23824的派生核对在 OVERRIDE_INDEX_REVIEW.json 中。alias第一次只读分析发生报告序列化错误，保留空结果及历史，仅改UTF8写出后重做分组，未新增模型或优化调用。

NUMERICAL_PROTECTION_REVIEW.md 给出合法tie、F32舍入、old/new FP64误差、内向F32盒和连续最优性范围。运行 `python3 verify_retained_results.py` 只作离线证据核验。发布包不含checkpoint、图、完整策略或输入NPZ。
