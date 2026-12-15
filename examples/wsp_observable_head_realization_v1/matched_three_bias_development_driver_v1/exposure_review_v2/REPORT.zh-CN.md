# 原验证曝光集合的来源闭合（只读源码与元数据）

旧 prepare_inputs.py 只从原 train.rows 提取 TRAIN_PUBLICS，并明确不保留原 validation 行。与此同时，run_head_edit.main 确实使用原 validation.rows 作候选选择。因此“64个TRAIN public +旧IID/OOD history”不是已证明的完整曝光集合。

本次从固定 private-ci 提交 5669aa… 的原训练和confirmation归档索引定位出：

- fit53原训练64个、原validation16个 public.json 的逐件bytes/SHA；
- 同一原训练归档五个fit全部320 train +80 validation public成员；
- 原confirmation归档400个public成员，其中fit53有80个；
- 已保存的36个TRAIN_PUBLICS/history/followup/registry容器身份。

这些是既有文件身份，不是800个独立新世界，也尚未实际恢复/解析其public值或去重。完整路径/hash/原分块locator保留在 ORIGINAL_PUBLIC_MEMBER_IDENTITIES.json。归档内容保持私有；本包不拷贝标签、轨迹、权重或public具体数值。

原 joint_data.cohort 会在构造public之间消耗latent轨迹随机数。新薄public生成器沿用旧seed并不保证原public字节可重现，所以不能补跑历史世界来替代缺失记录。正确准备路径是从原归档提取这些原public字节，逐SHA核对，再按原 schedule_signature（仅去 id、packets、packet_sha256）计算完整历史物理签名集合。

后续在任何新entropy之前，必须完整保留来源、行数、签名集合hash、重复数和未解决来源；A/B4/最终PG3及所有生成/评价门先冻结。若仍有本研究已曝光来源缺失，不能声称“真正未曝光”。可明确登记有限已知历史范围，但必须在抽种子前，不能根据结果缩小排重范围。该新holdout只能是同固定生成器域/固定两law内的未曝光public场景，不等于未知物理law。

当前只读原索引/源码；0 public值扫描、0原档解压、0新世界、0seed、0训练、0forward、0DP。
