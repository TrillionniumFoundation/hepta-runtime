# Pocket SDK v4 十次实际事务独审

独审通过。固定 DIRECT_RIDGE 与 BP_FIXED_BRIER 各完成 2 次参数 page 和 3 次状态 transition，共 10 次目标原生调用、2 次原始 parent-effective 范数检查。每份 A 均为 1×768 F32、3072B，实际修改 768 个词。两份分别从固定 CHILD 出发，负决策后恢复 A 原字和完整 9988B 适配器；两份新的真实租约均释放。

DIRECT 的原 scorer.3 relative L2 为 0.004999998201629451，全局为 0.00033338523548754245；BP 为 0.004999890526722475 和 0.0003333845065322522。原层上限 0.005、全局上限 0.0025 未放宽，三层均使用原 parent-effective F32 全矩阵及原 norm_report。上述是原运行时浮点范数结果，不是独立实数全域证书或 native 范数实现。每份的 CPU 私有 A tensor 保持指针并恢复，但 HIA page 调用的对象是隔离借用字节快照及持久化产物；没有对生产模型实时指针打补丁。

每份五次返回序列为 [0,1,5,0,6]，stage 保持 active parent；结束 head 为 ready/generation0/epoch2，无 reservation。质量拒绝的原因是预先固定的 ALWAYS_RESTORE 策略，不能解释为测得质量下降。预算通过也不能据此推得收益提高。

原结果268142B/SHA558d7b80b45a7e145909885fdd9f3b22783fd17d56234a5f6170552c3287fc41，外层1360B/SHA64c06ce1ae5c2227933378121c7275d6f27ef0558fc407100d1a7bc0cafde6f5。本次独审只读这两份私有原字并核48项保存元数据/嵌套返回身份，未新取服务 artifact 实体、SQL 或 journal，没有重新执行 page、norm、forward 或训练。实际原函数对完整字节和恢复的比较由原成功记录及源码控制流支撑；本包不冒称独立重算。

worker5.423693197s、outer5.795351795s均为重叠 fsync 前前缀。Root另确认原 H exit0/complete/durable/terminal，无超时。此前成功资格4次加本阶段10次等于14次，只指这些成功阶段；不抹去历史 failed/UNKNOWN 的耗时与可能调用。生产、模型前向、训练、新候选、WATCH及NDU评价均为0。完整私有原结果和能力标识不发布，此包只有聚合、源消费检查与身份摘要。
