# 原A的CB85实际捕获与输出同一性

已用固定原Actor在32个已曝光世界重新执行15,066次predict/represent，并捕获每次真实返回的85维表示，共1,280,610个F64词、10,244,880B。原738,234个H49词、90,396个六通道分数词、30,132个Belief概率/logit词以及15,066个动作逐项一致；32个mass/bank摘要与33次网络完整性检查通过。

一次原科学运行耗时1.919804498秒，CPU1.439965947秒；owner2.061376856秒并回收子进程，峰值RSS91,732KiB。读入132个原件角色、33,402,204B。没有运行候选分支、投影、rank、DP、占用求解、训练或新世界生成。

这关闭了“只有H49而没有实际x85”的输入缺口。新x85是当前固定profile下原Actor的新真实捕获，不冒称过去未保存的x85逐字同一；可核对的旧H、输出与摘要均按原证据校验。public43+mass33+bank9的完整输入随后用于独立Belief分支，不能拿只有public43的近似输入声称同一模型重放。

[完整原结果](https://github.com/TrillionniumFoundation/heptatrader/tree/4782fd6c81d5e3a0e0d3e21b4d6c5abddd43094f/research/wsp_live_audit_20261213_5177/belief_cb85_original_capture_actual_v1)。
[全部75个原件ZIP与保全记录](https://github.com/TrillionniumFoundation/heptatrader/tree/a74662d06034206135f53a6bfc5a773a8dbfdc59/research/wsp_live_audit_20261213_5177/belief_cb85_original_archive_v1)：ZIP2,000,101B，SHA1814be63c2ecd4dc54c0b8dd1a1c94257ae6a151028448c41d03c5d06cfdf83d，75成员逻辑10,373,220B。根端完整读取并在Git上传后再次按base64取回全ZIP，字节数/SHA一致。保全是字节操作，不算第二次科学实验。
