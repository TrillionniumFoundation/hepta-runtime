# 原生 F64 first-legal-argmax：第一次资格在链接前拒绝

实际运行于 2026-12-18T09:06:59Z，worker 2.013758 秒，监督器 2.297074 秒。汇编一次、机器码生成一次；唯一导出清单门拒绝，link wrapper/native/Actor/optimizer/value-DP 全部零。未生成通过资格的共享库，没有模型质量、原生参数前向或完整 BP4 71,433 行通过结论。

原目标是六个有限 binary64 score words 加合法 mask 到 first-legal-argmax，保留最小合法 index 和正负零平局。72 个固定控制输入已在编译前冻结，包含 33,328 个正控制行和 63 个拒绝调用；本次没有执行这些 native 调用。完整 BP4 保存行尚待原件恢复，旧阶段的其他 q 不作替代。

失败原因为冻结编译器默认把 scalar-only 签名作为 scalar entrypoints，内部 finite_word_gt(u64,u64) 进入导出集合，而协议只允许唯一 borrowed-buffer export。保留拒绝门。准备中的 v2 会给内部比较 helper 增加不读写的 readbuf context 参数，使其与其他内部 helper 一样不成为公共 scalar 入口，数值比较体不变。v2 尚未完成冻结、没有第二次编译或 native 调用；后续累计计数必须包含本次 assembly1/emit1 的失败。

本目录保存实际冻结源码、协议、原 source envelope、输入清单和原失败回执。原科学数据、checkpoint 与 Actor 输入不在这次阶段中。52 文件编译闭包可由原 Git commit 与逐文件 SHA 恢复；COMPILER_RECOVERY_RECEIPT 记录本次只读恢复。

工作区中断使原 /tmp 目录不可用；已复制到持久工作区的 protocol、source envelope、RESULT 三项恢复后重新核对 SHA 一致。完整保留资料已保存为 Library 的 HeptaRuntime_F64_Argmax_Export_Refusal_20261218.zip，393,353 B，SHA 1ebf3bd67aa9d6eebb1ad79b5abb53ec2dc1bff186dc3b2cf3034dee53f1281d。Library id: libfile_fde3_f-3f0c93b890608191936df787f7c78996_8da960a3c0b48191a74898256d846263。
