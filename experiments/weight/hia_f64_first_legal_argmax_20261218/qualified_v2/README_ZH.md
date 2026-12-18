# 原生 finite-F64 first-legal-argmax：完整保存行资格通过

本修订实际完成 233 次原生调用：161 个原 BP4 world batch、71,433 行保存分数，以及 72 个固定控制调用。全部返回预期状态，输入与边界 canary 保持不变。170 个成功调用的输出逐项等于冻结预期；63 个拒绝调用保持完整输出不变。9 个正控制 batch 共 33,328 行，覆盖正负零、次正规数、有限极值、平局、全部非空六位掩码与最大批次。

worker 用时 27.22239018790424 秒，监督器用时 27.70440940093249 秒，峰值 RSS 36,752 KiB。实际亲和性 CPU 1，CPU soft=hard=60 秒，AS=512 MiB，FSIZE=16 MiB，隔离 Python -I -S；原 job 1a288751a38-774e-4cff 的权威状态为 succeeded/exit0，输出 complete/durable，终态发布已确认。

## 已证明的范围

kernel 只用整数位运算比较有限 binary64 原词。正负零相等，平局保留最小合法 index；先验证整个批次的 mask 和全部六个分数，再写输出。非法动作中的非有限分数同样导致整批拒绝。HIA 源直接生成并链接 Linux x86_64 共享库，运行时没有用 Python 或 Rust 计算 kernel 的比较结果。Python 独立数值 max 只用于冻结控制与核对原保存动作。

实际 BP4 数据按原科学 manifest 08dfa55d7572556e87145fb3a93a826c857a2729eb6174f171f9b43a6f88c585 与完整 index 222ee7b69bc8b85405e2cc83799107bc816a109f7eb00e9cdf65ee0c601b4993 逐文件读取。所有 233 输入和 expected bytes 在第一次本次编译/调用前持久冻结。完整 BP4 动作 SHA 为 2fdea4188c14e79ffc9ed142061c34dc3d75a4005c1b008c03ec64982c9801f0。私有 raw score wires 与原 checkpoint 不发布；本目录保留完整来源清单及其 SHA。

## 导出修正与失败历史

第一次本地 attempt1 已在 commit 45108eac9cc1a7eced75da6166d42578abc8466c 保存。该次 assembly1/emit1 后因内部 scalar helper 自动导出，唯一 borrowed-export 门拒绝；link/native 均为零。当前仅给内部比较 helper 增加不读写的 readbuf context，并在调用时传入 g。比较体和 72 个控制完全保持；不修改编译器、不放宽导出门。当前 EMISSION_RECEIPT 证实唯一导出为 hia_f64_first_legal_argmax_v1。

累计历史为 assembly2、emit2、实际 link build1、native233；另有一次 ld --version 查询。Actor、optimizer、value DP、权重写入、新 world 和统计槽均为零。阶段一拆分计划未产生 native 调用；desktop 恢复后按明确 amendment 合并到本次完整 233 序列，没有重复任何先前通过的 kernel 验证。

## 复核与使用

kernel/f64_first_legal_argmax.so.base64 保存实际已测试 ELF 的完整编码：解码后 26,152 B，SHA d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24。HIA source SHA e6d1dc89a4c44a7de72c5019ed5315d56a53ef6f614033961b5355460d899923；52 文件 compiler closure 与 implementation SHA 保持原冻结身份。

运行 verify_retained_results.py 只核对保留原件、源 pins、kernel SHA、233 条 receipt 及累计计数，不再次调用 kernel。完整 INPUTS_FROZEN 和 CALL_RESULTS 已从同 inode/version 的原件分段回收，分别验证 SHA 46d208cbde8d09d09f9f4405455a19de7b171bbe3945db5e2f0c2d880ad79a1d 与 791720069db84794bbd48d7e5079b0f93828b27e0386b42cca5a98405bfa940c；中途一次 SSH255 仅重取同版本剩余传输，不重跑科学任务。

这项资格证明保存 score→action 的原生实现。参数→hidden→score 的原生前向、First-Passage/Reset、NDU 价值、生产 consumer 接入和模型质量采用仍需独立资格。当前没有模型采用结论。
