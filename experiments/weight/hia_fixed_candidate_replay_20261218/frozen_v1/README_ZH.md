# 固定 D/T 候选的有界 HIA 策略重放

本目录在首次执行前冻结。实验复用已经独立验证的完整 BP4 保存分数与精确稳定性证书，只对未决行执行已经资格验证的 HIA head 和 first-legal-argmax。直接编辑 D 有 323 行未决，2048-step 训练 T 有 5,970 行未决，按每批最多 2,048 行合计四批、八次 native 调用。所有批次及完整输入绑定在第一次 native 调用前保存。

稳定行仍采用原 BP4 动作，未决行使用真正 native 返回的动作，再按原世界索引散回完整 71,433 状态策略，与已保存的各候选原 Actor 动作逐项比较。这不重新运行 Actor、价值 DP、优化器、点积整数 oracle 或稳定性 margin 计算，也没有重编译 HIA。完整策略由已有证明与 6,293 行实际 native 执行共同产生，不能描述为 71,433 行全部重新 native 执行。

原 BP4 checkpoint、各候选完整 checkpoint、H/body、固定 B/terminal、mask、世界索引、来源 manifest、原资格结果和精确 screen 结果均绑定完整 SHA。原始私有 H、Q 分数数组和 checkpoint 不在本公共增量中。`source/*.bin.base64` 和 `kernels/*.so.base64` 是相应固定文件的 Base64 表示；解码后需核对 `PROTOCOL_FROZEN.json` 中的大小和 SHA，原执行封套未读取这些公共转换文件。

执行预算是 child CPU 60 秒、parent CPU 10 秒、总墙钟 90 秒、外层 105 秒、512 MiB；单核固定 CPU 0。首次启动采用独一 idempotency key 和 create-only 目录。任何失败、超时或未知状态均保留原身份，禁止另换 key 自动重跑。

本次仅验证固定候选策略的 native 组合等价性。D 的原规划门始终为 false；本目录不会产生模型质量准入、线上 incumbent 修改、生产 v9 合同变更，或原 OpenBLAS 与 HIA 的逐分数字相等主张。

`ROOT_ACCEPTANCE.json` 保存根代理对本精确封套的执行准入；两份独立静态实现审阅在 `peer_review/`。冻结时实际执行计数均为零，后续终态以另附完整原始回执为准。
