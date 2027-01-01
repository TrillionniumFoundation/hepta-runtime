# Pocket scorer3 原生因子事务接线

这是一套最小可调用源码，保持已通过的 v9 单页核原字，不重新训练或搜索候选。入口为 `source/qualify_saved_roundtrip.py::prepare_and_qualify_case`，显式接收原 LeasedBackend、真实 retained page/transition leases、root 验证的独立准入、两份已保存候选及原 parent 快照。固定调用顺序 DIRECT_RIDGE、BP_FIXED_BRIER，每份独立新 owner/database；两份都从同一 child 开始。

成功完整范围：两候选共4参数页+6原生状态转移，2次原 norm_report；无新 forward、行情、标签、holdout、初始化构造器或优化器。完整 9988B 容器从 native A 输出封装，逆向恢复至同一原 child。新 owner 明确区分 A 与原 parent-effective 三层锚，不通过旧身份门的临时改写。第一轮强制 always restore；旧 owner 的拒绝状态是工程无采用政策，不是新质量比较结果。

代码尚未 parse/import/compile/执行；这不是执行资格。16份原依赖保持原字，完整 source-freeze 绑定新/旧源。真实输入派生清单、native artifact/lease、source-only import closure、实际环境和外层监督尚由 root 补齐并独立审查。不能从源存在推出 installed v9 已可执行，不能重放旧 UNKNOWN。根独占未来实际 dispatch 和 branch refs。

原预算由未修改的原 PyTorch F32 effective-weight/norm 方法执行，轻量接收器只装真实快照，不是假造零矩阵；它不替代原 nested F.linear/index_add 消费者，不能提升为新 checkpoint 的 calibration、NDU 或生产资格。完整范围、计账与失败边界见 PROOF_ZH.md / PROTOCOL.json。
