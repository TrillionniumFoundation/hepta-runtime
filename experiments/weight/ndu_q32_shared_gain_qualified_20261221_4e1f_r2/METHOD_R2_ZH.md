# 共享输入 Q32 gain：独立 90 秒工程资格准备

状态：PREPARED，尚未创建 R2 context、编译、evaluate 或后验校验。原 R1 预算失败永久保留。

## 唯一科学预算差异

原生阶段预算从 60,000 ms 改为 90,000 ms。原 256 案例及顺序、232 正常/24 trap、所有参数、oracle、workload wire、Core/HIA、模型调用 0、warmup 0、repetitions 1 均不改。memory 268435456 B、整个 context 3600000 ms、max_model_tokens 0、max_candidates 1 不改。

90 秒是 baseline/candidate 两个正常批次和 48 个隔离 trap 进程共享的 phase deadline，不是每进程各 90 秒。固定 runner 按剩余毫秒派生 native child 的 ceil 秒 CPU 硬限；这项派生值随 phase 预算改变，不能宣传 CPU 硬限数值不变。全流程 CPU 与模型 token 成本不足仍记 null，不把上限当实际成本。

原 R1 已用同一 native SHA 得到完整失败测量：正常 scalar 调用 464、trap child 启动 48、47 trap 和 1 budget stop。native child-wall 合 59.985701921 秒；原子进程墙钟与 native phase 的宿主开销不是同一采样口径。90 秒选择依据是此前总时长和最后剩余预算的明确耗尽，不承诺新事件一定通过，不在结果后再扩大。

## 为什么需要重新绑定和发射

安装源码明确 native metadata、build receipt、verification receipt 绑定 context。旧不可变 context 不允许改预算，旧 context-bound refs 也不能直接放入新 context。完整固定源码诊断在 `readonly_budget_diagnostic/BUDGET_SOURCE_REVIEW_ZH.md`。

新事件复用原已经保存的 Core reference，不再导入 candidate、生成案例或改源。在新 context 上依序一次 core verification、一次 emit、一次 encoding verification、一次 evaluate。encoding 自身会按原实现重发射；这些成本全部重新记账，不称零构建复用。

新 Core、object、native.so 的 SHA 必须逐项等于原 R1：Core `b4c77e150d1e96dfd39765bafcbba294fd36921d14fb499a3b48deaf46bd90b0`；object `37ebe952e1c6990984e537ecbc028af9f06fb4ba908367f1a82a33346520f9cc`；native `3c4185bae73e979ad5544f58f17aaa14ba1af8eb34265f785e142c8ba1cf4d8e`。全文件回读后运行一次纯字节身份门，任一不同立即止步，不 evaluate 新字节。

## 明确执行顺序

1. root 审阅并给独立 release；完整包连同 release 先保存 Library。
2. 当前 catalog/profile/installation 必须保持原身份。冻结 envelope 创建唯一 R2 context，完整读取其 manifest，并核预算/原 workload/objective/cost policy。该 context 不预留计算资源。
3. 用原 Core 获取新 context 的 verification → emit → encoding receipt。只有原正式回执产生的引用可填入后继 envelope，不构造或改写 receipt。
4. 回读 Core/object/native/build/context 完整字节，执行 `pre_evaluate_identity_gate.py` 一次。随后执行唯一 evaluate。
5. 原结果完整回收并验证 artifact SHA。如果 report 完整但 planned_workload 不完整，保留失败，不启动 postcheck。只有完整计划实际结束才以原 5195 B qualifier 和 2857 B owner 对原 256×4 保存结果作一次固定 oracle 校验。

任一失败停止。未知终态只对账同一原 job/key，不另 key 补跑。旧 R1 不修改，不续跑、不退款。无 production adoption。

## 后验与结果范围

后验 owner/qualifier 原字不变，CPU 10/11 秒、child alarm 20 秒、owner wait 22 秒、3 秒回收、256 MiB 地址空间、1 MiB 文件上限不变。新的 context/输出路径只是事件身份绑定。原 119 个解释器、标准库与共享对象文件已逐 SHA 只读核对，不能称为所有潜在懒导入闭包。

成功最多证明限定输入域、固定 256 案例的四路输出与冻结独立整数 oracle 一致。数学证明的首版有限域、稀疏输入只能外包、独立机器精化 unsupported 的边界不变。它不证明模型能力、端到端 NDU 收益、全 i64 gain 入口或速度优势。
