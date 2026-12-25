# Closed59 组合证明 v1：加载身份读取失败

唯一子进程已结束，退出码 1。Z3 4.15.4 的绑定在初始化末尾删除模块全局 `_lib`；本轮错误地读取 `z3core._lib._name`，在任何 solver check 前抛出 AttributeError。这里不是待证明命题的 SAT 或 UNKNOWN 结果。

实际启动和完成的 solver checks 均为 0；引理、同余变换、正例终审、负控见证均为 0。Z3 导入和文件/版本检查已经发生，不能把本轮当作没有计算成本。子进程 CPU 0.945915 秒，外层 wall 1.0318238290001318 秒。无 HIA 编译、原生 gate、模型、DP、梯度或新世界调用。

v1 源冻结、RUN_INTENT、原始三份 SMT、原始 UNKNOWN、失败 RESULT/SUMMARY 和执行收据保持原字节。后继仅允许新身份修正 loaded-library 身份读取，不复用 v1 请求，也不改引理、goal 或预算。
