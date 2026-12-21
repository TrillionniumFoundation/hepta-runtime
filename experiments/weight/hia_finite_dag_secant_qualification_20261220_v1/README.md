# 有限 DAG F64 成对支配门：实际32项原生资格

本目录记录唯一实际运行：32/32项符合冻结预期，其中11项充分条件成立、7项数学拒绝、14项输入预检拒绝。目标ELF为141784 B，SHA256 `0ab339892ac547a26ec9482aa831ccb11453d765b4adff9b463701639d24d52a`。一次assembly、两次真实emit、一次link，32次目标调用与32次独立大整数参考均已完成。父层wait4 CPU1.230460秒、group wall1.270256276秒。

完整输出、只读输入、canary、拒绝哨兵、完整u64返回及MXCSR保存恢复均按冻结合同通过。范围为保存的有限F64原字与严格DAG上的代数充分条件；没有验证真实模型来源、177世界/76984状态的一般Fraction值、NDU收益或生产部署。全部负样本保留，新增模型、Actor、DP、RN32、solver和训练均为0。

详见 [资格报告](delivery/QUALIFICATION_REPORT_ZH.md)、[实际终态](actual/worker/RESULT.json)、[32项逐项记录](actual/worker/CALL_RESULTS.json) 及 [根准入](preparation/ROOT_EXECUTION_ADMISSION.json)。冻结源码原件位于runtime commit `327bc6dc3bdf9b1579070f452ef2a89e6ddb046c` 的 `experiments/weight/hia_finite_dag_secant_source_20261220_v1/`，本提交未更改它们。

完整163成员私有包已保留：`Hepta_Finite_DAG_Secant_Native32_20261220_V1_Full_Actual_Evidence.zip`，641773 B，SHA256 `34c08093b62556ca52785a28991822d6b57d610d88f91d21b6fda29e1e9cabc0`；Library `libfile_fde3_f-90a4b8354dd48191bbb9b4781306b1bb_8da960a3c0b48191a74898256d846263`，v0。完整ELF、全部合成wire/reference/native输出、源闭包及真实工具终态在该包中，不需要重跑恢复。

这是研究分支的有限功能资格，不修改活动owner或生产路由。
