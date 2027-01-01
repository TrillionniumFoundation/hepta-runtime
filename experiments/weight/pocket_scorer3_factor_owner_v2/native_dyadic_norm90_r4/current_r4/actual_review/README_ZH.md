# 原生精确范数 90 用例：r4 实际产物独审

本目录只审已保存数据，不运行 SDK、编译器、VM、原生函数、模型或范数。原运行是在固定 HIA 329f 隔离研究实例中的有限资格实验。**90 个固定用例通过，完整原始父权重的 582 次检查仍未执行。**

## 实际计数与证据

两个固定模块分别有 33 和 57 个用例。原 Session.evaluate(built, built) 对同一程序分别运行 baseline 与 candidate，每方各执行 VM 和 native，因此原实际为 **180 次 VM、180 次原生调用，4 次编译、4 个 VM 批和 4 个原生批**。本独审比对了全部 360 份保存观测、原始 SQL、83 个 qualification artifact 的实际字节、两条已释放租约、生成谱系和成本表。

独立输出 oracle 有三种，不能混称全部数值证明：

- 63 个用例有冻结的完整整数输出，252 份保存输出哈希吻合。
- 19 个拒绝用例要求完整初始哨兵不变，并丢弃输出；76 份保存输出哈希吻合。
- 8 个拒绝用例没有数值输出 oracle，只验证状态、输入不变和输出丢弃；32 份保存观测仅在此范围合格。四次程序输出相同不能自行变成独立数学 oracle。

原 metadata 和 qualification 各经正常 path API 捕获两份冻结 workload，原 64 KiB inline 上限和 8 MiB path 上限保持。metadata 构造器的内置 discovery 例可能有解析与验证；它的目标编译、VM、native 和 lease 为零。

## 失败历史

第一次 qualification 的 Root admission 错把 metadata_execution_admitted 写为 false。原 worker 在 NEW_ROOT_SCOPE_ONLY 拒绝，未建立 phase 目录，真实 provider exit 1；外层 result 和 all_target_children_known_terminal 仍为 null。Root 使用新配置和独立 qualification_r2_once namespace 成功，原冻结源未改。旧失败没有被重写为成功。

本保存数据审计也保留两个读取器错误：v1 假定工具包装状态为 ok，而原实际是 completed；v2 在生成报告时变量被用例循环遮蔽。这两次只读审计失败均未更改原科学或原证据；v3 完整通过。原字源码与实际 exit 记录均在 history 和 PUBLIC_TOOL_OBSERVATIONS。

## 保全与范围

私有 ZIP 有 269 成员：266 个原文件共 9,044,207 字节，加归档程序、原观察序列化和成员清单。全部 CRC、逐成员 SHA 和原目录前后字节已核。私包 1,410,817 字节，SHA256 31ad41c08a99361c47e48eed62dc96e58214a4691b1e1d29c7cf8c6e8f584408，已进入授权 Library；原能力 URI、nonce、SQL 和原 journal 未发布到 Git。本目录是公开的审查证据和明确投影，不冒充私有原件。

该有限结果不证明任意输入的编译器 refinement，不证明完整 checkpoint 的原父预算、嵌套 F32 前向等价、Brier/ACT/NDU 或收益改善。后续 582 调用必须另绑定实际完整 F32 矩阵、原 parent 和原 norm_report 门、实际环境及新租约；不能复用本次已释放租约。
