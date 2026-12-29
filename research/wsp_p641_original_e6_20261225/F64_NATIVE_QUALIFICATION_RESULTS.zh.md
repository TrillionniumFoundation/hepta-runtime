# 原 E6 的 F64 原生参数编辑与 v3 负候选桥接

## 已完成的能力

新增独立 P641 有限域程序与 typed host 事务。它操作原 E6 模型实际的 4,324 个 F64 参数，完整 buffer 为 34,592 字节；只允许修改前三个输出的 w2 与 b2，共 147 个词。编码器和第四输出的 4,177 个词受到保护。旧 P321/F32 事务与已发布 controller 没有修改。

HIA kernel 的工作是检查并替换真实 F64 位模式：检查完整长度、147 条上限、严格排序、支持区、旧值 preimage、全部输入有限性和新值有限性，全部验证成功后才写入。它不执行浮点加法，也不声称自行验证数值半径。typed host 使用保存后词值的精确 Fraction 差计算半径，并从实际返回 buffer 物化完整 gzip checkpoint。

逆操作消费前向实际返回的完整 buffer，逐词恢复保存的 before bits；完整 checkpoint 恢复使用原始 gzip 字节，不能用减去 delta 代替。未知状态只保证在同一稳定 journal/profile/owner 中不会通过冷实例或新 request key 重放；不声称另建 owner/journal 的全局防重复。历史完成回执不表示当前部署状态。

## 固定 18-case 功能资格

协议 SHA-256：`c4ed161dd9ae0b54a6ba4d11a785ba35e28dc5d1cccfb0f5e0a18c55eed0a641`。

18 项固定输入覆盖实际原 E6 的 147 个非零编辑、原模型零编辑、单独标明的 signed-zero fixture、格式/长度/条数错误、保护区、重复/逆序、preimage 不一致、非有限值，以及合法前缀后出现 NaN 的原子拒绝。实际 stage 的全部 147 个编辑词均不能被 F32 精确表达。

执行 36 次 Core、36 次 native 准入和 2 次 owned 前向/逆向调用，总计 38 次 native。全部通过。完整 34,592 字节网络和 172,222 字节原 gzip 恢复；generation=1 的单个 lease 释放，owner 关闭，pending=0。独立只读审计检查 69 个 artifact 的内容、metadata 与 content key，全部调用的实际 buffer 和资格输出，并核实数据库未变化。

实际内部 wall 28.9194 秒；coordinator CPU 6.2624 秒，子进程 user 21.4906 秒、system 0.3067 秒。外层 wall 31.1241 秒，无超时。限制为单逻辑 CPU、nice=19、每进程 RLIMIT_AS 2 GiB、CPU soft/hard 240/245 秒和外层 270 秒；每进程限制不表示进程树总内存上限。

独立 fake-fault 资格另外覆盖 forward ACK 丢失、inverse ACK 丢失、close ACK 丢失和错误 before descriptor。其完整 buffer 和 intent/receipt 属于明确标记的模拟服务；这些测试没有执行 HIA/Core/native/Actor。未知情况下冷启动和替换 request key 均没有追加模拟调用。

## 实际 v3 selected_direct 候选桥接

桥协议 SHA-256：`7cf02506e1d129ce9647b6de4f0c2d55d05ec22255bd1278621e72fc0bc7d3a1`。

事先固定科研 v3 的 `selected_direct`，即封存选择 `direct_l2_a0.5`，没有根据原生桥结果重新选择候选。候选完整文件为 162,022 字节，SHA-256：`aceda1cc5d8e85126374beba5f3684babda4ba3c10151e51eb9a104990dc8408`。完整原模型为 172,222 字节，SHA-256：`da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d`。

新隔离 service 仅执行 2 次 Core、2 次 native 准入和 2 次 owned 调用，总计 4 次 native。重新生成的 native image 必须与前述完整 18-case 资格 image 完全一致：26,184 字节，SHA-256 `bd83215ea0905f93359fb7e15baf168f885566adde67b4cd0627c3a139f2c460`。

实际前向返回 34,592 字节，物化完整 gzip 后恰与科研候选逐字节一致。随后绑定完整候选封存、完整 checkpoint 物化和科研评价结果三个 SHA-256，再记录既有质量拒绝。原科研评价在 learned 和 independent 两种法则下均为 mean=true、risk=false、calls=false。本次仅复用与实际 checkpoint 身份绑定的既有 Python Actor 结果，没有新增 Actor、拟合、质量评价或测试世界。

原生 inverse 消费实际 stage 字节，恢复全部 34,592 字节网络，再恢复完整原始 gzip。独立标准库审计重新核实际147词、4,177个保护词、全部非network字段、准确的保存后差值范数，以及质量拒绝记录先于 inverse intent 的证据。generation=1 lease 释放、owner 关闭、pending=0；69 个 artifact 全部核验，数据库 417,792 字节，SHA-256 `2004e9b2cc44db7bb1d21ebbfe2aad67ef6672a77a36954449c8a7edbacfc9d9`，审计前后未变。

桥内部 wall 12.2483 秒；coordinator CPU 6.0567 秒，子进程 user 3.6344 秒、system 0.2070 秒。外层 wall 16.7350 秒，无超时。限制为单 CPU、nice=19、每进程 2 GiB、CPU soft/hard 120/125 秒、内部 wall 120 秒、外层 150 秒。

准备阶段保留一次零原生调用的失败：科学保存头按每行 48 权重加 1 偏置交错序列化，而完整 network buffer 按整个 w2 后 b2 序列化。修正只读身份映射后才封存协议；原失败和对应源码均保留，没有重新执行未知原生 effect。

## 边界与可审查代码

这是实际原权重写回与回滚能力的资格，不能解释为候选质量通过。候选风险和调用预算仍然失败，原生功能资格不改变这一结论。

完整 Actor、gzip 物化、精确半径及科研质量仍由 Python 承担。P641 目前是独立 typed host 研究 profile，没有声称接入 Rust MCP 的 F64 authority 或生产 dispatch。另一个 F32/P321 路径的真实 48 角色、72 行缓存质量事务已经通过 218 owned 调用；其独立 Rust MCP 组合资格单独记录，不能与这里的 F64 原模型质量混为一项。

所有运行均在独立研究 service/journal 中进行，无生产模型 slot、原 checkpoint、已封存科研结果或旧运行记录被修改。公开源码和摘要可以审查；原参数、完整服务数据库与实际 buffer 位于 private evidence archive。
