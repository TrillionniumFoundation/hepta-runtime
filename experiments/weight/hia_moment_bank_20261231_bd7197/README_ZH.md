# 固定矩态权重的 HIA Q29 原生验证

本目录保全一项独立的有限 HMM 实验：直接消费先前实际生成的 69,408 字节 F32 矩态权重，在固定四个初始 law 上，通过整数实现两个矩头读出、NDU 区间和完整 1,446 树比较。实际执行记录为四次 native 调用，调用返回、工作进程和根外层均记录成功。数值独审作为单独证据追加；本次保全没有重新计算 head 或执行目标。

## 原始文件与执行来源

- prepared/ 保存原 69 项准备文件，连同后来的 actual_once/ 与独立 source review。SOURCE_FREEZE.json 仍为 12,211B，SHA-256 fcf1907150e3b555ff4b1571fdf3b47d721cf917d5af8d645a3602fd952ccbab，68 项绑定逐字保持。
- local_execution_v1/ 保存未派发的早期本地外层与元数据。
- local_execution_v2/ 保存实际采用的外层、当前环境绑定、准入、消耗副本、真实终态和根工具返回。
- PRESERVATION_MANIFEST.json 给出原 106 项的路径、字节数、SHA-256 与 Git blob，另列本保全包说明文件。
- REMOTE_READBACK_RECEIPT.json 记录 Runtime 中全部 87 个独特原始 blob 的逐字读回。8 个二进制按 base64 还原字节比较；另外 79 个文本按完整 UTF-8 内容比较。

准备时期的 README、协议和失败记录保持历史原字，其中“未执行”描述准备阶段。实际执行状态由随后持久化的 intent/return、RESULT、EXTERNAL_TERMINAL 与根 ROOT_EXEC_TOOL_RETURN 共同承载，没有覆盖早期记录。

## 固定数值与原生语义

原始 bank 的 SHA-256 为 c65a91c5422ce5a301a1168fba1c6d5b5468cbf874a24b5dbf59a884302c01b8。特征是原六维矩态的分母 4 整数形式。内核逐字解码原 F32，而不以预先转换的整数系数替代输入。

Q=2^29；J=mQ 是有符号均值，M=−J 是非负损失整数，S=qQ。内核验证 V=SQ−M² 非负，再用 32 步整数二分给 sqrt(Q²+V) 的上下界，以 10M+sqrt(Q²+V) 比较 F。负方差、域外值、证书重叠或 ABI 异常都保持拒绝语义。目标代码没有历史最优树编号常量。

该固定输入域使顺序 F64 点积可由精确整数结果重建位模式。此次实际回执记载 11,568 个保存的均值/二阶矩位比较，以及 5,784 个整数区间证书。四个 native 输出各 69,472B，完整原字保存在 actual_once/。控制流推导的操作计数与实际 call attempt/return 分列；它们不是硬件指令追踪。

## 工具链、范围与独立状态

本组件使用固定源码工具链 f33d8da316de8fdf27b504371f1a5310997ff548 的直接 x86-64 生成物。成功构建的共享库为 59,056B，SHA-256 54cd889b766c76ffc805cd70355ee73adc568010ab7128c0d835e04822e06f6e。原失败准备及 r2/r5 生成物都保留。capabilities/ 中的 installed_v9 文件是能力发现背景，不构成本次实际执行身份；原 installed_v9 UNKNOWN 状态独立保留。

证据域限于这四个保存 law、该固定矩库和固定整数实现。它不提供一般 F64 opcode、任意输入、通用后端精化、真实 HeptaTrader 收益、梯度训练胜负或生产资格。当前阶段没有编辑原 bank；已有其他实验的参数 stage/restore 证据另列。

正常 Colab 元数据运输的 stage0 与其管理 fence 均仍 UNKNOWN。该 stage0 源码只暂存 source.part0，没有云端 plan/execute 或 native 入口。本地科学使用新的明确环境、外层及独立准入，没有复用该潜在输出或重放未知任务。原始云端控制工具回执及 toolrunner 仍留在私有研究证据中。

## 保全操作

此次仅字节读取、哈希、凭据模式筛查和不可变 Git 对象创建，没有重新 load/call/compile、没有训练或样本生成。原生实际结果的独立审查由另一审查者执行。所有未来采用仍需要相应真实任务质量门和用户既有约束。
