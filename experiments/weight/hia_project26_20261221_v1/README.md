# HIA 26-limb 精确 F32 投影：56 项实际资格通过

独立冻结的 56 项新资格已经由根节点唯一执行：40 个语义例与16个输入拒绝例全部通过，所有完整 input/output/workspace 页与预期一致。没有重跑旧 scalar52，没有模型、Actor、DP、梯度训练或当前 live provider 变更。

完整实际报告见 [actual/REPORT_ZH.md](actual/REPORT_ZH.md)。源码冻结快照为 `2edaeffa4a21ed2a3326a58f1ca28bc88b7c6eca`；根目录的原 SOURCE_READY、方案及 qualification/READY 保留历史未执行状态，其源码/协议不被实际结果改写。

本内核接收 0 <= N < 2^1617、0 < D <= 2^1075 的精确有符号比值，使用26个u64整数肢投影至有限F32数值rank半线交集。公开符号有3个，只直接调用1个借用缓冲区目标；六word ABI保留完整u64 wrapper/Core返回。所有容量和输入拒绝均明确记录，未截位或转换成浮点近似。

实际调用：1 assembly、3 Core verify、2 machine emit、1 shared compile；56 reference、56 target。参考二分比较1,273次、bigint divmod30次。完整三个页流2,075,136字节，参考/原生两流逐字相同。实际wait4 child CPU0.850455秒、父CPU0.100749174秒、终态写入前wall0.921913492秒。短调用CPU计时量化不支持加速比或零成本结论。

完整原件包181成员/1,657,587字节，SHA256 `97ad6e1832b1cc764bb2d5164109d588a30bf957013465ba5c4e7108662f5273`，Library `libfile_fde3_f-06eab65dc1ac8191870ef8115baa110c_8da960a3c0b48191a74898256d846263`。单独报告Library `libfile_fde3_f-5e8eb37a97308191aba90b18dd9088ca_8da960a3c0b48191a74898256d846263`。环境替换后已从该包恢复并逐原字核验，不重新计算。

这些是有限功能资格及研究内核，不是全输入机器 refinement、完整 all147 编译、模型/NDU质量、生产准入或已安装 MCP 能力。实际 all147 数据接入还需独立绑定原数学producer和每个精确阈值。
