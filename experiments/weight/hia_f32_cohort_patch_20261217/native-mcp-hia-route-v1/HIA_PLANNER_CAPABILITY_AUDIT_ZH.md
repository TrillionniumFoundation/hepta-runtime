# HIA 规划能力与可实施边界：只读核验

固定编译闭包为 Hepta 0ff780faf809fc111aaa89a6531c34a2171e429a，52源文件逐SHA相符。另读取最新main 8d2c2a8cbc6f92454ccab160e86574404c23b9a6 的八个相关文件，Git blob与固定版本全相同。**受审HIA Core/direct Linux x86-64 profile没有f32/f64类型或浮点算术lowering**。结论不外推到所有Hepta前端或未来版本。

## 已有能力

| 能力 | 实际合同 |
|---|---|
| 类型/算术 | i/u8/16/32/64、isize/usize、bool/unit；checked/wrap整数算术、位运算、比较 |
| 内存 | byte受检查读写；Core v9有u64小/大端读写，完整范围检查在访问前 |
| 控制流 | 显式SSA block、jump/branch，允许循环；无自动native fuel或终止保证 |
| 调用 | 静态命名、闭合callee、参数/返回/借用合同；无任意外部求解器 |
| 外部借用ABI | 每范围至多1MiB、最多8范围；长度、空地址、地址溢出、可变别名先检查；caller仍负责真实有效内存 |
| 编译边界 | 单函数栈64KiB、text16MiB、artifact64MiB；汇编至多16,384 operations/lines |
| 静态预算 | CFG cycle/递归会被E_HIA_BUDGET_UNBOUNDED拒绝；循环须另证有界并配进程预算 |

依据：[opcode目录](https://github.com/TrillionniumFoundation/Hepta/blob/8d2c2a8cbc6f92454ccab160e86574404c23b9a6/hepta/hia_opcodes.py)、[direct lowering](https://github.com/TrillionniumFoundation/Hepta/blob/8d2c2a8cbc6f92454ccab160e86574404c23b9a6/hepta/hia_program_native.py)、[borrowed ABI](https://github.com/TrillionniumFoundation/Hepta/blob/8d2c2a8cbc6f92454ccab160e86574404c23b9a6/hepta/hia_native_byte_abi.py)、[预算分析](https://github.com/TrillionniumFoundation/Hepta/blob/8d2c2a8cbc6f92454ccab160e86574404c23b9a6/hepta/hia_static_budget.py)。版本和文件绑定另存JSON。

## 浮点规划真实缺口

已读当前660源中的weight_ridge.rs、weight_ridge_qr.rs、weight_trust_region.rs。现有Rust算法使用加权normal equations/Cholesky；无约束路径才允许保留原惩罚的augmented Givens QR。联合trust-region最多96次移位求解、8次bracket、80次bisection，最终检查represented-F32精确预算。实际需要sqrt、hypot、单舍入mul_add、除法、比较、F64→F32和朝anchor相邻值修正。

真实迁移必须明确以下合同：

1. 新版本化f64类型、精确常量和bitcast；±0、subnormal、NaN payload、infinity政策。
2. F64加减乘除、sqrt、与mul_add一致的fused单次舍入；hypot须稳定且经过核验，不能默换平方和。
3. ordered/unordered比较；先finite再比较容差，避免NaN穿门。
4. F32→F64精确扩展，F64→F32 ties-to-even/溢出/subnormal，朝anchor的next-up/down；最终cast后保留精确norm。
5. typed浮点读写/bitcast、原边界和别名规则，XMM参数/返回与栈spill；不能继续纯整数ABI假设。
6. SSE2/FMA编码及CPU条件、MXCSR舍入/FTZ/DAZ固定与恢复、禁止未声明fast-math/reassociation。
7. 维数、scratch、循环、移位次数上界；正定性、非有限、残差和量化越界拒绝；不能继承旧Rust候选或统计通过状态。
8. planner源、编译闭包、数值profile、ELF及完整request绑定；候选仍交现有cohort owner/journal，不另造事务机制。

Rust当前源码也不声称F64全局最优性严格认证。已运行HIA只做F32字修改和整数gate；位模式搬运不是浮点规划，Rust包装不能冒充HIA算法。

## 可先实施的原生组件

已授权下一项是候选自身正概率可达闭包：冻结DAG拓扑索引、实际Actor动作、合法mask、边动作/后继和真实概率表示→reachable bitset。它只需现有整数/位/受检查内存能力。

若原件是JSON可往返binary64，应称“从冻结JSON数值无损重建F64字”，不能说原件已存二进字；若只有Fraction/正边声明，则绑定原件并明确声明合同，不能制造浮点证据。概率位分类只检查finite/非负/零；可达性不需要归一，也不证明环境law正确。

先验证全图、动作合法、拓扑方向、重复边政策、索引/边数/溢出与输入输出别名，再写bitset；然后执行有界拓扑传播。这使反例筛选的一环HIA化，不代表完整QP/NDU已HIA。

本审计仅只读，0编译/kernel/Actor/新世界/质量样本。可达kernel和最新科学候选运输各自另冻，不修改原20-call与新128挑战。
