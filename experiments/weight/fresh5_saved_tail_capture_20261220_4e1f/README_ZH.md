# 第二批保存表示的原末端 H49：完整提取与逐字核验

一次新事件已完成全部7,140个原R3状态：复用已保存mass33/bank9，调用原public_features、原w1/tanh及原w2/b2末端，捕获H49（48隐藏分量加常数1）。原q六分量、Belief和logit合计57,120个F64字与原保存输出逐字相同。开始和结束的完整已绑定数值profile均与原Fresh5一致。

## 原运算与实际新成本

原predict内两次MatMult的操作数、顺序与数组维度保持不变；仅把已有tanh子表达式赋给临时变量并保留。上游represent由已保存mass/bank与原public特征提供，没有重算算子、历史滤波或完整Actor。冻结前和实际执行的变换源码均保留。

这一步确实执行了新的模型末端运算：7,140次hidden、7,140次head、14,280个矩阵乘表达式、7,140次public_features。不是把原捕获免费算作本轮前向。0新权重、0优化器、0反向传播、0价值DP。worker wall2.303987798秒、CPU2.279268329秒。全部45个原始输入在结束前再次按完整SHA核对。

## 产物

`FRESH5_R3_H49.private.npz`包含完整(7140,49) F64 H、原合法动作mask和16世界offset。1,788,682字节，SHA-256 `7bf08ac82f2323152a79915ed41b94be4bae5c17362f62245352652af6e1a580`。完整RESULT为3,052字节，SHA-256 `381ff39700e81ca3d4d2f2b502629b6a6495dd2d3bd1eab8ad7ee4d79ff45231`。

数值profile覆盖原Python/NumPy/SciPy、BLAS images、libc/libm、活跃舍入、线程环境与CPU affinity，范围按原profile声明；不宣称全部硬件/OS或所有Python依赖完全绑定。

此结果闭合后续可达目标约束所需的H49输入与原输出对应关系。没有产生新修复候选，没有证明参数可行，没有新增NDU或交易收益。后续应先检验相同隐藏表示/合法动作下的安全动作与路径要求是否冲突，再冻结一次联合参数求解及完整验证。
