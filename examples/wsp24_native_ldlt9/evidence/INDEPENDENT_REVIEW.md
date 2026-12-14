# WSP24 9×9 native LDLT / 10 RHS：独立只读审阅

本次审阅读取恢复后的 `contract.py`、`solver.pseudo`、`solver.hepta`、`api.py`、`build.py`、原共享 authoring helper 与 finite-binary64 源。没有编译、运行 native solve、重跑数值资格、训练或调用真实 QVI forward；没有修改实现者文件。

恢复后的完整 HIA 源 SHA256 为 `4c33c2c5e26d24d21e2d9dbb77d53ec8db9e019666f155af4cd1227521cad3bc`，与保留的重置前源身份一致。`READ_ONLY_CHECK.json` 是此次实际读取源产生的新审阅回执。

## 结论

在提供方 API 所建立的有效、互不重叠 input/output/scratch buffers 与被固定的 arithmetic 实现条件下，未发现 factorization、RHS 分离、scratch 布局或返回前写 output 的阻塞错误。实现只解输入矩阵，不隐式添加 ridge。它不是精确 SPD 证明器，也不单凭成功状态证明数值残差、模型质量或生产部署安全。

## 1. 一次 factorization、十个 RHS

主体先完成一个单位下三角 LDLᵀ 分解，随后才进入 h=0…9 的 RHS 循环。其递推为：

`L_ij = (A_ij − Σ_{k<j} L_ik D_k L_jk) / D_j`；

`D_i = A_ii − Σ_{k<i} L_ik D_k L_ik`。

每次先乘 L_ik·D_k，再乘 L_jk，并按 k 升序累加；未引入 FMA 或改写求和顺序。已有 D_j 已经过 finite 和严格正性检查。

对每个 RHS，先用当前 h 的 y 解 L y=b，独立存 z=D^-1y，再倒序解 Lᵀx=z。forward 阶段只读当前 RHS 已写的 y_k；倒序阶段只读该 RHS 已求出的 x_k。因此 y buffer 可复用，十个 X 区块相互隔离，无需把 y 全部预置为0。下三角和 D 的每次读取均在该项写入之后；scratch 中未写的上三角不会被读。

在精确实数算术、A 对称正定时，上述递推等于 A^-1B。实际 binary64 过程有舍入，因此有限且正的 computed pivot 不是原矩阵严格正定的形式证书；病态 SPD 也可能被拒绝。成功状态仍需外层 residual/参数/forward/质量验收。

## 2. 布局与边界

| 区域 | byte 范围（右端不含） | 布局 |
|---|---|---|
| input A | [0,648) | 81个 row-major f64 |
| input B | [648,1368) | 10个 RHS，每个9坐标 |
| scratch L | [0,648) | 9×9，下三角与对角 |
| scratch D | [648,720) | 9个 f64 |
| scratch y | [720,792) | 9个 f64，逐 RHS 复用 |
| scratch X | [792,1512) | 10×9个 f64 |
| output | [0,720) | RHS-major 90个 f64 |

最大 input 访问为1360…1367，最大 scratch 访问为1504…1511，最大 output 访问为712…719。shape/extent 在读取前严格检查。Python packet 将输入9×10列矩阵转为 RHS-major；solve 对90个输出 reshape(10,9) 再转置回9×10，与内核地址公式一致。

## 3. 拒绝与 output 提交语义

所有171个 input word 先检 finite，再按数值相等检查对称性；+0与−0允许相等。每个算术中间量及结果再检 finite，computed diagonal≤0返回 NOT_POSITIVE。所有十个 RHS 都成功后才复制720字节到 output；普通返回的拒绝路径不写 output。失败时 scratch 可能已变化，不能把此声明扩展成 scratch 回滚。

这一 output 语义依赖 buffers 不重叠。提供的 Python API 通过三次独立 ctypes 分配满足它；任意调用原 FFI、将 scratch 与 output 重叠不在该保证内。该语义也不是持久事务、进程崩溃原子性或断电回滚。

## 4. F64 重用与绑定

此次对完整源做只读文本比较：将新命名空间及函数序号精确逆映射后，14个导入函数 f1…f14 的完整文本均与固定 `finite_binary64.hepta` 相同。原 scalar qualification JSON 哈希也实际核对为 `e1e24137ce78dbf2155f5c5599e7e3fea3335b49984131d2410234f284d6fb65`。

authoring helper 对依赖闭包做 AST 逆映射相等检查；build 再做 namespace inverse AST 相等及 assemble/render roundtrip，要求固定 compiler commit、direct machine emission、无 fallback，并比较生成源与保留源 bytes。API 验完整 build receipt 哈希、实际 so 哈希和 receipt 中的 artifact 哈希后才加载；这建立冻结构件身份，仍不是 arithmetic 的形式正确性证明。

原24矩阵/240RHS、564次拒绝资格通过及0.426秒属于实现者在重置前观察到的执行记录。此次没有声称重获已丢失的完整数值 JSON，也没有把本次源审阅算作第二次资格执行。

## 5. QVI 集成边界

若实际 raw/anchored normal-equation G 已包含 ridge，调用者必须直接传该 G；本内核不再加 λ。必须分别保持十列 RHS、表示/归一化/anchor 的身份，不能因为解法共用而混合两个 checkpoint 的坐标。

normal equations 的 condition 与矩阵形成误差属于外层合同。应保留精确输入 packet、同序参考或独立 residual，以及保存后的真实模型 forward 验收。当前源码结构审阅没有建立“九维 solve 已带来质量改善”，没有为尚未运行的真实 QVI 集成提前签发结果。
