# HCSN 固定权重编辑：HIA Q23 构造实际完成

## 已完成的结果

预声明的 `all_fit/stitch_ols` 读出已通过 HIA 直接机器码构造并封装为真实 HCSNQ001 模型。90 个权重都从完整测量记录的 candidate-native 实际整数返回取得，经精确二进制缩放成为 F64；不是把宿主期望值直接写入模型。候选 1,526 字节，SHA256 `59fb8f47623b208761fd682e5c6a3b0f70b796c89527ad612e23f5d5823f8245`。原 raw 模型的前 806 字节完全保留。

全部 90 个量化权重与原 F64 OLS 权重不同；最大绝对误差为 2.4364105970064998e-5，所有坐标都满足提前冻结的 Fraction 误差界，最大坐标界为 4.3597426134297184e-5。该界计入原 NumPy 浮点折叠与精确二进制有理数矩阵乘积之间的差异。模型的完整动态重载和未暴露测试是下一事件；整数构造通过不改变 OLS 在旧开发数据上质量不足的结论。

## 原生执行证据

一次固定 Core 导入、一次 emit 请求和一次 evaluate 请求完成。工作负载含 90 个真实权重点积与 25 个固定边界案例。两份角色使用同一共享 ELF；每个角色执行 113 个正常返回案例和 2 个独立溢出案例，合计 226 次正常原生返回、4 次预期 trap、6 个原生子进程。另有 230 次 Core VM 参考执行。所有输入、顺序、函数名、返回值及 trap 类型与冻结工作负载一致，0 mismatch，所有原生子进程均已确认终止。warmup=0、repetitions=1。

| 项目 | 实际身份或数量 |
|---|---|
| Core canonical | 2,776 B；`1ff637679041f8c82791e2d46b6f790f3399e69200b72749ddae21f32bd86258` |
| 目标 | Linux x86-64，SysV AMD64，18 个 i64 输入、1 个 i64 返回 |
| 目标文件 | 1,896 B；`cecd9b18d8c88fa9272309ec2e19f5bae0ec55bc4a82334048bbcb12e5c63cec` |
| 共享 ELF | 13,720 B；`3d2ab02fa291fa6cfee9c555dd761c521c8f6b595bd02f9ef56a2cb823583ce4` |
| 实际机器指令段 | 1,107 B；`73cb6b361714197227cc05dcefaed1daa3fab3f9a962a52dafd9215a8738a37e` |
| 完整 measurements | 406,411 B；`be9bd550442705615780fdfab53192044172e3ddb34b8f52e5aa7f1f84d4f8da` |
| 完整 cost ledger | 408,704 B；`51b6ac530154346c24758490cb6e026f938b75fd1b3924762a5914e1ead76a3b` |

机器码由 HIA direct backend 生成，无 LLVM、C/Rust codegen 或外部汇编器；GNU ld 只负责链接。正常点积没有外部调用；溢出路径依赖 libc abort。对象文件与最终 ELF 均完整取回并核对 SHA。

一次 emit 不是总计仅一次代码生成：`encoding_check` 使用同一实现重新生成并链接，核对对象、最终字节和 ABI。该过程不是第二个候选或第二轮质量试验，但属于真实构建/验证成本，不能忽略。

## 数学范围

令 U=[[T,0],[t,1]]，B=[W_teacher;b_teacher]。每个 U 行、B 列按预定最小二进制指数编码到 Q23 整数，最近取整且 ties-to-even，C=2^23−1。HIA 函数执行九个 checked multiply 和八个顺序 checked add。对本构造域，任何部分和的绝对值不超过 9C²<2^50，因此不会触发 i64 溢出。整数最多 50 位，最终二进制指数位于[-400,400]，转成 F64 与缩放都可精确表达。

精确坐标误差满足

`|Uhat Bhat − U B| ≤ |U| |δB| + |δU| |B| + |δU| |δB|`。

将原保存的 F64 OLS 权重视为精确二进制有理数，再加入其与 UB 的真实差，得到对实际原模型文件的界。90 项逐一精确核对。量化比例只依据矩阵值确定，没有读取标签、调精度、挑候选或按质量改变主臂。

原始特征 SVD 和仿射拟合仍是 NumPy 宿主计算；这里完成的是 HIA 原生构造阶段。当前已部署后端没有原生 F32/F64 运算，本事件没有把它补成完整原生 SVD/优化器。

## 验证与准入

Core admission 与 encoding_check 均通过，具体检查结果、假设、检查器身份及未证明事项全部保留。独立 native refinement 的已发布范围只有至多六个 unsigned 参数；本函数是十八个 signed 参数，超出该范围。因此没有宣称独立 ISA 语义精化证明、全语言安全证明或任意输入行为等价。

有限执行验证与整数域数学界是两种不同依据。通过这些依据，可以接受这次已冻结输入上的构造结果；不能据此推断分类、NDU 或交易收益改善。

构造前已知道固定 OLS 臂在原1495条开发数据上的五折正确数918、全开发拟合内正确数925，均低于原 raw 的1135。没有改选开发表现更好的CE臂。当前 candidate quality_admission=false，没有 adopt 或生产权重写入；后续14臂完整模型测试仍将保留该负结果。

## 实际成本

evaluation wall 为6.709869468秒，其中原生子进程wall合计5.157064774秒、VM参考wall为1.236252643秒；这些是包含关系，不重复相加。四个独立trap子进程约各1.23–1.24秒，不能把总开销当作点积本身延迟。

两个角色的113次正常点积含 ctypes FFI 的累计计时分别为615,925 ns与614,092 ns。它们执行相同代码，metric是artifact_bytes，outcome=unchanged；这里不进行速度优势或盈亏平衡结论。

最终context中evaluation之前已记tool wall 0.604050651秒。完整账本保留1,842条已观察请求前缀，包括其他context及无法唯一归属的discovery/read；153.167515438秒未归属读取时间不能全部记成这个构造的专属成本。外部Agent/model成本仍unknown，full_search_cost_complete=false，不能填0。

随后宿主封装的CPU为0.022857012秒、wall为0.022862464秒、RSS 14,745,600字节。封装只验证已返回的结果、精确缩放并写模型，0新native/模型forward/梯度/test读取。原教师训练、SVD拟合、历史特征提取与完整模型后续重放均单列。

## 恢复与可复核性

冻结输入和协议在执行前已保存。工作环境随后离线，重连后从原Library预包恢复并逐SHA/CRC核验；已完成的HIA测量和实际返回仍来自原操作，未重跑科学。

一个独立的Core receipt读取job处于unknown且远端job目录未找到。已完成的verify原回复含全部checks/subject；将这些原字段放入已核验的公共receipt外壳并一次canonical序列化，得到4,299字节，SHA恰等于原receipt身份`f1c624ef3743e7356bb8ea80cece2d2605de7e1dba3db886773411548a0f50a1`。保留完整恢复记录及原读取unknown，不把读取失败改为原生执行失败，也没有申请新的验证替代它。

私包包含原冻结源/输入、实际参数、完整返回及成本账本、Core/encoding检查、对象/ELF、实际模型和逐坐标native→F64映射。运行仍依赖已标识的HIA部署、链接器、loader及系统环境，不宣称全系统镜像封闭。

事件：`wsp4e1f-hcsn-q23-fold-20261221-v1`。最终context：`ctx-c8eabd2e700d4e8eabf1f23427bd68ae`。执行协议SHA：`3dfe8869bbad15c2b96b1067b875a02c87f32fd6c06179d825617ff8611432ba`。
