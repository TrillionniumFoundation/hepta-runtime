# 已保存真实 cut 的 M/T/C 独立整数核对：一次 after-only 合同

## 要补的范围

原真实实验已完成 9,093 次 cut 和 95 次 aggregate。每个 cut 的完整 544 字节输出，尤其其中的 480 字节 H26 输入，已与旧真实投影输入逐字相同；N/D 工作槽也已比较。原报告明确没有为另外三个工作槽 M/T/C 重新计算独立参考。

本合同只读这次完成的原五个 cut frame 页、CALLS、原 protocol、RESULT、PACK、manifest 和正常成功终态。以新写的 Python 整数公式产生 **9,093 份独立完整 544B 输出及 1040B 工作区**，比较保存的实际字节。既不调用原 `independent_reference.py`、`saved_actual_check.py` 或 RealPlan，也不读取新模型输出、重新投影或加载任何 ELF。原 aggregate 的 95 次算术不再计算；其原成功计数只作为整体执行来源。

M/T/C 是有明确定义的可观察工作槽，并非新的模型性质。M 与 C 参与 N 的计算，T 是阈值解码辅助项；它们不作为新的候选或部署输入。原终点 N/D 与已保存精确投影输入的全字连接本来就支持那批区间结果。本次补的是这批保存机器中间态的独立语义，并同时独立重建终点，避免把单纯内部槽测试说成新的规划能力或全输入机器证明。

## 独立定义与符号

令 `I(w)` 是有限 binary64 原字所表示实数乘以 `2^1074` 的精确带符号整数。对于指数域 e 与 fraction f：

- e=0：幅值为 f，含两种零；
- 1≤e≤2046：幅值为 `(2^52+f)·2^(e−1)`；
- 指数域 2047：拒绝 NaN 与 infinity；符号独立应用，整数零只有一个数值。

实现使用完整 Python 整数，未复制原 26-limb helper、原目标的进位/借位实现，亦未使用原 Fraction 参考。前驱通过合并 ±0 的单调整数 rank 减一得到，不复制原目标的正/负/零三分支：若 sign=0，rank=`2^63+mag`；若 sign=1，rank=`2^63−mag`。减一后反编码即 `p=prev_numeric(q)`。

由此 `prev(+0)=prev(−0)=−minsubnormal`；`q=+minsubnormal` 的前驱为 +0。特别是 q 为 +0 时 midpoint 的符号仍为负，不能从 q 的 sign bit 推断 midpoint 的符号。

定义 `S=I(p)+I(q)`，则 midpoint `m=S/2^1075`。三个待补槽恰为：

| 工作槽 | 偏移与长度 | 独立预期整数幅值 |
|---|---|---|
| M | 0 / 208B | `abs(S)` |
| T | 208 / 208B | `abs(I(q))` |
| C | 416 / 208B | product 为 0；bias 为 `2·abs(I(prefix48))` |
| N | 624 / 208B | 下述带符号分子的绝对值 |
| D | 832 / 208B | 下述严格正分母 |

product 分支令 `a=I(H)`。H>0 时 N=S、D=2a、方向 GE；H<0 时 N=−S、D=−2a、方向 LE。bias 分支直接用 N=`S−2I(prefix48)`，D=`2^1075`，方向 GE，不插入一次 ceil64。

闭端点由 q 原字最低位为 0 决定，±0 均闭。这来自 RNE midpoint 的 even parity；负数并不反转 tie parity。控制字为 `1[N<0] | (closed<<1) | (LE<<2)`，N=0 的符号规范化为 0。

## 域与容量

本次原真实输入已声明 8,901 个非零 H product 与 192 个 bias；新 checker 再按每个保存 input 原字验证。阈值必须严格 `|q|<2^508`，product 必须 `0<|H|≤1`，bias 必须严格 `|prefix48|<2^508`，F32 rank 区间必须有序且不超原有限 rank 上界。若任何保存输入不在合同内，报告来源/域失败并保全前缀，不编造参考、不换输入继续。

q 的更小相邻值在负边界可恰为 `−2^508`。仍有 M `<2^1583`、T `<2^1582`、C `<2^1583`、|N| `<2^1584`，且 `0<D≤2^1075`；D 最多 1076 位。全部 26×64=1664 位槽有余量。新 checker 明确检查这些范围，拒绝溢出。没有宿主浮点算术、硬件舍入或 FTZ/DAZ 参与这些整数定义；原实际四份 fenv 字节和完整 MXCSR 条件仍随 CALLS 原件绑定，不能据此伪称本次重新观察了原生调用者。

在原 F32 自变量域，product 的 |H|≤1 避免乘积超过 binary64 有限范围；bias 加法的前缀界也远离 binary64 overflow。极小乘积的 underflow 与零的 tie 用上述精确 midpoint 条件处理。这里没有额外验证旧 RN64 row/suffix 的生成算法，也没有再次计算 H26 最终 rank 投影。

## 完整来源

原执行 key 为 `wsp601614-real9093-cut95-aggregate-retained-projection-20261221-v2`，protocol SHA 为 `27d6b6f7e588d862da2a64354477559909e08f12f51037700cea3ddb88297872`，ELF SHA 为 `d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712`。本次只绑定该 ELF 的原成功身份，不读取它来加载或执行。

原完整 Library 为 `libfile_fde3_f-c772f02c8b58819191d6d663093efbc1_8da960a3c0b48191a74898256d846263`，63 成员归档 SHA `efd582f8b27dbd64a49fa71da48afa3022f8dae32c711a7d26680f282c0d62d0`。新的 pins 同时核实际本地完整字节和来源链：COMPLETION→LAUNCH/manifest→RESULT、五个 frame、CALLS、PACK。原 protocol 的父563a、完整 geometry 与 family-report 两类 SHA、319/95/52 范围原样相等。

每条 frame 的完整 128B 头、原 input、实际 output/work，和同 ordinal 的 256B CALLS 联结。检查完整 u64=0、固定 64/544/1040B 长度、三页原 4096B mapping、state/coordinate、原完成与比较标志以及四份保存 MXCSR。这里只重新解释保存证据，不新观察 mmap/canary/fenv，也不重解原 STATE 或调用旧 checker。原报告、原 kernel/layout 仅作为语义出处固定，不导入执行。

## 新操作与完整保全

成功时固定 9,093 次新整数参考，逐行不共享数值缓存：27,279 次有限 F64 原字解码、9,093 次单调 rank 前驱、9,093 次有符号 midpoint 加法、9,093 次精确 doubling、192 次 bias 有符号减法。正常指数左移最多27,279次；负H的 N 取反最多8,901次，实际记录。5槽序列化45,465次；M/T/C三槽比较27,279次，N/D两槽18,186次，完整输出与完整工作区各9,093次。此计数明确不冒充所有 Python 指令、SHA、寻址、解释器或I/O操作数，它们都在实际CPU/wall中。

每行参考记录为64B身份/比较头＋544B预期输出＋1040B预期工作区，合计1648B。5页计数2048/2048/2048/2048/901，每页64B头，**共14,985,584B**；最大单页3,375,168B，小于4MiB。不依赖压缩率，正常ZIP用ZIP_STORED并逐件完整读回。参考相异时继续完成原固定9,093行并保留所有预期字节及比较位；输入/域或运行资源错误则停止，保存完成前缀，既有部分文件不覆盖重写。

新输出原始部分上限16MiB，ZIP上限16MiB，完整执行目录上限32MiB。独立 `/tmp` 任务目录要求64MiB可用空间；持久claim目录要求1MiB。子进程单文件4MiB，512MiB AS，CPU soft/hard8/9秒、算术loop协作CPU6秒、正常alarm12秒；父CPU8/12秒，最终parent+wait4≤12秒，观测总wall≤30秒。父只创建这一个普通子进程，读取正常wait4，0清理信号、0新故障注入、0自动重发。最后collection取消子alarm后的成本含在实测总wall，不能说成独立硬wall证明。

父只做文件/record结构和保存比较标志检查，不再调用本次oracle。原V1来源字符串失败、H40编译后import门失败、原V2成功与成本都保持原状；本次成本另列。运行前会固定主解释器、关键平台文件和4个新源的完整身份，不把平台文件owner误当任务owner。当前阶段只有源码/AST/元数据准备，**新9,093参考尚未执行**。
