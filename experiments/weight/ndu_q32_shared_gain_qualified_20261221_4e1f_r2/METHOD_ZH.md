# Q32 共享状态输入增量界：有限域 HIA 准备

状态：PREPARED，不授权 Core、编译、VM、native、模型或生产调用。目标是把共享同一个 I 的两次单步值之差实现为两个 HIA 入口；不是新的模型候选、训练算法或全局收益结论。

## 数学域与返回值

令 S=2^32、B=2^60，所有 I、U、U′、η、L、H 是同一整数价值单位，D 是 Q32 折扣字。限定 `−B≤L≤H≤B`、`|η|≤B`、`0≤D≤S`、`U,U′∈[L,H]`。整数区间 J=[Jlo,Jhi] 非空且包含其端点之间全部整数，并满足 `J⊆[L,H]∩[L−η,H−η]`。

定义 `F(I,D,U)=clip_[L,H](I+RNE(DU/S))`，实际比较量为

`Δ(I)=F(I+η,D,U′)−F(I,D,U)`。

两个入口按固定顺序接收八个 u64 字：`Jlo,Jhi,D,U,Uprime,eta,L,H`。除 D 外，字按 i64 二补码解释；返回 Δ 的精确最小值或最大值，同样编码为 u64。越出首版域即 trap。D、U、U′、η、L、H 在一次调用内都是固定数，只有 I 在 J 中变化。输入若相关且只允许 J 的某个稀疏子集，本结果一般只给外界；不能宣称每个内部值仍可达到。

## 共同输入公式

设 `a=RNE(DU/S)`、`b=η+RNE(DU′/S)`、`p=min(a,b)`、`q=max(a,b)`。则

`g(I)=max(0,min(H,I+q)−max(L,I+p))`，

且 `Δ(I)=sign(b−a)g(I)`。这是两个共同 clamp 的差，是区间 `[I+p,I+q]` 与 `[L,H]` 的交长度。

g 为非负单峰分段仿射函数，峰台的两个端点为 L−p、H−q，按大小排序；相邻整数的 g 差不超过 1。因此 J 上最小值在两端取得，最大值在 `clip_J(L−p)` 取得。该点为整数，两个极值都可达到；完整 J 上还可达到它们之间所有整数。b<a 时要把 g 的上下界取负并交换。a=b 或 L=H 时都得到零，不能误触原 helper 的严格 L<H 门。

## i64 安全域

`|a|≤B`、`|b|≤2B`，所以 `p,q∈[−2B,2B]`，`q−p≤3B`。原输入和移位后的 I 在合法区间；第一层 guard 后才计算 Jlo+η、Jhi+η，它们的绝对值至多 2B。I+p、I+q、L−p 的绝对值至多 3B。

对 `min(H,I+q)−max(L,I+p)` 分四种端点分支，差分别是 H−L、H−I−p、I+q−L 或 q−p，绝对值不超过 4B=2^62，严格小于 2^63。取正后的 g 不超过 H−L≤2B，因此最后取负也不会 overflow。HIA 的 wrap 加减在这些已证范围上与真 i64 加减一致，不是用 wrap 掩盖未处理的溢出。

有符号比较统一用 `x xor 2^63` 后的 u64 比较。原 Q32 helper 的函数对象完整复制，不重写 RNE；两个 wrapper 均以 I=0、完整 i64 clamp 边界调用 helper，从而取得未截断的 a 和原 U′ 舍入值。U/U′ 属于更小的首版域，helper 前提成立，且此调用也允许公开域 L=H。原 helper 仍为私有函数，新模块只导出两个 gain 入口。

## 固定案例与独立整数参照

固定 roster 包含 128 个定义域：96 个小整数区间、20 个边界域、12 个违反 guard 的域。每域查询 lower、upper 两个入口，共 256 案例，其中 232 正常返回、24 预期 trap。固定 D 包括 0、1、2^31−1、2^31、2^31+1、2^32，覆盖正负半整数 ties、边界退化、η 正负、宽区间和小范围折扣；不从模型或收益结果选择案例。

独立 oracle 以 Python 任意精度整数乘法、divmod 和偶数商规则计算每个点的两次 RNE，再分别 clamp 后相减。区间极值参照遍历两条 clipped affine 函数的四个断点及其相邻整数和 J 两端；不调用 HIA 的 overlap/peak 表达式。因两条函数在断点之间都仿射，差在每段也仿射，端点集合完备。另对 96 个小区间枚举全部整数并比较极值，计划合计 192 次点值。这是准备期人工整数算术，必须记录实际次数与成本，不称 native 资格。

准备入口只运行一次，create-only claim；CPU 5/6 秒、9 秒 alarm、10 秒接受墙钟、256 MiB 地址空间、单文件 1 MiB、整个准备目录 2 MiB。运行失败保留已生成文件，不自动再次调用。静态 SSA 仅检查名称、block/call 参数和结果类型，不是 Core 准入或执行。

原 step 文件固定 SHA256 为 `cf52f28121c2a37ea6ddbb54ee5e0074a1cd3c9d2f8f93321225fc3c710354b5`。其函数对象需完整相等；新 wrapper 的控制流、八参数 ABI 和调用都需要新资格，旧 step 成功不能代替本模块成功。

## 后续资格合同：当前未放行

拟复用既有正式 HIA 入口，仅一次 candidate emission、一次 evaluation，baseline 与 candidate 为同一新产物，0 adoption。预算不超过旧 interval 事件：native 60000 ms、整个正式任务 3600000 ms、256 MiB、model token 0。正式调用前须把实际 context、工具合同、workload、Core/native artifact 身份与 root release 绑定；未满足前不发执行请求。

required claims 仅为 `core_admission` 和 `encoding_check`。旧 helper 含 `int.shr.checked`，既有独立 machine refinement 对该指令仍属 unsupported；本项不得把有限 oracle 通过改写为全域机器精化证明。编译器/Core/VM/native 实际调用数以后从正式原回执读取，不把测量的四个角色记录数当作四次底层执行。

完整 workload 含全部 expected。wire 仅删除 232 个正常 expected，保留 24 个 trap expected；输入、顺序、warmup=0、repetitions=1 不变。生成器必须验证 HIA 与 wire 各不超过 65536 B。复用原 interval 保存测量校验器，仅替换冻结 SHA、256/232/24 计数和输出 schema；后验校验必须逐字验证 wire 是原 workload 的唯一投影，逐行核对 context、参数、输出、trap、两份 native 身份与 VM Core 身份，四个角色全部通过才可报告固定案例资格。

后验校验仍使用既有一次 owner/子进程运行方式，拟保持 CPU 10/11 秒、20 秒墙钟与 256 MiB 地址空间。当前只准备校验源码；原 owner 原件/执行 envelope 在最终 release 前另行绑定，不创建平行的未审执行器。任何未取得或不确定的终态按 UNKNOWN 保存，不换 key 重发。

## 保存与结论边界

一次 /home 清空发生在源码准备期间。留下的 prepare_once 前半段与中断记录单独保存，丢失的两个源码重新准备并取得新 SHA；当时没有生成 HIA/workload、没有准备 claim、更没有 Core/VM/native/model 执行。本次所有新源以当前 manifest 为准，不伪装成已丢失源码的原字恢复。

完整准备包须保存 Library；之后 root 逐源审阅并给一次正式执行授权。证明的数学结论仅适用上面的完整整数 J、固定 D/U/U′/η 与有界首版域。它不证明实际神经网络权重编辑、全局 NDU 改善、性能提升、完整 i64 gain 域或相关多步规划最优性。
