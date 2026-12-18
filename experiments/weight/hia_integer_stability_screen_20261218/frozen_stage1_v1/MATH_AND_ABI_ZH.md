# HIA 34-limb 保存分数稳定性筛查：数学、ABI 与资格范围

当前状态：源码已写入并仅生成文本、解析 Python AST。未执行新 fixture、BigInt
oracle、HIA 编译器、解释器、原生核、模型、优化器或价值 DP。后续执行必须绑定一份
单次冻结封套。既有 MCP 与 71,433 状态 dot 资格不在本轮重复。

## 1. 与现有 Rust 精确筛查相同的谓词

参照 `src/mcp/weight_saved_head_exact.rs`，完整源 SHA256 为
`28c79fd187c9c3f9d98d0b31117f350556bef22650b5c9de9a2e98a743ff4fd3`。
输入是父版与候选的各 147 个有限 F32 权重字，以及每行六个有限 F64 保存分数字
和非空六位合法动作 mask。三个可编辑动作是 1、2、3；动作 0、4、5 的误差为零。
每个可编辑 head 有 48 个权重和一个独立 bias，保存为 49 个参数。

令 `G = 2^53 - 100`。F32 实值乘 `2^149`、F64 实值乘 `2^1074` 均为精确整数。
对每个可编辑动作，按 F32 整数单位求：

```
Lold = sum(abs(parent_j))
Lnew = sum(abs(candidate_j))
D    = sum(abs(candidate_j-parent_j))
E    = D*G + 100*(Lold+Lnew)
```

先选六个 F64 数值中的 first-legal-argmax `w`，正负零视为相等。对合法对手 `a`，
比较 `left = (score_w-score_a)*G` 与 `right = (E_w+E_a)<<925`。当 `a<w` 时必须
`left>right`，当 `a>w` 时允许 `left==right`。这精确保留索引优先的合法 tie。
不把可编辑但参数未变的 head 误差清零；其旧、新两侧 roundoff reserve 仍存在。

这是充分稳定性谓词。旧 dot 误差已获资格、H 来源、全 checkpoint 与 terminal 来源、
mask/corpus/generation 绑定仍由外层 owner 检查。本核不读取 H、不做 dot、不验证 NDU
质量；`stable=false` 只表示该充分条件未决定。

## 2. 全有限输入域的逐中间量位宽证明

最大 F32 单位整数绝对值为 `M32=(2^24-1)*2^253 < 2^277`。每个 49 项范数
`Lold,Lnew <=49*M32 <2^283`；`S=Lold+Lnew <=98*M32 <2^284`；由三角不等式
`D<=S`。因全部数非负，

```
E = D*G+100*S <= S*(G+100) = S*2^53 <2^337.
```

两个 E 的和 `<2^338`，再左移 925 位严格 `<2^1263`。计算 E 时中间量
`D<<53 <2^337`、`100*D <2^291`、`100*S <2^291`，最后相加受上述 E 界控制。
预计算六个可能的单 head /双 head RHS 后才左移；不先把 E 移位后再扩大中间域。

最大 F64 单位整数绝对值 `<2^2098`。两个有限数的非负差 `gap<2^2099`，于是
`gap<<53 <2^2152`、`100*gap<2^2106`，相减得到 `gap*G`。先检查实际数值顺序
`score_a<=score_w` 再取有符号数差的绝对幅度，避免错误的负 gap 被当正数。

乘 100 用 `(x<<6)+(x<<5)+(x<<2)`，每个正的部分和不超过 `100*x`。乘 G 用
`(x<<53)-100*x`，被减数不小于减数。幅度相加、相减分别用两级 `u64` wrap 与
显式 carry/borrow；最顶层非零进位/借位一律返回内部失败。原地左移先检查所有被
丢弃的高 limb 与部分高位，再从高位往低位写，源值不会提前覆盖。

因此 **34×64=2176 位足够覆盖每个中间量**。35 limbs 只是多余预留。此界不依赖
当前模型值小，也不使用某次结果观察到的最大值作为普遍上界。符号只保存在原始
IEEE word/布尔值中；34-limb 向量始终是非负幅度，没有另减一个符号位。

### 既有移位指令的准确语义

本实现确实依赖 `int.shl.checked` 只拒绝非法 shift count，而不拒绝左移时丢失的
单个 u64 高位。冻结编译器 `hepta/hia_program_native.py` SHA256
`314616a776305c79934237f00b286e1c9b025f9d6c0022b3d85ee9b5fa462315` 的 382–386 行：
先加载输入和 count，比较 `count >= WIDTHS[typ]` 并拒绝；随后发出 x86 `shl`/`shr`，
调用 `narrow_result(typ)`，无 overflow 参数或丢位拒绝。34-limb 代码自行在任何写入前
验证整个大整数的高位丢失，把 u64 跨字 carry 通过相邻 limb 的右移/OR 拼接回来。
若换编译器必须重新验证该语义；本轮不把 checked 名字当作证明，也不修改此后端。

## 3. 固定工作区与 wire

采用已有 `hepta.hia.program.v9` 整数、字节 buffer 和分支指令，不增加生产 opcode。
唯一导出为 `hia_f32_f64_stability_screen_v1(readbuf,mutbuf)->u32`。直接机器码中的
整数控制与算术由 HIA 编译；`buffer.fill` 的普通内存清零仍使用后端既有 C memset。
没有 Rust/Python BigInt 数值回退，没有浮点指令或动态数值堆分配。

| 区域 | 字节 | 内容 |
|---|---:|---|
| header | 64 | 八个 LE u64：magic HGAMMA01、version1、N、147、6、56、4080、0 |
| parent | 1176 | 147 个 F32 raw word，各用一个高 32 位为零的 u64 slot |
| candidate | 1176 | 同样的 147 个 F32 raw word |
| rows | 56N | 每行 mask u64 与六个原 F64 raw word |
| output result | 2N | 每行 action u8、stable u8 |
| output scratch | 4080 | 15×34×8 字节固定工作区，成功返回前全清零 |

`1<=N<=4096`；输入 `2416+56N<=231792`，输出 `2N+4080<=12272`。显式借用 ABI
bound 为 262144，保留原后端 MAX_EXTENT=1MiB。工作区可能不是 8 字节对齐，使用的
LE byte-buffer load/store 原语支持此情况。所有 15 个 slot 恒为 272 字节、不重叠。

slots0..2：三个 E；slots3..5：三个双 head E 和；slots6..8：Lold、Lnew、D；
slots9..10：两数幅度；slot11：差/范数和；slots12..13：乘 100 临时值；slot14：LHS。
进入行处理前 slots0..5 已按 925 位缩放，只读；每行工作只复用 slots9..14。
内部函数每次只借用同一 buffer 一次，offset 是整数，不制造第二个可变借用。

## 4. 先验拒绝、内错与结果承诺

先验证 header、精确双 buffer 长度和 N，然后验证全部 294 个 F32 slot，再验证全部
行的 mask 和六个 F64 字（包括非法动作的分数）。全部成功后才写出第一个 output 字节。
非法头返回1；长度/N返回2；mask返回3；F64非有限返回4；F32非有限/高字返回5。
借用 ABI 仍分别拒绝 extent、null、地址 wrap 和输入/输出重叠，状态占高32位。

上述所有先验拒绝要求整个 output、input 与 canary 不变。内部 carry/borrow、shift
overflow 或不可能的比较状态返回7；这种意外实现错误可能已写 scratch/部分结果，
调用方必须丢弃整个输出，不宣称所有内部失败也保持 output 不变。成功时每行只含
动作0..5和stable0/1，完整 scratch 清零，input/canary 不变。

## 5. 预声明的一次资格范围

第一阶段拟单次 assembly1、emit1、link1、82 次 native 调用：14 个正批次共9234行，
68 个拒绝。包含全部64种正负零模式×63 masks、有限边界值、未改非零 head、单/双
head 精确相等的 strict/weak 分支、最大 F32 范数、100 个指数对应的双向 borrow 链，
以及4096行各5个完整比较的最大批次。拒绝包括末行非法值和非法动作槽 NaN。
fixture 源码及声明计数已冻结到审阅源；实际 oracle/输入构建将在批准的 worker 内
执行并先完整写出 INPUTS_FROZEN，再允许首次 assembly/native。现在未运行 fixture。

精确相等 fixture 的三个 F32 raw words 为 `0x0f7fffff,0x037ffffc,0x1c`，其单位和
恰为 G；单 head 的 gap 为 `2^-96`，双 head 为 `2^-95`。这是 ABI 整数比较控制，
不称零父 head 真能产生该非零旧 continuation score。

初步资源封套：一个固定 CPU，child 硬 CPU60秒、AS512MiB，父进程单独 CPU10秒，
总 wall90秒（再给终止收据最多5秒），每文件16MiB；失败/超时/未知保留且不自动重跑。
源码、fixture定义与资源协议获 root 审阅后才执行。第二阶段完整 D/T 保存
稳定 mask 对账需另冻输入和预算；拟复用同 ELF、0新Actor/DP/dot oracle/优化/编译。
第二阶段尚未获执行授权，本轮不能先宣称替换现有 MCP BigInt gate。
