# 原生 HIA 正支持可达闭包：资格范围与手工界限

该组件读取冻结 DAG 和同一候选保存的完整 Actor 动作，只输出可达状态位图。它不计算网络输出、动作价值、teacher 优势、NDU 或概率归一，亦不求解浮点 ridge/QP。Python 只负责固定数据编码、原始 JSON 来源绑定、编译/ABI 调用和证据比较；图的验证及可达传播主体是 `positive_reachability.hepta` 的原生机器码。编译使用固定 0ff780f 的 52 个唯一文件的原始闭包（已包含原项目 marker）；所有 `HEPTA_HIA_*` selection 为空，要求实际 implementation SHA 等于原已核验值。

## 先验证、后写出

public 函数在输入不足 64 字节时直接返回，不读取 header。读取常量长度 header 后，先检验 metadata，再检验 `1≤N≤4096`、`E≤16384` 与 `root<N`。只有随后才计算 `64+40N+24E` 和 `(N+7)/8`。前者最大 557120，后者最大 512，所有中间量都远小于 u64/usize 上界。输入/输出精确长度吻合之后，才逐一读取 node。

每个 node 完整检查 action、mask、tick、CSR 连续性与上界。结束时最后 CSR end 必须是 E。所有 node 都已通过后，才逐边检查 child 的范围和 child tick，避免用尚未认证的节点元数据形成读取地址。

每条边，包括未选择动作与不可达节点的边，都要检查 action∈{1,2,3}、源 mask 合法、`source<child<N`、child tick=source tick+1、每源 `(action,child)` 严格递增。这个唯一性等价于拒绝重复 `(source,action,child)`；不按概率大小合并或丢边。合法 continuation action 至少存在一条边。原实际 JSON 中有 24030 行需纯排列排序，所有边及概率词保持原值。

F64 位检查只看指数、符号和 magnitude。指数全 1 的 NaN/±Inf 拒绝；非零负数拒绝；±0 都被接受且不传播；正 subnormal 与最大有限正数都传播。仅有零质量的行对本图算法可合法，不被宣称为有效环境概率行。科学原件每个合法行的 exact Fraction 和为正；Exporter 逐边保存 raw Fraction、其除以行和后的 Fraction、重建 F64 词和正支持相等证据。原始文件保存的是 JSON 数值，并非早先已有二进制概率词文件。

所有验证成功之后才首次写输出：清零、设置 root，再按节点升序传播。输入是严格向后的拓扑边，因此处理节点 i 时，所有能从较小节点进入它的正边已经被处理；若 i 可达且其实际所选动作非 terminal，正边的 child 恰好加入可达集。归纳得输出等于 root 沿所选正边的最小闭包。terminal 0/4/5 不遍历任何 continuation 行，即使有其它合法但未选动作。位索引始终 `<N`，所以尾部 padding 清零后保持零。

## 内存与停止界限

node 最大读取地址是 `64+40(N−1)+32`，加读取宽度 8 恰等于 edge base；edge 最大读取地址是 `base+24(E−1)+16`，加 8 恰等于输入长度。输出访问是 `floor(i/8)<ceil(N/8)`。移位前 action 已在 0..5 或 1..3；输出移位是 i mod 8；所有除数为固定非零常量。

外层 node/edge/propagation 计数器都从 0 单调增至 N。CSR 连续使整图 edge validation 总访问 E 条；每节点 propagation 至多遍历自己的 CSR 行，因此全程至多再访问 E 条。无递归，无图大小控制的分配；fill 最多 512 字节。时间为 O(N+E)，额外内存为固定调用帧与输出位图。该手工结构论证不是后端 refinement 证明，也不是 native VM fuel 证明；原编译器的任意有环程序静态预算器仍不提供统一有界证书，实际资格受单 CPU affinity、每进程 60 CPU 秒及每进程 512 MiB 限制；ld 另有 30 秒调用期限，整个资格进程组有 90 秒外部墙钟限制和 2 秒终止宽限。不声称进程组总 CPU 预算为 60 秒。

原 borrowed-byte ABI 检查每范围≤1 MiB、非空 null、地址加法溢出、图/可写输出重叠，再进入 Core，ABI 错误放高 32 位，Core 状态在低 32 位。数值检查不能证明任意指针的分配来源或 liveness。对于有效 accessible 同步借用、图与输出不被外部并发修改、没有中途异步 kill/trap 的调用，所有有意 ABI/Core 拒绝均发生于首次写出前，完整输入和输出不变。不能将这一承诺扩展到任意野指针、敌对并发 raw FFI 或在已开始写出后杀进程。

## 预声明资格清单

固定 388 调用：322 个原实际图，加 9 个手工正例与 57 个拒绝例。正例涵盖 terminal、diamond、±0、正 subnormal、最大有限值、全零行、root 8 的非整字节尾 padding、N=4096/root=4095、N=4096/E=16384 精确最大输入。负例清单与逐案期待状态见 `FIXTURES_FROZEN.json`。输入与输出都加 32 字节前后 canary；普通负例完整输出填充 0xA5 并比较全 allocation，alias 例额外以完整 graph snapshot 证实实际别名输出未写。非法指针例只让原 ABI 数值 guard 拒绝，不在 Python 中读取该伪造地址。

原 161 世界、71433 状态、322 law、155240 边的原件和完整 saved actions 都以科学 manifest 核对。独立 Python stack/set oracle 直接遍历原未排序 JSON 正边，逐集合比较已保存的候选可达集。原生结果将与冻结位图逐字比较。此次不重新调用 Actor、不生成世界、不计算策略价值、不增加质量样本或统计 slot；任何成功只关闭这个可达组件的固定软件资格。
