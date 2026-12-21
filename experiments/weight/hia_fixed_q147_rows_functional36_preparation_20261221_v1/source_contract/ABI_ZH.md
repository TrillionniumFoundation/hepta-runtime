# 固定 Q147 行构造器 ABI v1（SOURCE_ONLY）

## 状态与用途

本版是新的研究入口 hia_fixed_q147_rows_v1。源代码尚未生成 HIA 文本、编译、调用参考或原生目标，也没有实际 checkpoint 输入。它拟从固定 Q147 参数原字及 H48 构造原生产器所需的产品、前缀、六动作分数及竞争阈值。旧 48 / 9093 / 18117 的实际资格保持独立；本版不重新执行这些调用。

实现使用已保存原研究编译器52件的 f64.bits.mul.rne / add.rne。该研究 profile 与当前安装的整数/布尔 scalar live profile 不同。没有部署、注册或修复 live 服务。完整机器精化证明未由这次有限资格替代。

## 外部入口及平台

唯一选定 foreign-buffer 入口：

    hia_fixed_q147_rows_v1(input_ptr, input_bytes,
                          trusted_header_ptr, trusted_header_bytes,
                          output_ptr, output_bytes)

HIA 中为三个 readbuf/readbuf/mutbuf 参数、结果 u32；SysV x86_64 展开六个 uintptr/usize 机器参数。本版 usize=64，Linux、little-endian、x86_64。宿主必须以完整 u64 读取返回，要求高32位为零后再判断低32状态。所有三个缓冲区须由宿主保证完全不相交、输入在调用中不可变、对应只读页和写权限正确。header 与 input 相等本身不是来源认证。

三个内部 helper：

- fixed_row_validate(readbuf,usize) -> u32：全部行域检查。
- fixed_row_cache(readbuf,mutbuf,usize,usize) -> u64：48产品、49前缀和末尾偏置。
- fixed_row_competitor(mutbuf,usize,usize) -> u32：读取完整6Q后选择固定竞争动作。

这四个 HIA 函数的实际机器导出集合必须在将来编译时全表核对。计划仅选定目标 buffer 入口，不将 helper 当额外实验；若 emitter 出现额外公开符号，须先显式核对契约，不能忽略。

每个 foreign buffer cap 固定1MiB；N 为1..319。最大 input=134136B、trusted=256B、output=832016B。正常输出没有外部 workspace。

## input

所有字为 little-endian u64，浮点数以 IEEE binary64 原始字存储。

| header偏移 | 内容 |
|---:|---|
| 0 | magic 0x3130575258494648 |
| 8 | version=1 |
| 16 | N |
| 24 | state_input_bytes=416 |
| 32 | Q_words=147 |
| 40 | word_bytes=8 |
| 48 | first |
| 56 | total，1..319且first+N<=total |
| 64..95 | owner/研究执行主体 commitment |
| 96..127 | 完整 checkpoint commitment |
| 128..159 | body及数值 profile commitment |
| 160..191 | 完整 H / fixed values / masks / ordered axis commitment |
| 192..223 | 问题及接口合同 commitment |
| 224 | generation |
| 232 | arithmetic profile version=1 |
| 240,248 | reserved=0 |

trusted_header 必须恰256B且与 input 前256B逐字相等。上面五项 commitments 和 generation 必须由宿主从完整真实原件独立绑定；在合成资格中它们仅是明确标识的固定合成身份。

header之后147个 literal binary64 参数：三行各49字，前48权重、最后偏置。不自动转换F32，不接受一个新模型冒用旧完整 checkpoint SHA。将来563a实际接入须另外证明这些字恰等于原父F32参数的精确提升，并绑定非Q、H和终端的原始来源。

接着 N 个416B状态：

| 行内偏移 | 内容 |
|---:|---|
| 0..383 | H48 |
| 384 | STOP（必须原字+0） |
| 392 | Call |
| 400 | Put |
| 408 | legal_mask，1..63 |

每个参数含偏置以及 Call/Put 必须满足绝对值严格小于2^500；每个 H 的绝对值不超过1。由原字幅值比较直接拒绝 NaN/Inf。±0 可作为权重/H/Call/Put。mask使用完整u64范围判断，不截去高位。

## 计算顺序

对每行 r：

    products[k] = RN64(Q[49*r+k] * H[k]), k=0..47
    prefixes[0] = +0
    prefixes[k+1] = RN64(prefixes[k] + products[k])
    score[r] = RN64(prefixes[48] + Q[49*r+48])

使用每一步单独 RNE、渐进下溢；无FMA、BLAS或不同归约顺序。完整6Q依次为 STOP、score0、score1、score2、Call、Put。

target=r+1。在所有 legal 且不等于 target 的动作中，按0..5递增扫描，只有分数严格更大才替换 competitor，因此并列保持先合法动作。数值比较合并±0，但保留产品/前缀/score本来的零符号。

若 target非法，仍记录实际固定 competitor，但没有threshold。若target是唯一合法动作，competitor=NONE，也没有threshold。否则：

- target<competitor：threshold取竞争分数原字，可能是−0。
- target>competitor：threshold取竞争分数的下一个不同数值 binary64；±0均上移至正最小subnormal，负最小subnormal上移至规范+0。

该 threshold 表示 variable target score >= threshold；此处生成的是 score threshold，尚未计算 inverse-add、乘法投影或 allowed-set 区间。

## output

输出header64B八字依次：

    output_magic=0x3154554F57524648, version=1, N,
    state_output_bytes=2608, output_header_bytes=64,
    first, total, done=1

done 是全部输出写完后的最后一次 store。所有拒绝在第一次 output store之前。若未知异常发生在输出初始化后，不得把部分页或未返回调用当完成；本版不制造异常进行实验。

每状态2608B：

- 前64B：global_index、legal_mask、完整Q0..Q5。
- 随后三行，每行848B：

| 行内偏移 | 内容 |
|---:|---|
| 0 | row=0..2 |
| 8 | target=row+1 |
| 16 | competitor=0..5；NONE为u64MAX |
| 24 | target_legal，0/1 |
| 32 | threshold_present，0/1 |
| 40 | threshold原字；不存在时0 |
| 48 | strict，0/1；不存在时0 |
| 56 | reserved=0 |
| 64..447 | products48 |
| 448..839 | prefixes49 |
| 840..847 | bias原字 |

合法输出每字均被定义。它没有把 scratch、未实现的 suffix 或区间填成成功结果。

## 返回及拒绝顺序

| 低32状态 | 含义 |
|---:|---|
| 0 | 成功；还必须核完整u64、done、全页、来源和进程终态 |
| 1 | magic/version/stride/profile/reserved错误 |
| 2 | header长度、N/axis或精确输入输出长度错误 |
| 3 | trusted_header任意字不一致 |
| 4 | 参数域错误 |
| 5 | H、STOP或Call/Put域错误 |
| 6 | mask错误 |

首先检查可读header长度，然后header固定字段、N/axis、精确长度、全32字binding、147参数、每状态逐H/终端/mask。每一状态先H再终端再mask；先前状态的错误先返回。拒绝的完整 output 必须与初始字节相同。wrapper层错误单独保留，不能压成某个数学拒绝。

## 数值环境及已有链的边界

研究 SSE2 lowerer 每个乘/加保存完整MXCSR，安装0x1f80（RNE、DAZ/FTZ关闭、异常屏蔽），完成后恢复原MXCSR。资格宿主必须先核实际平台/fenv布局，并保留调用前后MXCSR及恢复回执；不能把这说成跨平台32B fenv逐字不变。输出算法不依赖宿主Python float。

connect_saved_inverse.py 是未运行的字节连接：要求新构造的完整6Q、mask、产品、前缀、bias、竞争阈值等于同一原563a/all147保存缓存，检查192首suffix、9024后续suffix、8901prefix所用addend，再交还同一个18117请求tuple。后续阈值仍由已资格、原字不改的 ChainProgress 消费此前实际 native 返回；本版不重算宿主inverse，不运行旧链。实际来源与真实新构造器结果仍须将来独立绑定，不能用 caller 布尔完成这一层。
