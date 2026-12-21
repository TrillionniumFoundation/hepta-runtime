# HIA midpoint cut / rank aggregate：40 项实际功能资格

## 结果及范围

固定的 24 项 midpoint-cut 与 16 项 rank-aggregate 已由根节点唯一派发，正常退出 0。40 次独立参考与 40 次原生目标全部完成，完整 u64 返回及高32位、输出/工作区/整页哨兵、调用前后和恢复后的浮点环境全部通过。原生与参考的两条完整帧流各 513,024 字节，逐字相同，SHA256 均为 `69258339238ef603b76a5826a1352bf73a5e4646f5863442fd79ac35489028d7`。

本次复用首轮已成功构建的同一 ELF，没有重新生成、汇编、验证、发射、编译或链接。首轮的导入集合检查失败完整保留；新资格用独立请求和 claim 完成原来尚未执行的40项，没有重放首轮目标。

这闭合两个原语的固定功能矩阵。真实9,093条投影所用 q 范围、真实 N 生成及全局聚合的数据接口、全规划器、全输入机器精化证明、live MCP 支持、模型质量/NDU与生产采用均仍未由此取得。319-state 最大例是合成资格例，不是此前真实319状态实验的重跑。

## 两个原语实际覆盖

| 入口 | 目标调用 | 成功返回 | 预定拒绝返回 | 主要内容 |
|---|---:|---:|---:|---|
| `wsp_midpoint_cut26` | 24 | 14 | 10 | ±0、正负最小 subnormal、minnormal、幂次边界、负 H 反射、最小分母、bias midpoint、26-limb 高位、H=0 的全/空域、尺寸/header/有限域/rank 拒绝 |
| `wsp_rank_aggregate` | 16 | 9 | 7 | 首个严格收紧见证、局部区间补集、上下界冲突、空局部约束、目标非法常量、319条记录、完整记录预检和尺寸/顺序/allowed-set 拒绝 |
| 合计 | 40 | 23 | 17 | 全部返回与参考原字相符 |

cut 的有效输入要求 input/output/work 长度64/544/1040；q、prefix、H 和 rank 域均先做冻结检查。midpoint 处理保留 `prev(±0)=-minsub`、原 threshold 的 parity、负 H 的一次 N 反号和 bias 的未提前舍入差。aggregate 按原 mask 合同接收半线或其补集，完整验证全部 N 条记录后才写结果，最大 N=319，输出长度 `192+32N`。

三条帧流分别保存调用输入、独立参考和实际原生的完整页面，每条513,024字节，共1,539,072字节；40组 × 3 为120份完整帧。单帧最大28,800字节。实际成功 aggregate 路径的状态总数为338；参考内部 helper 1,926 次已嵌套计入参考成本，不能再与参考CPU相加。观测规范化 Fraction 分子最大1,584位、分母最大1,075位；这不是内部未约分临时量或全域容量证明。

## 原 ELF 与外部依赖

ELF `midpoint_aggregate.so` 为71,696字节，SHA256 `d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712`。实际导出三个符号：`ip_bitlen64`、`wsp_midpoint_cut26`、`wsp_rank_aggregate`。只调用两个目标入口；独立调用导出 scalar helper 的次数为0。

实际外部导入是 `abort` 和 `memset`，并非零外部 helper。首轮 harness 只允许 abort，而构建记录已声明标准 libc memory functions，因而在 factory/ELF load/target 前拒绝。源与固定 Core 的六个 buffer.fill 均为显式零值和已检查缓冲区长度；根节点对原 object 的只读反汇编观察到六处 memset relocation，也核到零值、buffer length 与 zero-length skip。V2 保留准确的两个导入，绑定原 libc/loader/libffi/解释器，正常执行全部原40例。

libc SHA256 为 `c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde`。V2 另以只读 maps 确认该固定 libc 文件的实际映射身份，没有新增 memset、dlsym 或 getter 探针。23条成功路径每次有两处 fill，46次 memset 是源码路径推导值，没有插桩观测，原结果明确 `native_memset_calls_instrumented=false`。标准动态链接/加载器/libc字节语义仍是运行时前提。

## 完整环境与计数

40组调用保留四种 caller rounding-mode 初态，每次完整 fenv 原字和 MXCSR 均核对：before=after，original=restored。实际162次 fegetenv、80次 fesetenv均正常返回；120个映射全部关闭，40次readonly设置正常返回。事件序列167条，连续ordinal；无 pending、无 cleanup、无自动重试、无未知执行前缀。

源码输入230行的前后字节检查完全一致；保留22个实际导入模块的来源记录，没有导入 hepta 编译器包。99份编译器源只用于已建产物的身份链，V2的 assemble/verify/emit/compile均0。ELF加载一次，factory一次，reference/target各40；Actor、DP、training、旧资格重跑和真实checkpoint调用均0。

## 成本与首轮失败

| 阶段 | Parent CPU秒 | wait4 child CPU秒 | 合计CPU秒 | Child wall秒 | Launcher终态前wall秒 |
|---|---:|---:|---:|---:|---:|
| V1：构建通过、导入集合门失败 | 0.347439097 | 1.743956 | 2.091395097 | 1.850647190 | 2.111868532 |
| V2：复用 ELF，40项通过 | 0.564009590 | 0.746398 | 1.310407590 | 1.673398115 | 2.132516138 |
| 两次已完成请求累计 | 0.911448687 | 2.490354 | 3.401802687 | 分开报告 | 分开报告 |

V2 reference CPU6,661,003ns、wall11,313,126ns；target observation envelope wall4,641,953ns，局部CPU读数0，表示低于该测量分辨率，不表示无成本。target envelope包含fenv观察和恢复，不能当纯kernel benchmark；参考和原生的计时范围不同，不报告加速比。V2 worker自身CPU657,822,519ns嵌套于wait4值内。after-only字节核验、打包与发布是额外工程成本，不冒充上述科学请求的免费部分或再次算术执行。

首轮V1：assemble1、verify3、emit2、compile1，版本查询和链接命令各一次；factory/reference/ELF load/target均0。完整原失败、claim与成本没有覆盖。首轮打包把claim目录误作单文件的纯保全错误也保留。V2 after-only自查首次把字面path映射与resolved path映射直接比较，因libffi符号链接而拒绝；原文件摘要相同。修订只按冻结的resolved路径/role逐230行核对，并保留首次检查源、失败工具原文和最小差异，没有重跑reference或target。

## 原件与持久保全

实际目录保存32文件，父manifest核29个payload共2,239,996字节（其余为manifest和最终终态）；两个claim文件另存。完整47成员包包含全部actual/claim、根准入/原工具/独立字节复核、完整V2准备包及完整V1失败包、after-only源和原失败记录。所有成员CRC及原字读回通过。

| 原件 | 字节 | SHA256 |
|---|---:|---|
| V2 `RESULT.json` | 7,881 | `776f73686e580defa91cf32c6d074847fef5b6b725aa202972354ec9efe93e50` |
| V2 `LAUNCH_RESULT.json` | 2,268 | `49377a6302e60c24149c39efe48a593b32a1f18b0679832ef5a5d63b54531047` |
| V2 `COMPLETION.json` | 403 | `ccdbf4d6d16b192ff2114887b06ead564920a8722150fc829d505b1d0cec0153` |
| V2完整实际包 | 1,945,751 | `9c6c0eabfb54abc5b6411fbaf3ce816c49182edb075bf96dfd12369f9ced46ee` |
| V2完整准备包 | 927,281 | `515b32ef62972c6c4344e492884c47aee6391c33edaf4efaa536f777d2f0c16e` |
| V1完整失败包 | 834,996 | `f10e4a3d31a06343e08061ff8e87700b68bd502c31e1b926596ee4245146983e` |

V2实际 Library：`libfile_fde3_f-2aa1b080940881919d0aed8bf6a075db_8da960a3c0b48191a74898256d846263`，v0；返回成功及本地xattrs均核验。完整来源与其他Library索引列在同批 `ACTUAL_LIBRARY_INDEX.json`。Git只公开明确白名单中的文本，所有二进制整页和ELF仍在完整Library包中，未用摘要代替原件。
