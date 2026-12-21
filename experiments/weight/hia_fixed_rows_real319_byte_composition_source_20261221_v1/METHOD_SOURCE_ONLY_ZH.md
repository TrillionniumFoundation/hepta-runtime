# 固定 real319 行构造器与已保存原生链的字节接合方法

## 当前状态与来源

本版仅为 SOURCE_ONLY。新入口、宿主封套、完整协议、实际主机和唯一请求尚未冻结；没有新的目标导入、数值参考、ELF 加载或原生调用。旧 36、18117、9093 均不重跑。执行环境离线后，三份核心源码从保留的提交文本重新整理为本目录的规范文本；这些 Git 字节不冒称与此前磁盘草稿同 SHA。先前 METHOD 写入报错，是否留下部分本地文件未知。本目录文稿是新的完整源码文稿。

复用已经完成的 fixed-row V2 资格 ELF：38,432 B，SHA256 02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739。其运行仓库原提交为 c8c793939c697648255ab0bedc6141b8d73e0c6c；保留原 V1 首次调用的完整 MXCSR 失败和 V2 的零 child 保全字段错误，不能把历史改为一次成功。

本次拟解决的最小缺口是：真实保存 H48 与原 563a 的完整 Q147，经过已资格 HIA 行构造器后，其完整 products、prefixes、6Q、竞争者及阈值，是否与既有保存页逐字一致；并把这些实际输出与此前已经返回的 inverse-add/H26 输入输出逐字接合。它不是一次新执行的全部原生流水线，也不证明完整 planner、模型 body 或 NDU 质量已经原生化。

## 1. 参数、隐藏表示与完整六分数

共同参数父为 gzip SHA256 563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86。其 147 个 F32 存储字保存在 588 B 原件，SHA256 4646d3717b4f1564a9dc91cdd11b5534aa04f5542b5a420fbfc18b92daf2fa8b。新 adapter 仅按整数位规则精确升格到 F64，保留正负零；不再次解析十进制参数或求舍入点。

H48 来自已完成 e6 原 Actor 的同一次 tanh 返回对象，319 × 48 个 F64 字，SHA256 9ddbf252b21a1d1268279c99503bfc33693d146a2885f702a83f73f9a30dd556。原捕获 checkpoint 为 e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4；对应 world gzip SHA256 f9f118b5931dd7f1e57854c8b02893d08b9fe9657cd6a95c60bc84fc6b67206f。现成来源门绑定两模型非 Q 结构及原数字 lexeme；不宣称整个 JSON 的空白、键序或拼写原字相同。

all147 的 shared147_inverse.py / software_backend.py 对原 563a 的每个 Q 行执行 48 次软件正确 RN64 乘法，再从 +0 开始执行 48 次顺序加法，最后单独加 bias，共 49 次加法。保存页的 Q1、Q2、Q3 是这一计算的结果，不能拿原 e6 forward 的 Q1–Q3 替代。STOP、Call、Put 则逐字来自同次 e6 的 FORWARD50 对应槽 0、4、5；完整 6Q 是这两部分的明确组合。

软件算术的 RN 语义由其整数/有理实现给出，不依赖调用者 BLAS 或 fenv。原 e6 捕获的资格绑定 FE_TONEAREST，但原报告明确 global_DAZ_FTZ_qualification=false；本次不能把该历史来源提升为全环境证明。新 HIA 调用的 RNE、FTZ/DAZ、exception masks 及全 MXCSR 保持门须独立执行并计费。

原 producer 的 59 个输入共 3,645,400 B 全部绑定。独立 binder 读取实际本地 PROCESS/ENTRY/RESULT、原完整协议及原件，不调用硬编码旧 key 的入口，也不伪造云 attestation。原 cloud UNKNOWN 对象保持原状态。

## 2. 保存页已有哪些数据

10 个 STATE 页覆盖原顺序的全部 319 状态，每个状态 28,416 B；其中 4,096 B 共享区和 95 × 256 B 的非空参数族记录。页、状态、geometry、H48、world mask 均按原完整 SHA、长度和显式字段复核。

共享区保存完整 6Q、H48、三个 Q 行的 48 products、49 prefixes、竞争者、合法位、阈值及需要的 suffix。新 adapter 从这些原字序列化期望结果，不重做 dot、RN 加法、竞争者求极值、inverse-add、midpoint 或 F32 投影。bias 直接取同一输入 Q147 的第 48 项；strict 位按既定 first-legal 索引关系由结构字段给出，不伪装原页中另存了该位。

存在 957 个完整行缓存、192 个需要竞争阈值和 suffix 的行、30,305 个族记录。末尾保留区必须全零；数值负零与整数分子负零分别处理。资格域继续要求有限 H 且 |H|≤1、有限 Q/fixed 且绝对值严格小于 2^500、STOP 原字 +0。非法输入在新目标调用之前拒绝，不补出未保存的值。

## 3. 拟新增的一次原生调用

仅调用 hia_fixed_q147_rows_v1 一次，N=319，first=0，total=319，generation=0。三 buffer 为：

| 对象 | 完整声明字节 |
| --- | ---: |
| input header + Q147 + 319 state input | 134,136 |
| trusted header | 256 |
| output header + 319 state output | 832,016 |

五个 header commitments 拟分别绑定完整 563a checkpoint、保存 H48、原 world、实际 all147 RESULT 和新协议。具体主机、输入路径和协议 SHA 要在正常环境恢复后冻结，不能以当前文稿代替最终请求。

目标按其原顺序计算 45,936 次乘法和 46,893 次加法，并构造固定完整 6Q/mask 下的竞争阈值。保留原三 disjoint mappings、两输入只读、完整 output/canary、完整 u64 返回。一次调用前后的 fenv 窗口沿 V2 已修正方法：所有文件事件、计时、参数构造放在窗口外；不得通过只比较控制位而放宽全 MXCSR 门。

若任何返回、输入/输出页、fenv 或保存字节门失败，保留实际全部页与失败前缀并停止。正常数学比较失败不得被提升为成功；未知执行不得重放。当前没有请求获准，也没有 child。

## 4. 与已完成 18117 inverse-add 的字节接合

不加载旧 inverse ELF，不重做参考。读取其已保全 5 个 CALLS 物理页，在原 protocol/RESULT/LAUNCH/COMPLETION 全身份下，逐一比较原 18,117 条实际记录：

- 192 个 bias 逆穿：t 取新行阈值，c 取同一 bias，q 必须等于原 suffix[47]。
- 9,024 个 product suffix 逆穿：原 feature 47..1，c 取新实际 product；后继 t 必须等于此前已保存的实际 native q。
- 8,901 个 prefix 逆穿：t 必须等于同一 suffix 的实际返回，c 取新实际 prefix，q 等于该族已保存 cut。

完整 17,925 次实际 suffix 依赖均通过原返回字串接，不用宿主重算后伪装 native 返回。原记录的完整 SHA 和状态 SHA 纳入每条新 join 记录。原工作区全文属于已绑定旧原件；本次不声称重新做过 18,117 份独立工作区数学参考。

每条新 join 为固定 128 B，含 ordinal/state/row/phase/feature/t/c/q 和两个原件 SHA；64 B 页头后总 2,319,040 B。所有旧记录必须正好消费一次。

## 5. 与已完成 9093 H26 投影的字节接合

不加载旧 H26 ELF，不重算投影或 midpoint。每个保存族的 N 为 203 B magnitude 加独立 sign，原字补 5 个零字节到 26 limbs，禁止截断。D 仅从原 H 的 F64 存储字按精确整数编码形成：

- subnormal H：D = 2 × fraction；
- normal H：D = ((1<<52) | fraction) << raw_exponent；
- bias：D = 2^1075。

这是 8,901 个 product 与 192 个 bias 的宿主字编码，不是零开销。负 H 的保存 N 已经按原 producer 反射；新代码不能再次取负。control bit0 是分子 sign，bit1 是 closed，bit2 是 LE。常量/非法/only-target 分支不发送 D=0。

按原 9,093 个实际 frames 全部核 input480、output64、workspace1040、全 u64 返回、原 interval 和同一状态族身份。N 的原 midpoint 生成仍是宿主步骤：本次只绑定其确实由既有已执行 producer 输出，不把这一缺口描述为新原生资格。每条新 join 为 128 B，总 1,163,968 B。

## 6. 不依赖压缩率的保全上界

完整输入/期望/实际 mmap frame 各 974,912 B：64 B frame header，135,168 B input mapping，4,096 B trusted mapping，835,584 B output mapping。三份合计 2,924,736 B。

| 必保主体 | 字节 |
| --- | ---: |
| 三份完整 mmap frames | 2,924,736 |
| 全 18117 join | 2,319,040 |
| 全 9093 join | 1,163,968 |
| 主体合计 | 6,407,744 |

每件都小于 4 MiB。拟 worker 总输出上限 8 MiB，给结果、事件、来源索引、完整失败状态留 1,980,864 B；完整父收集上限 16 MiB。最终冻结须逐文件给定 metadata cap，含异常前缀且不依赖 ZIP 压缩比例。父归档文件上限与 child 4 MiB FSIZE 分开处理，不能继承小文件限制后再写大归档。

旧完整原件、协议、来源及成本通过不可变引用保留，不复制成新 native 调用，也不从 scalar 摘要数值重建原页。当前离线未做新的完整原件收集。

## 7. 资源与计数草案

沿当前已资格普通本地监督器设计，拟每进程 CPU soft/hard 45/46 s，采样和最终 parent + wait4 child 总 CPU ≤45 s；AS 1 GiB，child FSIZE 4 MiB，core 0；worker alarm 55 s，parent 正常监督 wall 60 s，外层 70 s。收集阶段若取消 alarm，只能记录其真实 wall，不能声称由已取消 alarm 提供硬截止。最终父源须完整审阅，不把草案当已证明成本。

拟新增计数：1 row ELF load、1 target intent/return，0 helpers/旧 inverse/H26 调用；6 fegetenv、2 fesetenv，3 mappings、2 mprotect、3 closes。source_text/parse/verify/emit/link/reference/modelbody/Actor/DP/training/部署均 0。完整旧原件读取、SHA、整数升格、D 编码、接合及 I/O 的 CPU 分阶段实记。

一次真实行计算通过后，也只增加固定 saved319 上的机器行构造与历史输出接合证据。完整147 planner、其全部控制逻辑、全 Actor、NDU 最优、策略质量改善、live MCP 和生产资格均不由本实验给出。

## 8. 冻结前剩余工作

恢复可用普通执行环境后，先将本 Git 规范源码与本地旧草稿分别保全，真实核对现存原件和权限。完成新 worker、独立父监督器、after-only 原字 checker、完整输入/输出清单、实际主机身份和唯一新 key/request；再由根节点审阅准入。不得执行旧 reader 假冒本次，也不得用额外探针替代本请求的真实首次调用。
