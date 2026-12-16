# Fresh32 原始输出容量与生命周期合同

状态：仅源码准备；未安装本扩展、未运行 55 项控制资格、未分配 provider、未执行 FREEZE、ENTROPY 或 EVALUATE。已有 resource-v2 的 18 项科学资格属于原科学源，不能冒充本扩展资格。

## 1. 需要修改的真实限制

原正式 Router 和 Colab adapter 都有 32 个声明 artifact 的限制；原 Router 的 collect 上限为 1 GiB。原科学 Evidence 的总记账上限为 1.5 GiB。因此仅声称 gzip 通常足够，不能保证收回全部原始证据。

本扩展只识别一个显式注册研究 release、一个 request id、qiqian 的既有身份摘要、CPU、600 秒 managed 上限及一件不超过 8 MiB 的私有输入 TAR。其声明集合固定为 64 件：61 个有序原始 USTAR 分卷、一个完整成员清单、一个 custody 收据和原输入 attestation。默认 release 仍为 32 件及 1 GiB；单文件 FSIZE 仍为 32 MiB。科学 31 文件、12 标签、11 模型、32 世界、单次熵及所有质量规则逐字不变。

科学 SOURCE_SEAL：4291 B，924a11da410b183bed5f2469725df76e6740a4156ee9466165dda81e1c7c0085。
科学 PROTOCOL：1c6b12a9954d3e06741bde4f2825c1108a6a160ca0fde840dd1ece87b07a8da9。

## 2. 保留范围与上界

以下不是对结果压缩率的估计。所有 gzip 原件作为字节保留，不解压、重编码或重新压缩。

| 范围 | 原件总上界 | 来源与执行前条件 |
|---|---:|---|
| 原科学 evidence 树 | 1600 MiB | 原记账1536 MiB，加最多一个写入中正常文件和一次 FAILURE 写入，各受32 MiB FSIZE约束 |
| 所有输入原件与恢复的旧阶段原件 | 24 MiB | 原输入TAR≤8 MiB、其精确提取内容≤8 MiB、全部历史绝对目录恢复内容合计≤8 MiB |
| 本次四个完整日志 | 128 MiB | 两个共享 transport 流及原 owner 的两个 science 流；各≤32 MiB |
| 全部控制原件 | 128 MiB | 原 owner 三件控制原件≤96 MiB；初始控制≤16 MiB；新增控制和请求≤6 MiB |
| 合计 | 1880 MiB | 1,971,322,880 B |

原世界输出结构为每世界26件、32世界832件，加32个生成前排重原件、11个模型、2 profile、2 schedule/receipt、3 root/group/audit、4 STARTED/RESULTS/MANIFEST/COMPLETE，共886件。若正常结束打印失败后又写 FAILURE，最多887件。此处含进行中单文件的上界依赖于原 Evidence 顺序写入和唯一 except 写 FAILURE 的控制流；不能推广到无限并行写者。

原 owner 只有三个控制文件、两个日志及 evidence 子树。任何其它 owner 文件都拒绝打包，不能通过过滤未知路径声称完整。历史阶段的日志是已经固定的输入原件，计入8 MiB历史原件预算，不再计入本次四日志。

成员数量采用更宽的上界：原输入TAR1件、提取内容≤1024件、历史恢复≤2048件，输入合计≤3073；evidence≤887；控制≤24；新日志≤4，合计≤3988，低于固定4096门。目录不作为归档成员。所有根显式给定、相互不嵌套，逐文件不允许符号链接、硬链接、特殊文件或路径逃逸。

完整 EVALUATE 输入必须在 ENTROPY 前验证可满足8/8/8 MiB预算。未来 FREEZE/ENTROPY实际原件尚未出现，故本源码不能替代那次精确尺寸/成员审阅。若不满足，应在取seed前停止，不放宽候选或丢弃历史原件。

## 3. 不依赖压缩的分卷证明

每个 USTAR 成员严格使用一个512字节标准header，成员对齐最多511字节。名称必须能用ASCII USTAR name/prefix编码，禁用PAX/GNU长名扩展。终止区至少1024字节，再按10240字节记录对齐。保守总header及padding为：

4096 × (512 + 511) + 1024 + 10239 = 4,201,471 B。

因此整个逻辑 USTAR 流最多：
1,971,322,880 + 4,201,471 = 1,975,524,351 B。

61 × 31 MiB = 1,982,857,216 B，严格大于上述上界，余量7,332,865 B。各分卷最多32,505,856 B，小于继承FSIZE33,554,432 B。即使分卷未使用也创建空原件并保存其空SHA，以固定64项声明集合。

打包按256 KiB读写块直接跨卷流送，既不生成完整TAR文件，也不把逻辑1.8 GiB流拼到内存。验证器以同样的顺序流式消费61卷，逐卷SHA、完整逻辑流SHA、逐成员原始SHA和canonical header全部核对；从不在本机写一个超过32 MiB的拼接文件。

额外为manifest保留4 MiB、custody receipt保留1 MiB、原输入attestation保留128 KiB。正式SDK的8 MiB是轮询终止阈值，短时间输出可越过它后才被终止。容量保证必须按继承FSIZE下两路各32 MiB计算；新profile的正式collect最多2048×16 KiB页/流，旧profile1024页保持。全部collect容量为：

1,975,524,351 + 5 MiB + 128 KiB + 64 MiB = 2,048,007,167 B < 2 GiB。

正式SDK的8 MiB轮询终止阈值未放宽；冻结payload应把所有依赖安装和科学原日志定向到上述共享文件，只向SDK输出有界控制摘要。若SDK输出越界，原SDK照常失败，不能把该计算当成完整可回收成功。

## 4. 内存和 HTTP 实际路径

不是将原上限整数改大后一次拉取2 GiB：
- 原 adapter 的 _refresh 对这个精确profile只保留已验证status/manifest，不再逐项抢先缓存全部artifact正文。其它profile保持原逻辑。
- 正式 Router.collect 顺序调用原 fetch，每次一卷≤31 MiB；fetch与CLI回传的是路径/长度/SHA元数据，不在H stdout或最终JSON中返回正文。
- 原 ContentsClient 每次HTTP JSON/base64响应上限仍是2×32 MiB+1 MiB，严格base64解码及SHA门不变。可能存在一卷的多份Python/JSON/base64临时拷贝，但没有全部归档的列表或base64拼接。
- 原 SDK cache 与最终收集目录可能各保存一份。因此收集端需要至少4 GiB观察到的可用空间。观察不等于磁盘预约。
- 原 Router 仅对两路SDK日志做小块拼接；其原profile8 MiB终止阈值保留，实际日志按32 MiB硬文件界完整收集。新stream verifier的缓冲≤256 KiB；可捕获的owner元数据≤12件、每件≤2 MiB；manifest≤4 MiB。
- ROG实际执行仍须使用已审1 GiB进程/任务限制。本方案给出有界单件内存路径，而不虚称证明了任意CPython、认证SDK或异常HTTP对象的精确RSS峰值。真实超内存会保留未确认状态，不触发新的科学尝试。

最终生成的EVAL payload还须验证所有外层错误输出有界、依赖安装的小receipt全部放control、其完整stdout/stderr加入同一对transport文件。whl和安装树是可再生依赖，不是科学原件；其固定来源/SHA及下载receipt仍必须保留。该最终payload只能在FREEZE/ENTROPY原件固定后形成。

## 5. 科学失败、调用未知和释放

完整 custody 是“保留本次原件”的判断，不是质量通过。允许三个状态：
- NOT_DISPATCHED：有明确原workflow证明根本未调用科学owner，或原owner明确child_started=false。
- REAPED_FAILED：原owner完成链证明实际child已经回收，但原科学失败。失败、partial、完整原日志全部进入同一归档。
- REAPED_SUCCEEDED：原owner和CHILD_STARTED、原request精确相连，child exit0且reaped，并有原COMPLETE对原RESULTS及原MANIFEST整字节身份的引用，原MANIFEST所有files都必须存在且逐pin相等，成功态科学成员集合严格闭合。

owner.py通过原样runpy在当前payload进程执行，它本身不是另一个子进程。代码只称其“函数返回控制”；实际科学子进程的reap必须取自原OWNER_RESULT，不把外层函数返回冒充子进程回收。

UNKNOWN、owner结果缺失、声称成功但COMPLETE/RESULTS缺失、任一原件/volume/attestation错误均禁止collection完成。Router在任何正式release前执行全量custody gate；release pending的同owner协调也重新验证既有完整原件。原request/account锁、原来源信封、original-input staged owner、旧release/absence guard保持。若正式absence reconciliation已证明远端不存在，只能保留其原有absence终态，不能声称custody已经完成或unassign成功。

打包发生在原科学写者已停止后。pack前后都扫描所有白名单根并比较完整stat身份；每件打开前后核device/inode/mode/size/mtime/ctime，成员SHA核全字节。仍依赖任务命名空间稳定、同uid外部写者不替换路径；前后stat不是无ABA的独立证明。

磁盘损坏、kernel消失、硬SIGKILL或收据写入前崩溃不能由源码保证追回未曾落盘的字节。这些路径不得写custody_complete，不得自动release为完成，不重seed/重PUT/重新EVALUATE。可只读收回实际已落盘的partial，保留开放故障。这是保全和拒绝边界，不是“所有异常自动恢复”的承诺。

## 6. 时间与安装

未改变原科学资源值：EVALUATE科学480秒、CPU499/hard500、AS2 GiB，原owner wait540/reap5。新managed payload从第一条语句记录monotonic起点；进入原owner不得迟于整个payload25秒。原owner外层515秒被中断时，原owner负责finally中的科学child终止/回收。仅其明确原收据允许继续打包。custody最多60秒且不晚于payload585秒，正式600秒deadline仍由原SDK执行。I/O过慢可失败，不能通过填充或延长任务制造完成。

新独立命名entry、compute release与job release各有完整SHA闭包。真实发布前须重新读原schema2 map/version；只create-only新增34文件，原current/control/ledger/default与认证配置不动。原dispatcher要求runner SHA唯一，因此只改runner第一行身份注释，后续执行逻辑逐字原样。现有注册器使用原expected_version条件写；本源码没有写map。

目前可以先做一次无凭据55控制fixture。它只读取31科学源的文本，不导入它们，也不读取任何模型/图/旧实验数组。测试失败或UNKNOWN不得换key复跑；结果将由root另审，不能称已经取得实际profile资格。

## v2 原科学完成链补强

成功态额外捕获原evidence/MANIFEST.json，其原字节必须等于COMPLETE.manifest；每个声明的成员bytes/SHA与归档实际成员逐一比较，stored_bytes等于所有声明字节之和。成功态evidence成员集合必须恰为原files加MANIFEST.json和COMPLETE.json。失败态如果存在可解析MANIFEST或COMPLETE，也验证其全部已声明关系；仅无法解析的原partial JSON按partial保留，不据此新造完成关系。外层USTAR的合法性与该原科学内层权威分别核验。

v2的FD异常资格使用实际打开的三个小临时文件，在首流flush和close分别注入异常，核三个实际FD最终均已关闭。它不承诺无法执行finally的硬崩溃恢复。原始协议、总字节/成员/捕获上限均未扩大，捕获名称从7增为8，仍低于12件/每件2 MiB门。

## 无凭据资格的独立主机

由于ROG真实ENOSPC，尚未执行的55个纯控制fixture单独绑定已确认的ai395、/home/qq、/usr/bin/python3.14 3.14.4及其7477160 B精确image。它不修改上文正式qiqian Colab生产profile，也不移植31个科学函数。容量不等式、61卷/64件、每卷31 MiB、原科学1.5 GiB门和正式2 GiB上限原样。此环境修订尚0执行，仅新的control source seal和H请求身份。
