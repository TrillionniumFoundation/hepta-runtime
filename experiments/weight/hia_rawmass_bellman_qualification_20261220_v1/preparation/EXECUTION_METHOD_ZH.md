# 新36项 raw-mass Bellman HIA 功能资格：唯一执行合同

本准备仅允许未来在root准入后对固定36个合成case执行一次新资格。旧secant32不重跑，真实177世界/76,984状态不读取或求值；不生成W/U、不改变动作或law、不训练模型。新目标是原质量归一化下的F64值势行不等式，不是原Fraction值等式，也不包含Fraction floor比较。

## 入口与编译闭包

复用原52文件695781B编译器闭包，implementation SHA256 1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275。
新执行输入固定14件代码源（13Python与58,232B已生成HIA）；执行不调用generate。
预期唯一public export为hia_bellman_rawmass_f64_potential_v1，三个borrowed buffer在物理ABI中为6个参数，返回完整u64，high32 wrapper/low32 Core。所有17个HIA函数签名绑定，外部helper调用0。
仅1次assembly、2次真实emit（compile wrapper内部再emit）、1个compile wrapper、1次linker --version和1次shared link、1次ELF load。输出实际ELF全文SHA、编译/发射/命令日志保全，不用源码资格替代机器码资格。

## 固定36案例与参考

源码AST只读得到36个名称、literal预期code与条件，未调用fixture。
未来exactly36 independent bigint references +36 target calls：
15个valid-input条件通过、5个valid-input数学拒绝、16个store前结构拒绝。
独立reference直接解码完整grid整数并Python bigint乘法，与native53×53分拆不同；完整output、workspace、canary、readonly输入都比较。数学预期Boolean另外核对。
每次调用前持久写intent，再递增counter并调用一次；return记录单独保存。仅有intent不证明实际进入或返回，unknown不得自动重放。
输入、expected header实际mprotect只读；输出独立mmap。全u64结果须与预期code严格相等且high32=0。

## 固定系统调用计数

正常完成时：36 target、36 reference、1 fixture matrix；109 fegetenv、37 fesetenv、72 readonly mprotect、108 anonymous mappings；1次hostile MXCSR安装0xffe5，在minimum_product_grid_bit case。
每case三次fenv读取加一次最终恢复；hostile case另一次安装及一次读取。报告只断言MXCSR相等及原环境恢复，同时保存32B fenv快照，不声称所有fenv字节不变。
常规compiler libc/prctl/linker监管属于封套，不计成target调用；完整process树与linker命令终态独立保全。

## 输出体积证明

最大图case：wire491904 + header384 + 2*output887136 =2266560B。
其余35个case来自明确联合形状：
1节点0边：6784B；2节点1边或其拒绝变体：<=8024B；
2节点64边：9536B；3节点2边：9264B。
因此完整wire/header/reference-output/actual-output之和<=2266560+35*9536=2600320B，冻结上限2621440B（2.5MiB），不依赖压缩。
worker逐字计量上限6MiB，预留262144B终态；每个普通输出<=2MiB，RESULT<=131072B；完整execution+claim上限8MiB，另预留131072B最终completion。
全部源、fixture、expected、native output与ELF均可原字保全。实际超上限即失败，不因资格需要放宽；部分写与失败保留，不把部分inventory写成完整归档。

## 资源与一次身份

worker CPU30s/AS1GiB、wall45s、FSIZE8MiB/core0；launcher own CPU10s/AS256MiB；outer timeout55s。CPU8/nice15只在实际现存affinity允许时使用。现成Python、libc/libm/fenv.h、linker、timeout/taskset完整字节固定。
RLIMIT_CPU/AS是每进程限额，不冒充aggregate cgroup。parent按PPID闭包和(pid,start_ticks)跨session跟踪linker，并以50ms采样门及最终wait4/worker self+reaped两种CPU<=30s验收。正常linker终态由原command receipts确认；空sample不能证明未观察的短命子进程终态。
claim和execution都是独立新路径/create-only。旧32原件不修改。source/preparation先Library完整保全；root审实际request/protocol/pins后才发出唯一请求。任何失败/未知先保全并只读对账，不换key重发、不扩大预算。

## 准确结论范围

功能通过只证明指定实现对这36个固定合成输入按新raw-mass/F64值势合同运行。它不认证任意真实law、真实actor动作、原Fraction保存值、NDU质量或生产部署。所有这些输出标志保持false，保留5个数学拒绝，不写成候选收益。
