# 原生 dual block 的单次有限功能资格合同

本目录只准备执行源码与请求，尚未执行。源码来自runtime60148dd50e47be1c015d10c3cd0ca38b8b912d68。本门验证给定固定线性域的舍入坐标更新，不重跑原2271 QP、不读真实模型、不生成可部署权重、不声称全局NDU最优。

## 一次执行

先核协议、3个driver、16个源码目录文件、原52个compiler文件、方法/ABI/来源绑定和7个host文件；验证唯一持久claim、路径、CPU/nice与空间。compiler原字不改。一次assembly、一次顶层emit；compile wrapper内部还有一次emit，总emit=2。linker只有一次身份查询和一次shared link，均收完整命令终态。

新ELF完整公开符号只能是 b49_reciprocal_one_two_rne、hia_dual_coordinate_block_v1。只调用后者32次；helper不经ctypes直接调用。ctypes返回u64，高32位wrapper为0，低32位按Core预期0/1..6/10/11解释，不把高位wrapper拒绝当Core拒绝。

32case固定顺序。每case构造一次fixture、一次独立整数参考，保存完整wire/header/expected，再调用目标一次。四步链的后3步只消费已逐字验真的实际前驱输出，不用reference替代真实状态。4个人工warm case明确不是owner可信续接。

## 数值与提交检查

完整output的x、全部λ、scratch、trace逐字比较。18个写前拒绝另核全部sentinel/canary未改。zero矛盾及数值拒绝带有状态，不能要求其整份output仍是sentinel。dot溢出保留已完成行前缀；λ/x溢出不提交失败行。scratch可以含失败行的部分暂存值，不是候选。

输入拒绝优先级是源码所示的逐字序：每对v/x先finite后initial相等，每个λ先finite/非负后initial+0。因此早期initial mismatch可先返回6，即使后续字存在非finite；不是先全数组扫finite再检查initial。generator与reference一致，此说明不修改已冻结源码。

三段分别mmap，两个输入mprotect只读，完整输入前后和三段canary核对。每次目标前后核MXCSR并恢复原环境。只有p06安装一次hostile MXCSR=0xffe5，覆盖subnormal；不声称整32B fenv逐字保持，原始快照仍保留。

source-entry observer只观察不替换函数。固定32 reference以及IEEE加乘/倒数计数见 REFERENCE_OPERATION_COUNT_DERIVATION.md。任何全字/上限失败即停，不挑输出、不追加case、不重试。

## 持久意图、资源与unknown

launcher在workspace创建唯一持久CLAIM，再创建普通/tmp输出，fork一次worker。worker在fixture/reference、assembly、compile、ELF load和每次target前写持久WORKER_INTENTS_AND_RETURNS.jsonl，fsync文件与目录；target返回后也记录。该日志≤512KiB。输入/输出全件在/tmp，终态后完整Library保全；丢失/tmp不授权重跑。

沿用已合格process-tree supervisor，跨session跟踪PPID闭包和(pid,start_ticks)。CPU30秒终门同时核wait4与worker self+reaped；50ms采样是watchdog，不是kernel累计quota。worker和各child AS512MiB/RLIMIT_CPU30；launcher单列10秒CPU/256MiB。worker wall45、outer timeout55，异常最多另5秒收集，无cgroup内存峰值声明。

helper单份普通输出≤2MiB，tracked总8MiB，普通写保留262144 B终态余量，RESULT≤131072 B。编译ELF与持久事件也保守计数，终态另核实际worker目录≤256文件及总字节。保全失败不能改称模型质量失败。

最后意图无返回只说明可能已执行，不能换key重发。无正常linker终态时，空采样树也不能证明未观察后代都已退出。旧24/27/59/14/2288资格不重跑。

## 接受范围

只有完整功能和资源门通过，才授予指定source/ELF的32项合成资格。原精确A/b证书、owner块链、F32参数存储、模型质量及NDU仍独立。质量/生产标志保持false，原B49拒绝与Protected2271已消费求解不被覆盖。

