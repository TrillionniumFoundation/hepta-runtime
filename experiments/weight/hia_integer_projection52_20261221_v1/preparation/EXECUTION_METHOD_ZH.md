# HIA 有界小商与 F32 投影：唯一52例资格封套

## 1. 目的与输入

本次计划资格化两个新研究入口：128位被除数/除数的24位小商，以及 N64/D64·2^e 的精确有限 F32 数值秩投影。目标源、独立参考和52个固定用例与 runtime 57d538590d4c264b18676e39f0c456d74d8d98c7 的 source-only 版本逐字相同。没有模型、Checkpoint、隐藏表示或价值数据输入，没有新的权重选择。

独立参考的小商直接用 Python bigint divmod；投影用整数交叉乘积的秩二分，不复用目标的 binade/grid 算法。所有期望已在原 literal_cases.py 字面规定。直到根节点审阅实际 REQUEST 并派发前，本目录只完成源码/AST/文件身份准备，没有求这些参考值或实例化用例。

## 2. 固定调用与范围

- 16 个除法用例、31 个有语义投影用例、5 个输入拒绝用例。
- 每项先执行一次独立参考，保存完整返回，再比较原字面期望；匹配后仅执行一次目标入口。总上限52参考、52目标，4个内部 helper 没有直接调用。
- 标准有界输入内的内部不变量拒绝码不可达，不为覆盖它而篡改私有 helper 或扩大调用合同。
- 一次 assemble_program、三次普通 primitive verify_program、两次 emit_program_machine（一次显式，另一次是 compile 内原有重发射）、一次 GNU ld shared 链接。原 --version 是额外一次链接器身份查询，不是第二次链接。
- 采用只转发一次的精确入口计数 wrapper，原实现源文件保持完整；这使计时成为 instrumented 口径。没有全局 Python profiler、优化器或额外候选。
- 完整外部符号集合严格为 wsp_div24_u128 与 wsp_f32_project64，分别4和5个 u64 参数、单个 u64 返回；所有64位都比较。没有浮点ABI、指针buffer或宿主F32算术。

通过仅表示这些有限用例的目标产物与独立参考/字面期望一致。静态数学证明、有限用例及实际机器资格分开：不冒称26-limb一般阈值实现、不冒称所有输入的机器 refinement，不冒称当前 live HIA 服务已支持/已安装此研究组件，更不冒称模型/NDU收益。

## 3. 编译器与环境

主源固定 TrillionniumFoundation/Hepta@a2bc7dd6d479ca667098b83bc4c9fcce87e92580，当前99源/资源2,224,700 B；全部 Git blob 和本地 SHA256 已核。源实现的固定 identity 列表、普通路径导入与路径注册皆保留。未选择的 ARM64、完整agent/worker/native-helper分支不在本次可执行范围；延迟引用如实记录，未为它们提供伪闭包。

父/子均先验所有输入长度/SHA、私有文件模式、解析路径和主机文件。使用 source-owned 隔离包，普通 native_helpers_scope(None)；所有 HEPTA_HIA_* 选择器必须原本不存在，不能先清除环境再假称资格。执行结束重读所有输入与实际导入模块，任何 hepta 模块若不在闭包或不来自隔离路径均拒绝。

主机固定 CPython3.12.16、Linux x86_64 小端 LP64、glibc2.41；解释器、_ctypes、libffi、libc/loader、GNU ld及libc链接脚本/非共享小库的完整字节绑定另列。标准库、操作系统、硬件仍为受信环境，非完整供应链证明。整数目标不依赖调用者浮点舍入/FTZ/DAZ，故不增加fenv helper试验。母文件的 SHA 与原文身份不替代实际输出校验。

编译器只允许原有两次 guarded linker subprocess：--version 和固定 shared 命令；先保存 intent 再由原捕获器执行。不会安装依赖、联网或变更 live provider。ELF由原独占发布函数产生，保留完整原字，并仅将本任务新产物模式收窄为0600；此模式变化及前后同字均记账。

## 4. 资源和原件上界

父子各保持 RLIMIT_CPU soft45/hard46秒、地址空间1GiB、单文件4MiB、core dump0。父跟踪实际(pid,start_ticks)与PPID闭包；链接器原独立session不会从采样里漏掉。采样包括各可见进程自身和已回收子进程ticks，最终以wait4整子进程CPU加父实际CPU作为45秒验收门，父CPU包含原件收集。

子alarm55秒，父正常执行观察上限60秒；整个完成前的实际wall亦须≤60秒。异常清理/原件收集只用原父硬CPU/AS限额，不新给科学预算；这里不承诺正好60秒全局硬终止所有阻塞IO。最终元数据写入有单独小字节上限，并报告终态失败，不把collection失败改成科学通过。

各个子输出的固定上限合计6,946,816 B，小于7MiB worker总上限。父stdout/stderr各≤128KiB、PROCESS_STARTED≤64KiB，三终态各≤256KiB。因此完整保留的逐文件上界8,060,928 B小于总8MiB，未依赖压缩率。源码、ELF、机器object/text、Core原件、编译日志、52输入/参考/目标返回、事件、执行模块和错误均保留。具体名与上限在协议 output_limits，不运行时生成大归档；事后从完整原件打包Library，不再计算任何参考/目标。

临时编译文件也受单文件/采样总量限制。若有异常残留或输出超过允许上界，父只能保留已写前缀并判为失败/未知，不把未收齐的片段说成完整包。

## 5. 完成、失败和计数

请求具有独立科学key与create-only claim/output目录。父预检失败可能仅有外层工具终态；claim之后所有异常保留原路径。不会自动换key、重建、重算参考或补调用。

每个 reference/target 调用前都有持久 intent，实际返回后保存完整 u64 和时间。intent之后无return，只能说明可能开始，不能说已执行完成或零调用。输入拒绝是函数的正常返回，不是进程崩溃试验；本封套不含任何故障注入或刻意异常退出测试。

worker的passed还需父独立逐字核52项输入/字面/参考/actual、完整call顺序、全文件哈希、正常wait4终态及资源。父完整byte-review只是读取既有返回，新增reference/target0。任一失败原件完整保留，所有未闭合证明义务不因固定用例通过而删除。

阶段计时包括assembly、显式emit、compile含内部emit/link、参考、原生调用。worker phase从bootstrap后开始；完整子进程成本由wait4保留。各阶段包含关系、日志与验证开销明确，不拿单个target时间代替任务总成本或声称比Python更快。
