# 固定行构造器 V2：收紧 fenv 观察窗口，复用实际 ELF 和首例参考

SOURCE_ONLY；本版是独立新 key/claim 的正常资格准备，不重发 V1 原请求。V1 已确定退出1：编译完成，首例参考与target各返回1次；full return=0、完整页逐字相同，但MXCSR 0x1f80→0x1fa0使完整环境门失败。原FAIL、unknown=false、无cleanup和3.107626669秒总CPU都保留。

## 不变与变化

目标 HIA 文本、全部12目标/参考源、V2 bias-last 字面用例、原52 compiler来源、三buffer ABI、36用例顺序均不变。本版不调用 source_text、assemble、verify、emit、compile/link，也不调用旧48、9093、18117、Actor、DP或其他科学目标。

复用V1实际已建成ELF38432 B / SHA02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739。先核完整失败protocol、claim、terminal、RESULT、LAUNCH、CALL_RESULTS、events、BUILD_RESULT及三首例frame，再将同ELF原字create-only放入新worker输出后加载一次。源路径与编译器52逐字承接原protocol，不用新编译代替旧产物。

首例p00完整input/expected/actual frame均已实际保留，expected=actual12352B，返回0。新的byte-only factory仍生成同36用例；其首例完整初始frame须与V1原字相同。直接复用首例已保存参考body与完整expected frame，0首例参考重算；其余35例才各调用一次原独立整数/Fraction参考。全部36例在新窗口各调用target一次，故本版新35reference/36target；累计original+V2为36reference/37target。不能把本版第一例再测隐藏为0重复。

## fenv 观察窗口

保留原FloatEnvironment和HostBuffers源原字。创建全部ffi参数tuple、report初始字段、原caller/configured环境，以及durable intent日志、文件I/O、元数据读取和开始计时，均在环境set/configured及before采样之前完成。before采样至after采样间只有必要的整数比较/计数/布尔记录及唯一预构造ffi目标调用；没有计时、日志、文件读写、stat或mprotect。target正常返回后立即记录整数return并读after，然后恢复原caller并读restored。结束计时与hex/JSON/完整页保全在此之后。

仍严格要求每个target窗口完整MXCSR相等、原caller完整MXCSR恢复；不改为只比较控制位。原32 B fenv完整保留，但不冒称全结构位同。新计时字段称target_observation_envelope，包含fenv setup/采样/restoration；不冒充独立target耗时。原轮哪一步设置precision sticky bit，现有原件不足以独立确定；本版只是去除明确可见的宿主观察干扰路径，不预先保证通过。

四种合法caller舍入模式、全部exception masked、无FTZ/DAZ不变。每例4get/2set，初末两get，总146get/72set。whole-process边界只核控制位，per-target仍核完整MXCSR。

## 次数、完整页与容量

本版36target、35新reference、1保存reference复用、1byte-only factory、1ELF load、0compiler。正常语义仍18项/拒绝18项，336状态与1008行全部目标计算。新reference扣除已完成p00的144mul/147add/3neighbour：48240mul、49245add；Arithmetic.take新上界391950，累计原1170后≤393120。计量observer不启用，所有新reference入口显式有界。

完整108个initial/expected/actual三映射frame仍4233984B，最大974912B；完整所有canary和输入逐字核。正常事件151条（6准备、每例4条、1终态），36条CALL_RESULTS，第一例明确expected_output_kind=retained_p00_reference，其余35为new_independent_reference。

父子CPU45/46秒、每进程AS1GiB、child单件4MiB、worker总24MiB、parent单件32MiB、全输出32MiB不变。普通child55alarm、parent60wall、outer70timeout不变；最终parent+wait4≤45秒且无cleanup才可通过。由于没有linker，新树仅允许worker一个identity/一个live进程。不存在故意异常或故障注入。

输出是独立/tmp专属目录，64MiB空间门；新workspace claim父目录1MiB空间门。父只作完整原件收集，不压缩、不依赖压缩率。正常CPU/资源失败或未知均保全前缀；不自动重发/换key继续。

## 后验范围

after-only checker只核保存frame/字面预期/记录/旧首例参考/ELF身份，不重新调用参考或native。保持原完整quality/production/full-planner/live-MCP false。源码stage不等于执行；待根节点全文审阅最终输入/请求后才可唯一正常启动。
