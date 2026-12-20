# B49 native14 唯一有限功能门：执行方法

## 范围与未通过的质量事实

这是新 B49 完整 sigmoid/双终端模块的首次 native 功能资格，使用两个合成 batch、十二个固定拒绝。所有实际 checkpoint 行、body、Actor、argmax、DP、训练、新参数选择、owner/MCP调用均为0。既有14-call quantized13452、F64-27、common24/Real50、KKT59、B49 SAME50与2288、B49 owner均不复跑。

固定候选在 PAIRED2288 的86回退仍保留，功能通过不能清除此质量拒绝；生产与NDU准入始终false。原89件source-only包已独立Library保全，Git73d8f9dde898e63bc809767393da43b6577d3a06全40文件回读。数学/source审核见reviews/下root原件。

## 唯一执行与来源

科学key：wsp601614-b49-native-chain-functional-20261220-v1。

常驻claim为 research_resume21/hia_common/b49_chain_execution_claim_v1。输出在 /tmp/wsp601614-b49-chain-native-functional-run-20261220-v1。claim先于fork写入并fsync；即使/tmp卷被替换，claim仍禁止再次执行。失败或unknown只读对账原key。当前准备不运行kernel，不以新的key绕过未知终态。

运行前检查15个数学文件、52个原compiler文件、全部driver、source-only协议、数学清单、常量证明原结果、root静审、ABI补充及7个host文件的完整字节。数据/源码绑定分别列于PROTOCOL_FROZEN。源 generation=0；常量证明不重算。编译闭包原字不改。

## 固定验证计数

14个目标调用：

1. valid_probe32：16个明确非负word及负号，共32logit。
2. valid_head12：12个固定H行，同一49F32合成参数。
3. 至14. 精确12个Core拒绝，包括末行/末参数非法和完整绑定不一致。

头入口调用12次，其中1valid、11refusal；probe入口2次，其中1valid、1refusal。只有成功的两次计算12个B49行和44个sigmoid行。参考只在构建前生成一次，保存所有wire、expected_header、expected_output，拒绝用例不求数值参考。

观察器以冻结的源码文件/函数名观察真实Python call事件，不替换函数。固定：

- fixture.fixed_cases与valid_bases各1。
- saved_head_record12；sigmoid_record44；head_row48整数IEEE函数12。
- 整数IEEE mul1544、add1556、F32 widen588。
- independent_accuracy44；独立true_sigmoid_interval44；三个输出absolute_error_upper共132。
- 输出编码2，常量JSON解析1。
- 新constant derive/source emission各0。
- assembly1、顶层emit1、wrapper1；wrapper内部再emit一次，总emit2。

参考里的整数n转浮点使用有理数直接舍入，而native使用一次RN加法；所以源定义native add/mul为3144，整数oracle add/mul为3100，差44次是明确不同实现，不能把两者报成相同。native widen为588。这些是源定义计数，不是硬件指令trace。

另有实际43/15次glibc fenv读/设、28次mprotect、42个anonymous映射，完整64位target返回与3个真实public exports见ABI_EXECUTION_ADDENDUM_ZH.md。scalarhelper外部调用为0。

## 编译及加载

唯一assemble_program；唯一顶层emit_program_machine，为2个目标声明1MiB borrowed-buffer cap。实际machine.exports必须精确为2目标+1自动scalarhelper共3项。compile_program_machine复用原52文件实现SHA1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275。

wrapper内作第二次emit核原程序，然后只有1次linker --version和1次真实-shared链接，完整command receipts保留。只允许已知byte imports abort/memset/memcpy；不加载host exp或数学callback。新ELF最多加载1次，只用getattr取得2目标，且每个C返回都用u64读取。实际ELF全字、导出、profile、source和build receipt全部留存。

## 资源与监督范围

监督器从已实际通过的F64-27 launcher逐字派生。除任务名称、源文件数计算和新绑定文件检查外，原PPID闭包/PID-start追踪、终态采集和阈值未改。LAUNCHER_REUSE_DIFF.patch给出全文差异。

worker及继承linker进程各RLIMIT_CPU30s、AS512MiB；文件8MiB、core0，CPU8、nice15。组CPU采用名义50ms采样跨session的PPID闭包，并保留已观察pid/start，不能称kernel累计quota。最终worker own+reaped与wait4 CPU都必须<=30s；这两份统计有重叠，不相加。

fork起45s墙钟门、worker SIGALRM45、外层timeout55s SIGKILL；链接wrapper自身20s。失败后收集窗口5s，不重试。launcher自身CPU10s、AS256MiB单列。内存记录各进程rusage峰值和采样RSS之和，不宣称cgroup聚合峰值。输出/tmp至少32MiB、持久claim至少1MiB可用。

原clang_capture使linker/guardian可处于独立session；追踪跨session，不以worker process group消失推断所有child终止。正常通过还必须有两条实际已完成linker command记录。未观察到的短命进程在异常情形可保留unknown，不凭空闭合终态。

## 失败与结果解释

每次target之前写durable intent，实际返回后写完整结果。最后一条before_target记录仅表示“可能调用”，不能拿旧counter证明0调用。拒绝必须精确状态码且完整输出未变；成功必须完整诊断输出逐字等于整数reference，并继承构建前同44行独立数学包围检查。input为物理只读且全部前后字节、canary都核。

任一native、输入、输出、环境、reference、compiler或资源门失败会停止原次流程，保存可得原件。首次失败之后没有额外候选、用例、重试或替代参数。正常exit0也不独自构成通过，必须同时具备全部14回执、观察器精确计数、源闭包及监督终态。

最终保全ELF、完整fixtures/expected/native outputs、proof、事件、driver/来源、全部成本与失败原件到Library，再正常CAS推既有runtime研究分支。需要root先审完最终worker、launcher、协议和精确argv；本文不是执行准入。
