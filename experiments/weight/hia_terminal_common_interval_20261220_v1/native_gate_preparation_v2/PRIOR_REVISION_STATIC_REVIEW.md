# HIA common-c 24-case 功能门：独立静态复核

日期：2026-12-20。审阅者：neuron_resume20。只读源码；未导入被审模块，未构造fixture、求reference、assemble/emit/compile、加载ELF或进行任何原生/model调用。

## 完整审阅身份

| 文件 | 字节 | SHA256 |
| --- | ---: | --- |
| qualify_common_interval.py | 29147 | e7fba65ee94cbe38e158b1b8c61cff36495bbbd9265db40807d4844165b4ef6d |
| launch_once.py | 16576 | 5c3581c80e684ba16354f2a73a5d079387e7eb5f0b4ed18e99afee1de8451913 |
| io_support.py | 2565 | 5d0fa5342ee20e04feefdc7343128314e0524554b299a6e5aa91dee9b0881d98 |
| common_cases.py | 5153 | 3b34d6b3740b005c656ce389052bc69abfc5c174d1c84480fc010e724599de74 |
| common_layout.py | 2221 | 291351095542d33eb36db51e4bedccfb3d441a0785c3ad556040374a5fcfc50d |
| common_codec.py | 6082 | b735ddc6d5dd7fd9886dffc88e8528069be251b4a2d6abb8f78d22b378fb2f78 |
| common_reference.py | 5435 | ccb12cec1947ae3ae95330e45fbb01ae96f6ebd44baa3c39efecdb51f0d079a7 |

另按接口读取 retained hia_program_native.py 54451B/314616a776305c79934237f00b286e1c9b025f9d6c0022b3d85ee9b5fa462315 的compile/_run_logged完整相关区块；clang_capture.py 17604B/6934e8a2f2dc0c53c135f590dce48811d14482d4c1b9c30cd5083505bd93ea6a 的Linux Popen区块；hia_agent_exec.py 909B/05ff21ed82659d6830450e1d000dbbd7f72f5baf65b5d3b0725638fcb864b93b 全文。没有声称重审整个编译器52文件的全部语义。

## 功能合同静态结论

19个结构有效的语义case与5个结构拒绝case分开，语义case并不意味着19个目标合同都可行；其中包括独立失败、非法目标、实数区间为空和无F32表示等预期结果。全部24case、26个物理行、每case最多2行、19次reference、160个reference比较上限均有固定门。所有fixture与预期输出在assembly前冻结，不依据原生结果自适应修改。

两次行编码显式区分：24次额外pack_rows投影编码，24次pack_wire内部编码。五个拒绝case不求compile_reference。header-state-count=2289的拒绝样本body为空，verify_frozen_wire只核保管链与body/projection，并不进行该native语义预算检查，故不会由Python提前替代目标拒绝。

负binding case是唯一reviewed例外：expected header仅在offset64翻一位；wire的完整SHA与自身header/body/projection仍正常核验。普通case要求expected等于wire header；该例外在fixture冻结和实际run_case入口各核一次，并没有普遍放宽binding。

expected_output从独立整数reference构造完整21312字节：96个header words、两个规范signed-magnitude端点、scratch零、reserved零、完整failure map与零尾。成功case先decode_result，再只把O_F32_SEARCH_STEPS所在8字节归零后做整块相等；步数另要求0<=steps<=32*(L_present+U_present)，且decode限制总计<=64。没有忽略其他未知字段、workspace、unused tail或commitment echo。拒绝case要求完整output连同canary保持初始0xa5，不把返回非零后的数据当证书。

所有输入/expected buffers逐字不变、三组canary和实际返回码亦属于pass。该门只覆盖24冻结合成case，不能升级成任意输入内存安全、backend refinement、真实checkpoint、NDU或生产资格。

## 调用账本

driver只有一处assemble、一次显式emit、一次compile wrapper、一次目标ELF load、最多24次target调用。retained compile_program_machine本身再次调用emit验证image，因此总体emit是2而不是1；原driver计数emission_calls=1应明示为top-level，协议/最终汇总应记retained内部1、总2。

24个目标entry与glibc fenv诊断分开：每case三次fegetenv、一次fesetenv，总72/24；driver自己的CDLL(None)句柄获取1次。launcher及linker parent-death guard的libc/prctl调用属于进程封套，不是这24个目标entry。完整成功后各intents/returns相等检查明确。

fenv保存32字节glibc x86_64结构，记录全部原字，实际pass比较MXCSR before/after/restored。不能把它升级成逐字全fenv不变的资格，其他fenv字段仅保全而未用完整相等作门。

## 需要修正或准确限制的资源解释

这是本次静审发现的实质限定：retained clang_capture在Linux用Popen(start_new_session=True)启动每个guardian/linker。因此正在运行的linker具有自己的session/pgrp，不等于worker PID。

当前launch_once.sample_group只纳入pgrp==session==worker PID的项，会漏掉正在运行的独立session linker。采样可描述为“worker自身进程组与已回收child ticks”，不能描述为完整live worker+linker aggregate采样；members>2门同样不覆盖这些独立session。

最终worker self+reaped_children与wait4累计CPU双观察值<=30的pass条件仍保留，成功路径所有链接命令也必须completed。RLIMIT_CPU30及AS1GiB是每进程，外层45秒从fork计wall，采样阈值不是硬总CPU配额。建议保持冻结compiler原字，由作者修正protocol/结果的资源范围措辞，或明确修订launcher的跨session子树监测后再送root审阅。

kill_group只直接覆盖worker进程组。linker另由既有PDEATHSIG和capture自己的清理保障；失败途中不能仅凭worker组为空宣称独立session linker的终态已观测确认。若缺该原件，应保留unknown并只读reconcile，不重跑。

## 失败保留与计数解释

create-only执行目录、原key/原protocol、完整请求argv核验、一个fork、无retry循环、失败后不继续下一case均符合一次性功能门。编译异常finally保存COMMAND_LOG，目标case cohort finally保存已返回CALL_RESULTS；异常/信号可能只留部分日志，不能补做未完成case。

before_target_call事件先持久化，再进行fegetenv和RAM中的target counter递增。因此若进程在该窗口或目标中被kill，最后ordinal表示一次可能的目标调用；日志里的旧counter值不是最后一次调用确定未发生的证据。最终完整成功计数24/72/24正确。部分终态应保留intended/possibly-started/returned的区别，不把缺返回推成0调用或允许重跑。

静态结论：所读功能比较与拒绝合同一致；执行准入仍由root在最终protocol/request和上列采样范围修正明确后决定。本审阅没有运行任何功能门。
