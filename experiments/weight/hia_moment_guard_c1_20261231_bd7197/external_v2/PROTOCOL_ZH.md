# 固定101调用的独立外层 owner

本目录是新 source-only 外层，不修改 r2 的22个冻结输入、18个fixture或101次调用合同。目标r2 freeze为895f70ef72d8ef320663f56c24dbd741319f0219303d73809c17a9b4d4af5e27。外层不导入worker、HIA或ctypes，不生成Core、不编译、不加载目标ELF、不调用native。

## 真实启动链与墙钟

根进程必须用新环境中逐字绑定的GNU timeout执行：

`<timeout> --signal=TERM --kill-after=2s 20s <python> -I -B <absolute supervisor.py> --admission <absolute outer-admission.json> --admission-sha256 <SHA>`

代码通过实际父PID的/proc/exe原字、cmdline与admission相等核查此链。这样20秒成功预算包含supervisor自身的Python启动；单靠Python内部time.monotonic不能覆盖它自身启动前的时间。内部ENTRY在import time后立即取值，覆盖剩余imports、输入、worker Python启动、全部调用、回收、来源回读和最终回执fsync。内部22秒硬闹钟与外部20秒TERM/+2秒KILL同时约束失败清理；不得串联新增宽限。

成功必须同时有worker真实exit0、外层真实exit0、根观察到GNU timeout真实exit0，以及内部最终elapsed<20。保存的EXTERNAL_TERMINAL.json只是该进程写出的回执，不能单独替代最后fsync之后的实际进程终态。

## 一次派发和所有权

新admission必须绑定目标绝对路径、r2 freeze、外层freeze、worker admission、实际Python/CPU/平台、ELF与最终独审。最终独审在原字段之外绑定outer_source_freeze_sha256、outer_supervisor_sha256。所有模板false，根写新的授权文件；本目录的source freeze不是科学授权。

排他外层actual_once、尚不存在的worker actual_once及fsync DISPATCH_INTENT保证本入口只有一次派发。Popen在异步信号屏蔽下登记PID后才恢复处理；child在exec前解除继承的屏蔽。只用waitid(WNOWAIT)观察终态，不提前poll/wait释放PID。

cleanup_owned只进入一次。仍存活的组先收到TERM，最多等0.75秒，并为最终kill/reap/回执预留时间；随后对仍被保有的原PGID作唯一最终KILL，再允许直接child kill/wait回收。最后组信号之后不再使用该数字PGID。组清理错误或reap未确认均拒绝，不把一个文件/目录不存在当作进程终态。直接child kill是有记录的请求；Popen可能先观察到它已终止，因此此请求数不是额外OS信号次数。

## 资源和观测账

原worker限制保持10CPU秒、256MiB地址空间、15秒内部墙钟、最多2MiB产物、101次native。新增外层也使用10CPU秒/256MiB硬限制，使child不需要提升继承的硬上限。两进程上界合计20CPU秒/512MiB地址空间，属于新增外层开销账，不冒充原worker单进程预算。它们仍共同受20秒成功/22秒失败硬期限。child绑定新元数据指定的单个可用CPU。

outer记录launch attempts、实际Popen返回、未reap终态观察、真正wait返回、TERM与最终KILL请求/成功、直接child kill请求、cleanup状态、超时以及最终elapsed。outer的目标ELF加载/native/宿主缓冲区恢复始终0。worker的加载尝试/完成、101调用尝试/返回及host_emergency_restores只从真实保存报告读取；缺报告则unknown，不能从被杀推断恢复成功。被杀进程的私有地址空间消失不是native restore证据；没有生产缓冲区。

## 成功闭包

必须读取worker真实RESULT，验证一目标ELF加载完成、101尝试=101返回、53候选证书/106坐标、全部计划restore和0宿主补救、0生产采纳、最终freeze原字通过。外层绑定259个原字：101 intent、101 return、53 certificate及4个公共JSON，并确认总字节不超过2MiB。它只做原字保存和机械门检查，不重做矩参考计算，不产生新的模型/head/样本。

r2输入、两份freeze本身、外层输入和admission在执行后重核，来源变化使外层失败。stdout/stderr各64KiB。源/输出清单与真正外部return一起提供给独立只读审查。失败停止，不自动再次启动；任何后续新修订须独立身份与明确授权，不覆盖原失败。

当前只写源码与默认false模板，未解析/编译该Python源，进程派发、ELF加载、native调用均0。正常HeptaRuntime Colab CPU仍为优先计算资源；此owner需要重新绑定的Linux环境，不允许复用旧UNKNOWN任务或旧runtime。

## 外层 v2 增量

外层v1（freeze61907d74a1644d0dd0dde9f0b25e3b55285c129da1770be75fa6d269fed242cf）原字保留且从未派发。v2仅增加child已reap且两个日志flush/fsync之后的最终64KiB检查，封闭最后一次循环检查到终态观察之间追加日志的窗口。原r2 worker、fixture、101调用合同、预算和准入不变。此修改发生在首次native派发之前。
