# Midpoint / aggregate：保留首轮失败，复用同一 ELF 的正常 40 例资格

## 当前事实与新请求

首轮 key `wsp601614-hia-midpoint-cut-aggregate40-20261221-v1` 已正常退出 1。完整父终态声明 `full_collection=true`、`unknown_execution_prefix=false`、无 cleanup。唯一 assemble / verify / emit / compile 入口计数分别为 1 / 3 / 2 / 1，linker 的版本查询和 shared link 各一次且退出 0。随后 harness 的导入集合断言只允许 `abort`，实际构建记录为 `abort, memset`，于是 factory、reference、ELF load、target 全部为 0。此失败不改写为成功。

原 ELF 为 71,696 字节，SHA256 `d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712`。原 CORE、machine text、object、EMISSION_RECEIPT、BUILD_RESULT、COMMAND_LOG、ELF 都保留原字。完整 39 成员失败包 834,996 字节，SHA256 `f10e4a3d31a06343e08061ff8e87700b68bd502c31e1b926596ee4245146983e`，Library `libfile_fde3_f-52cba3a0e45481918323543f48d847c0_8da960a3c0b48191a74898256d846263` v0，实际 attrs 已读回。第一次 after-only 包装误把 claim 目录当单文件，退出时尚未创建 ZIP；该脚本、工具终态和已完成的 byte-review 也在包内，不涉及科学执行。

新 key 为 `wsp601614-hia-midpoint-cut-aggregate40-retained-elf-20261221-v2`，独立 claim/output。新合同只执行尚未消费的同一 24 cut + 16 aggregate 案例。target 源、独立 reference、case_factory 以及全部字面期望逐字沿用。source_text / assemble / compiler verify / emit / compile / linker 均为 0；只把保留 ELF 的完整原字复制到新输出，再正常加载一次。新请求仍须 root 读完冻结源和协议后唯一派发。

## memset 的可核源码边界

原 `safe_ops.Ops.fill` 发出 `buffer.fill(loan, u8(0))`。保留 CORE 的只读元数据提取实际找到六处，并逐处核到其 byte 值是同块显式 `u8 0`，见 `review/CORE_FILL_SITES.json`：

| 目标 / block | 清零对象 | 已验证的长度 |
| --- | --- | --- |
| cut / constant_result | work、output | 1,040、544 |
| cut / initialize | work | 1,040 |
| cut / write_header | output | 544 |
| aggregate / initialize | output、work | `192 + 32*N`、128；`1 <= N <= 319` |

cut 的 entry 首先要求 input/output/work 恰为 64/544/1040，随后校验 header、t、H/prefix、rank 域；zero-H 和正常数值两条路径互斥。正常路径可能在内部 error6 前已经清过 workspace，这个既有错误语义保持，不能把所有内部失败都称成无写。aggregate 先要求 wrapper 范围、N、依赖尺寸、rank 域，再完整验证所有记录，只有遍历全部 N 条成功才进入 initialize。因此上述清零没有落到 readonly input，单次最大 10,400 字节。

固定编译器 `hia_program_native.py` 的 `bulk` 对 `buffer.fill` 从 buffer descriptor 的 length word 装载 rdx；先 `test` 并对长度 0 跳过；再从同 descriptor pointer word 装载 rdi，从已经类型验证的 u8 零槽装载 rsi，调用标准 `memset`。descriptor pointer/length 在 block 间一同传递，不由数值 payload 替代。root 的独立只读反汇编另观察到六个 memset PLT relocation，偏移 40b5、40e9、4f95、6302、b314、b348；本次不重复反汇编或重新发射机器码。

这不是“零外部 helper”实现。`abort` 是已声明 trap，`memset` 是实际链接的 libc 清零依赖。成功矩阵 14 个 cut + 9 个 aggregate 每例走两次 fill，故完整成功路径源码推导为 46 次 memset；没有给 libc 调用插桩，报告明确该数字不是独立观察计数。外部导出标量 `ip_bitlen64` 不单独调用，`direct_exported_helper_calls=0` 只表示这一窄项。

原 `-lc` 链接、libc、loader、libffi、解释器和源编译闭包均保留绑定。libc.so.6 为 1,995,216 字节 / `c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde`。新 binder 除完整字节核对，还只读 `/proc/self/maps` 确认该固定 libc 文件的 inode/device 确实已映射；不调用 memset、dlsym、dladdr 作额外探针。链接器/加载器/libc 的标准字节语义仍是可信运行时前提，未提供一般动态符号或全部输入机器精化证明。

## 完整来源、事件与验收

`retained_build_binding.retain_once` 绑定首轮全部 22 个 actual 文件、原 19 payload manifest、completion→launch/manifest、失败原因、编译计数、三个事件和全部 zero-target 计数。它要求同一原协议与 key、完整正常退出，不接受 UNKNOWN。复制的七个 build 产物保持原字和原状态字段，另写 `REUSE_BUILD_BINDING.json`，不能把旧 `native_emitted_not_executed` 改写为旧运行成功。

新 worker 明确禁止导入 hepta 编译器包。保留 99 个编译器源仅供来源身份检查，不调用其函数。固定 factory 一次、40 reference、40 target（24/16）、ELF load 一次；完整 u64 return / 高 32 位 / 输出和工作区 / canary / readonly 输入均原样验收。原 120 mappings / 40 mprotect / 120 close 和 162 fegetenv / 80 fesetenv 不变。每次清零是否保持 caller MXCSR 仍由实际完整窗口门检查，未降低 MXCSR 标准。

完整新事件轴为 167：all_inputs_checked、retained_ELF_verified、factory 前后、ELF load 前后，40 组 reference 前后和 target 前后，再 worker_complete。所有计时、文件操作和 ctypes 参数构造仍在 target/fenv 窗口外；目标计时含窗口观察和恢复，不能称纯 kernel benchmark。

三条完整帧流各 513,024 字节，共 1,539,072 字节。每例保存 input/reference/native 全页面，最大单帧 28,800 字节。worker 仍为总 8 MiB，单文件 4 MiB，终态预留 262,144 字节；22 个固定文件 cap 合计 7,748,608 字节，小于扣终态 reserve 后的 8 MiB。parent 全原件 32 MiB、控制文件 4 MiB、两流各 131,072 字节不变。即使 copy/metadata/参考/target 失败，也收回已有完整或部分文件；不覆盖失败前缀，不自动重发。

子/父均 CPU soft/hard 30/31 秒、累计实际 parent+wait4 不超过 30 秒，AS 1 GiB，NOFILE 64，CORE 0，CPU8/nice15，子正常 alarm40、父 child watchdog45、外 timeout55。父 FSIZE32 MiB、子4 MiB分开；输出空间64 MiB、claim空间1 MiB原门不变。本次无 linker 子进程，监督期最多一个存活/已观察 child 身份。after-only 收集计入观察 wall，不把收集期另外称成强 hardwall。

首轮 CPU 成本为 parent 0.347439097 + wait4 child 1.743956 = 2.091395097 秒，子 wall 1.850647190 秒，launcher 终态前 wall 2.111868532 秒。新资格若执行，另记实际全部成本并与此前成本并列累计；未执行时不得预填成功或计成 0 成本完成。

本资格只覆盖有限 cut/aggregate 功能。真实 9093 的 q 范围资格、真实数据 N 生成与全局聚合、完整 planner、全输入机器证明、live MCP、NDU/模型质量和生产采用仍未由本合同获得。
