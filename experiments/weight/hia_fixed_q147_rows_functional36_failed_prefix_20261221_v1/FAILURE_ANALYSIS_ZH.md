# 固定行构造器首轮失败：完整原件与测量边界

唯一正常执行退出 1，不是资源超限或进程崩溃。实际完成 1 assembly、3 verify、2 emit、1 compile wrapper。factory 返回36个固定用例，但仅第0项 p00 各调用一次参考和目标；其余35项未运行。完整36资格失败，不能因首例输出相同改写为通过。

## 原件直接证明的事实

- return_u64=0、高32位=0。
- 12352 B actual 与 expected 三完整映射页逐字相同，SHA-256 为383bba85417d1e3af08a397ce6eb1b34f1e4b9ff8794676078098be61ee9deb1；原input与canary保持。
- MXCSR before=0x1f80，after=0x1fa0，差异仅 precision/inexact sticky bit 0x20；控制位相同。original与restored均0x1fa0，恢复通过。
- 12条events、一条CALL_RESULTS；3映射全部关闭，2次只读保护返回；fegetenv5次、fesetenv2次。有确定的目标返回，unknown_execution_prefix=false，无cleanup。
- ELF38432 B / 02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739；完整机器文本、对象、Core和link日志保存。
- 父0.307035669s + wait4子2.800591s = 3.107626669s CPU；child wall3.219738688s。局部target CPU记录0只说明计时粒度，不是零成本。

## 可证明的归因边界

唯一拒绝谓词是每例完整MXCSR不相同。原before采样之后还存在durable event写入及其lstat/fstat/readback、计数和参数准备、开始计时；目标返回后还有结束计时与记账，然后才get after。因此两次采样未隔离目标边界，既不能据此证明目标算术破坏MXCSR，也不能把该位独立归因于某一个宿主函数。源码明确证明窗口含这些路径，但原记录没有给出其中每一步的独立状态。

根节点已要求下一独立源码版本：durable事件、文件元数据、全部计时和参数预构造移到环境配置/采样窗口外；配置与before采样后，仅保留必要整数包装、唯一目标调用和紧邻after采样，再恢复caller。每次完整MXCSR比较不降为控制位比较。优先复用本次实际已建成的同ELF，避免新编译。首例已消费1次，未来若再次运行必须另计。原失败key/claim不重发，本说明不授权新执行。

## 保全口径

原root admission/tool terminal、完整claim、父子输出和源准备均归档。after-only核对只读原页、JSON、CRC和SHA，不调用fixture、reference、compiler、native或getter。原失败记录、原unknown=false和所有累计成本保持。
