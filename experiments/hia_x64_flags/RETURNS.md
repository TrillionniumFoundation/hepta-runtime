# x86-64 固定正文的 Z3 返回值检查

[check_returns.py](check_returns.py) 直接解读 [results.json](results.json) 中十段实际指令正文，
与 [ARM64 绑定记录](../hia_arm64_flags/bindings.json) 里同一份 Core 的所有可达返回路径比较。
它独立于寄存器计划、JavaScript 符号项和数值模型，复用固定的 Core 解释器。
在 Runtime 根目录按 [说明](README.md) 设置 H，使用 Python 3.10 以上和 z3-solver 4.15.4。

```sh
set -eu
node experiments/hia_flow_plans/run.mjs "$H"
node experiments/hia_arm64_flags/run.mjs "$H"
node experiments/hia_x64_flags/run.mjs "$H" test
python3 -IB experiments/hia_x64_flags/check_returns.py
```

最后一条命令可以单独复验冻结的记录。前三条从固定原文重新生成 Core、计划与对象，
检查程序、正文与容器的对应。所有摘要及顺序必须一致，不接受外部对象输入。

模型按小端拆分字节，读取 SysV 或 Win64 的入口参数，分别追踪 AL、AH、AX、EAX、
条件码、寄存器和相对于入口 RSP 的栈偏移。所有栈写入都必须落在
Linux 的红区子集或 Windows 的影子空间子集内。
非易失寄存器写入、任何未定义读取和未建模编码均拒绝。
读写偏移必须和已记录的集合相同。末尾 RET 的返回地址单独核对，
其固定的八字节读取不计入正文的临时读写集合。

五份程序分别检查所有 u32 输入。Core 解释的路径界为 34 个基本块，
每个程序都要证明无截断且存在返回路径。缩到 33 时交换循环必须出现截断。
十份正例都需要证明返回值或返回地址不一致的公式不可满足。
每份正文再反转一个条件或将一次加法改成减法，要求找到差异并重放具体反例。
最后检查 22 个结构负例。固定复验结果为
`HIA-X64-PROOF 10 equivalent, 22 shape refusals`。
不同求解器进程可以找到不同的有效反例。

检查假设 ABI 提供有效栈区、入口参数与返回地址，信任 Core 翻译、指令模型和 Z3。
这些是特定正文和有限路径上的位向量结果。程序没有链接或执行这些样本，
未验证系统加载器、实际处理器、任意机器码、执行时间或通用内存语义。
