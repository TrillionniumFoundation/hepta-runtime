# 五组 ARM64 指令的返回值证明

[Returns.lean](Returns.lean) 复用 [Frame.lean](Frame.lean) 的译码器、寄存器和 Z/C 模型。
`realizes n words source` 要求词序列通过原作用域检查，并对任意初始状态证明以下三项。

1. 执行成功，返回到原 X30。
2. 原帧合同成立，X10 及以上寄存器、SP 和模型内存保持不变。
3. W0 恰好等于对入口参数计算的 Core 返回值。没有假定参数相异、初始条件码或其他寄存器取值。

| 定理 | 源程序 | 证明要点 |
| --- | --- | --- |
| bound_mix | flow_mix | 无符号比较、分支实参顺序和异或交换 |
| bound_loop | flow_exchange | 交换循环的完整递推式、u32 递减与奇偶性 |
| bound_logic | flow_logic | 两个 CCMP 的后备位、六种比较、选择和分支实参 |
| bound_late | flow_saturate | 回绕和小于左操作数等价于无符号进位 |
| bound_edit | z | 乘 65537 等价于原数加左移 16 位，结果按 32 位回绕 |

## 复验

在 Runtime 根目录按 [基础实验](README.md) 设置 Hepta 路径 H。
使用 Node 22、Python 3.10 以上标准库及 Lean 4.19.0。
先从原始源码重建 Core 绑定及对象，然后运行证明。生成器要求输出路径不存在。

```sh
set -eu
D=experiments/hia_arm64_flags
W=$(mktemp -d)
node experiments/hia_flow_plans/run.mjs "$H"
node "$D/run.mjs" "$H"
python3 -IB "$D/check_returns.py" "$W/Observed.lean"
lean "$W/Observed.lean"
```

只复核冻结记录时可以直接运行最后两条命令。生成文件共 25,353 字节，
SHA-256 为 `74bafe2fa7dcd3fb46bad6d05faba49e613acc25112e94d17c4fad1b18180287`。
Lean 返回 0，五条 bound 定理列出的依赖仅有 `propext`、`Quot.sound`
及部分证明使用的 `Classical.choice`。固定布尔检查由内核归约。
无需外部 SMT 求解器。

[check_returns.py](check_returns.py) 固定两个 Lean 源文件和 [bindings.json](bindings.json) 摘要。
它按记录中的真实入口、指令与边参数重新生成五个 Core 函数表达式，
把 29 个指令字按小端编码，逐项核对五个平台共 25 个正文摘要。
Lean 直接核对字面指令和重建表达式上的命题。循环回边由 `swapEquation`
连接到对自然数递归的 `swap`，没有按特定轮数截断。

范围限于这五个固定纯 u32 函数。Core 到 Lean 的小型表达式翻译器、原文到 Core 的转换、
实际对象提取和 ARM64 硬件与模型之间的对应仍需信任。证明没有覆盖其他指令、系统调用、
外部链接、内存程序、时序或任意 Agent 提案。
