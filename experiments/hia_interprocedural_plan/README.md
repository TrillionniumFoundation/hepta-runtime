# 在 HIA 模块包上验证跨函数提案

这是 Linux x86-64 本地实验。入口读取 Hepta 现有的 `hia.package.json`、HIA v2 原文或包声明中的 Core JSON。原始输入保留真实模块导入、typed call 和内部函数调用。提案在包的调用关系和实参上下文里展开、归约，再由同一组 HIA 汇编器生成对象。任意输入只做提案、检查和汇编。单独的离线基准只运行预先固定摘要的测试程序。

## 从现有工程开始

先按 [普通 AArch64 基线安装说明](../hia_register_arm_baseline/) 准备本地双目标 MCP。这里只选择 x86-64。B 为安装目录，SRC 为 hia_register_arm_baseline 实验源码目录，Q 为 hia_paired_register_policy 源码目录，E 为 Hepta 根目录，EXPS 为 hepta-runtime 的 experiments，R 为 hia_register_x64。HIA 指向 e4ff3f3 开头的 hia-self-whitespace，REG 指向 35184be 开头的 hia-reg。ZPY 使用 Python 3.14.4 和 z3-solver 4.15.4.0，禁用 HEPTA_HIA_ 配置。D 为本目录。使用可信的私有目录和固定依赖。

~~~bash
set -euo pipefail
umask 077
export B SRC Q E EXPS R HIA REG
W=$(mktemp -d "$PWD/calls.XXXXXXXX")
opts=(--home "$B" --baseline-source "$SRC" --paired-source "$Q" --hepta-root "$E"
      --checker "$R" --experiments "$EXPS" --hia "$HIA" --reg "$REG")
"$ZPY" -IB "$D/check.py" "$W/cases" "${opts[@]}" > "$W/report.json"
cmp "$D/report.json" "$W/report.json"
p=("$ZPY" -IB "$D/planner.py" "${opts[@]}" --package "$W/cases/credit")
"${p[@]}" > "$W/offer.json"
cmp "$D/credit.json" "$W/offer.json"
"${p[@]}" --check < "$W/offer.json" > "$W/decision.json"
"${p[@]}" --check --rollback < "$W/offer.json" > "$W/restored.json"
~~~

将 --package 的值换成自己的已声明模块包即可单独使用 [提案入口](planner.py)。默认输出 [显式提案示例](credit.json) 所用的实验 JSON 记录。steps 采用 Hepta 的原有叶调用展开证据，local、flat 和 context 为真实可解析的 HIA 源。采用原仓渲染器输出规范 v1 文本。可在保持接口的前提下另提 context。--check 从标准输入读取完整提案，重新解析锁定原件并逐步检查。修改原文后需重新产生提案。实验 JSON 没有新增 HIA 语法。

通过后按实际 .text 字节数在已验证的六个版本中选择，只有严格缩小才改变版本。同成本保留较早的版本。--max-text 限制替代品，--rollback 强制恢复原始对象。返回前核对活动字节和摘要。调用方应验证 decision.object_base64 与 decision.active_sha256 绑定，只使用指定的活动对象。任何拒绝或异常都应保持调用方原件。错误提案无产物，返回值不同会给出可复查的具体输入。

## 检查链

1. 对照 Hepta 574d910 的 core_module_graph.hepta 摘要，使用可信 HIA 种子生成 88,396 字节的本机图解析器，校验固定摘要 b0c888d8 开头再加载。调用项目原有 create_module_package_lock 和 link_locked_module_package。HIA 图解析器处理导入与符号，宿主负责读取包、接口、Core 检查与物化。提案绑定完整包锁和已链接 Core。
2. [规则](rules.py) 在每轮明确列出叶被调函数，复用 Hepta 的 propose_leaf_call_expansion 和 verify_leaf_call_expansion，逐调用点校验原始操作顺序、实参和返回绑定。全部调用消除后，只投影唯一的公开入口。保留调用的 local 对照独立处理每个函数，把每次调用当作不透明新值。context 对完全展开的入口运行同样的常量折叠、逆运算消除、相同表达式复用和死值删除。
3. 对原始 Core 递归建模，在任意实参低 32 位上比较各重写的返回值。仅接受位向量差异查询为 unsat 的版本。这个检查不依赖归约规则自身宣称等价。仅以字节成本选择，测量没有反馈到选择器。
4. 四份普通源码重新解析并核对规范 Core，再交给纯 HIA 入口直接生成 SysV ET_REL。[普通对象读回](read_calls.py) 复用运行时 ELF 与外层包装器检查，按真实 CALL 相对位移递归建模实参区、结果指针、局部栈和寄存器。要求每个内部函数的字节范围完整、不重叠且都被访问。核对内部调用次数和每份普通机器码返回值。
5. 对 flat 和 context 分别经本地真实 MCP 请求自动寄存器方案。对应的普通基线必须与前一步逐字节摘要一致。核对 HIAOKR01、重新汇编和独立寄存器对象解码，并直接比较原始多函数机器码与最终寄存器机器码的模型返回值。

## 实例与拒绝

[样例构造](samples.py) 中 work 直接使用 Hepta 仓 tests/test_hia_module_package.py 的 APP_SOURCE 和 tests/test_hia_core_module_graph_native.py 的 project()。两个模块内都叫 work，app 经 use 别名导入 lib 的加一实现。另六项为使用同一包格式的本地合成案例。credit 跨三个模块、四个函数，分两轮展开。cancel 在同一模块内重复调用私有函数。sweep 与 polynomial 用于放大两种可优化结构。

[重放](check.py) 进行了 17 次 JSON-RPC 请求。7 个工程各比较 6 种实现，共 42 份固定对象。原始 Core 每项用 128 组输入对照 Hepta VM。每项均拒绝错误 Core 摘要、缺失证据、伪造调用目标、用内联版冒充单函数对照、变更导出、只改注释后的陈旧提案，以及合法但返回错误的代码。后者的反例用 VM 复算。

一个重要的边界在 polynomial。16 步 Horner 计算的实参 x 为 0 时结果只取末项。将上游原文中的 x 分别改成 1、2、37，重新建立正确的新包锁和展开证据，再提议旧归约，三次全部被语义检查拒绝。每次均由原始和候选 VM 复现不同结果。含这三项共 52 个拒绝对照。[完整记录](report.json) 保存逐项摘要、成本、调用点和反例。

## 本机结果

正文是 ELF 整个 .text 的字节数，含普通对象的 ABI 包装器和内部函数。flatreg 对已展开、未做本实验归约的单函数应用原有自动寄存器调度。contextreg 加入调用上下文归约后使用同一自动调度。相对 flatreg 可单独观察归约的增量。

| 工程 | 原件 | local | flat | context | flatreg | contextreg | contextreg / flatreg 同轮 CPU 用时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| work | 230 | 230 | 131 | 131 | 8 | 8 | 1.000 |
| unmask | 370 | 351 | 224 | 154 | 18 | 5 | 1.000 |
| credit | 612 | 593 | 231 | 180 | 16 | 5 | 1.000 |
| bias | 375 | 375 | 220 | 157 | 23 | 8 | 0.999 |
| cancel | 527 | 527 | 398 | 164 | 17 | 3 | 1.000 |
| sweep | 1258 | 1258 | 948 | 180 | 101 | 5 | 0.322 |
| polynomial | 866 | 866 | 756 | 180 | 90 | 5 | 0.341 |

7 项 contextreg 对比原件和 local 都更快。相对 flatreg 只有两个长算术例子达到方向阈值。sweep 的两段可逆操作在跨调用展开后抵消，polynomial 在常量实参下折叠。其余五个小函数即使缩小正文，也未显示相对 flatreg 的稳定加速。work 两份寄存器实现字节相同，实际选择 flatreg。部分普通实现字节相同但地址不同，计时仍会有差别。

实测 Linux x86-64，Ryzen AI MAX+ 395，逻辑 CPU 8，G++ 15.2.0 仅编译 [计时驱动](driver.cpp) 和链接。两个链接顺序，逐对象核对全部链接正文。每份实现采用相同签名的独立函数指针间接调用。逐项检查 16 个边界值构成的三元笛卡尔积及 4096 个伪随机三元组，短签名只取对应前缀。每组预热后 36 轮，每轮每版 524288 次调用，顺序均衡轮换。每批核对结果和。保留 [正序](forward.csv) 和 [反序](reverse.csv) 全部记录。order 的 1 至 6 按表中的版本顺序。时间单位纳秒，w_ 为单调原始时钟，其他时间列为线程 CPU 时钟。

[统计](stats.py) 用同轮时间比。两种链接布局和两种时钟均有至少 25/36 轮低于 0.95 才列为更快，高于 1.05 才列为更慢。这是描述性规则。计时含循环和 ABI 开销，未控制全部同核干扰，未测内联到调用者的批量任务。

~~~bash
"$ZPY" -IB "$D/stats.py" "$D/forward.csv" "$D/reverse.csv" | cmp - "$D/stats.json"
# 仅对内置受信样例重新测量，需 G++、GNU objcopy 和 taskset
bash "$D/run.sh" 8 "$ZPY" "$W/bench"
~~~

## 范围

仅限首函数为唯一导出的无环、无副作用、全定义 u32 程序。每函数单基本块，1 至 6 个参数、1 个返回，最多 8 模块、8 函数，每函数最多 64 个操作，静态共 256 个操作，动态 128 次函数访问。只支持常量、回绕加减乘、按位与或异或和已解析的直接调用。还受原生入口、检查器、寄存器分配与求解预算限制。没有处理递归、分支、缓冲区、借用、外部符号或任意全程序。依赖可信种子、解释器、解码器、模型、宿主和可用栈。未证明编译器整体正确、时间等价、全部状态安全或全局最优。没有执行外部提案，没有部署或发布。
