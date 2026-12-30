# 两仓已有 HIA 调用链的等价检查与实测

本实验逐路径分析 Hepta 与 hepta-runtime 固定快照中的全部 `.hepta`，包括以此扩展名保存的 Core JSON。筛出 9 份自带的纯标量多函数输入，逐份使用仓库原文。另取 Hepta 已提交的一个带条件分支的 v2 测试常量作补充。**10 项均为仓库已有样例或测试。** 这些结果只代表标量调用子集，不能推断有副作用的业务程序也具备同样覆盖率或性能。

## 枚举与判定

Hepta 使用 [475313f](https://github.com/TrillionniumFoundation/Hepta/tree/475313f4cc9233484aae1505ae133b06d97f7b68)，本次文件树核对为 `5944055151966c326beb3a1f316e03fc634990a4`。Runtime 使用 [27536d0](https://github.com/TrillionniumFoundation/hepta-runtime/tree/27536d056f1e61517b6e3a02358461c034c149f6)，核对 Git blob 和 Hepta 的 hia_runtime_corpus/sources.jsonl。按路径统计，内容去重后两仓各为 559 和 636 份。没有对其他扩展名下全部内嵌片段做数量声明。

[枚举器](inventory.py) 只做静态分析，调用原仓装配前端或 Core 验证器。分类按下表顺序互斥。详见 [Hepta 清单](Hepta.jsonl)、[Runtime 清单](hepta-runtime.jsonl) 和 [分类摘要](inventory.json)。

| 分类 | Hepta | Runtime | 判定原因 |
| --- | ---: | ---: | --- |
| 常规前端未通过 | 0 | 3 | 1 个研究浮点 profile 和 2 个缺少其他定义的前缀片段 |
| 至多一个函数 | 72 | 22 | 不属于跨函数对象 |
| 多函数但没有 call | 9 | 1 | 无内部调用边 |
| 存在声明效果 | 473 | 764 | 需保留读写、资源或其他效果 |
| 单参数 u32 | 3 | 0 | 纯加减、常量与直接调用 |
| 单参数 u8 | 3 | 1 | 同上，需处理窄整数 ABI |
| 无参数，返回 u8 | 2 | 0 | 静态调用入口 |
| 合计 | 562 | 791 | 1,353 条路径 |

对存在声明效果且有调用的文件，还按每个不声明效果的函数向下遍历其调用关系，未找到带调用且整个可达子图均无声明效果的入口。该筛选没有把声明过宽的函数自动视为无副作用。其他文件既未由该实验生成机器码，也未运行。

Hepta 的 8 份输入来自 examples/hia_safe_core，包含四层调用、重复调用和无参数入口。8 份也已逐字节核对存在于 574d910。Runtime 的 experiments/hia_agent_edits/calls.hepta 只有 work 对 one 的调用可从公开入口到达，另一个私有函数 two 仍纳入机器码检查。补充样例是 tests/test_hia_machine_source_map.py 中的 FLOW，由 AST 读取字符串并核对摘要，不执行该测试模块。它不计入 1,353 份文件。

## 优化、验证与回退

1. 复用 [跨过程计划](../hia_interprocedural_plan/) 的启动、MCP 和等价查询。验证每份固定原件的源摘要与 Core。原文直接交给 HIA 汇编器，Core JSON 仅在前面加 HBJ1。要求原始对象与同一 Core 的规范 HIA 文本生成的对象逐字节一致。
2. [一元归约](affine.py) 使用原仓 propose_leaf_call_expansion 和 verify_leaf_call_expansion，逐轮验证真实调用点，消除调用后只保留唯一公开函数。将加减链归约成模 2 的 8 次方或 32 次方的仿射形式。本组只接受单位系数平移或无参数常量。原件、展开和归约三个版本都生成原始参数宽度的 x86-64 普通对象。
3. [分支归约](branch.py) 独立解释真实的条件分支和内部调用。FLOW 的公开函数在 flag 为真时返回 x+1，否则调用 helper 求 2x 再加 2。显式提案只计算一次 inc=x+1，再按 flag 选择 inc 或 inc+inc。用回绕位向量验证整个输入域。故意交换两臂时，x=0、flag=true 即产生 1 与 2 的反例。
4. 通过真实本地 MCP 获取寄存器版及 HIAOKR01 回执。内部 u32 表达式保留 u8 结果掩码，布尔条件取参数低位。分别按两个 ABI 的寄存器传递和返回语义，对任意高位核对源结果和实际机器码结果。u32 只作为内部计算表示，原始 C 接口仍按 u8、u32 或 bool 调用。没有给无参数例子添加虚假实参，这两项使用普通常量对象。
5. [普通 x86-64 读回器](ordinary.py) 检查 ELF、公开入口、真实相对调用目标、条件分支与栈槽，两臂均遍历。包括公开入口不在首位、无参数和不可达私有定义，对每个函数入口分别做返回值等价检查。额外复用已有寄存器读回和 AArch64 读回。ARM 无参常量逐字检查 7 条指令。所有差异查询均要求 unsat。10 个错误提案都获得具体的返回值差异。
6. x86-64 按 .text 字节数严格改善才替换，逐例验证显式 rollback 与 1 字节替换预算都恢复原始对象。ARM 只产出并核对归约后的普通和可用的寄存器对象，未取得原始多函数 ARM 对象，不报告相对 ARM 原件的改善。

## 实测

[逐例证据](proof.json) 包括原件与 Core 摘要、展开位置、证明摘要、归约文本、寄存器计划、错误提案反例和选择。19 次 MCP 请求，2,306 组 Hepta VM 对照，包含 4 个一元 u8 程序的全部 256 种值。共 56 份 [固定摘要对象](objects.sha256)，其中 38 份 x86-64、18 份 ARM64。所有对象均核对链接前后正文。只有下述受信集合通过门禁后运行。

| 原有文件或测试名 | 原 x86 字节 | 选中 x86 字节 | 选中 / 原件 CPU 用时 | ARM 归约 / 寄存器字节 |
| --- | ---: | ---: | ---: | ---: |
| scalar_calls_depth4 | 443 | 15 | 0.253 | 76 / 24 |
| scalar_calls_repeated | 270 | 8 | 0.326 | 48 / 16 |
| source_calls_depth4_u32 | 428 | 8 | 0.251 | 48 / 16 |
| source_calls_depth4_u8 | 443 | 15 | 0.252 | 76 / 24 |
| source_calls_repeated_u32 | 270 | 8 | 0.326 | 48 / 16 |
| source_calls_repeated_u8 | 285 | 15 | 0.309 | 76 / 24 |
| source_static_calls_depth4_u8 | 416 | 93 | 0.410 | 28 / 无 |
| source_static_calls_repeated_u8 | 258 | 93 | 0.556 | 28 / 无 |
| Runtime calls.hepta | 330 | 15 | 0.422 | 76 / 24 |
| 附加 FLOW 条件调用 | 398 | 21 | 0.434 | 128 / 40 |

本机为 Ryzen AI MAX+ 395，逻辑 CPU 8。x86-64 [固定驱动](driver.cpp) 对每份实现按实际 C ABI 核对 4,096 次返回值。两种链接顺序，每种预热后 36 轮，每轮每版 524,288 次间接调用并核对和，均衡轮换位置。无参和 u8 的输入会重复。表中是同轮线程 CPU 用时比的中位数，包括循环和调用成本。相对原件 10 个条件均稳定更快。相对仅展开的普通单函数版有 9 个稳定更快。两种链接布局和两种时钟均有至少 25/36 轮低于 0.95 才列为更快，高于 1.05 才列为更慢。这是描述性规则。

[原始 CSV](samples.csv) 无表头，前五列为案例号、布局、轮次、执行顺序、单遍和。其后先列各版线程 CPU 时间，再列各版单调原始时钟时间，单位纳秒。各版固定按 original、flat、folded、reg 排列，无参例子省略 reg。详见 [统计](stats.json)。

ARM64 使用 freestanding 驱动和 QEMU 10.2.1 对 18 份对象各执行 4,096 次结果检查，总计 73,728 次，全部通过。不取模拟器速度，不推断设备或移动系统部署可用性。

## 复验

使用可信 Linux x86-64，Python 3.12 及 Hepta 依赖，Python 3.14.4 与 z3-solver 4.15.4.0，G++ 15.2、Clang/LLD 与 llvm-objcopy 21.1、taskset、qemu-aarch64。D 是本目录，HE 和 RT 是上述固定检出根目录。RT 可只含原相对路径下完整的 791 个 HIA 文件。只复算静态清单和计时记录时，不运行程序对象。

~~~bash
set -euo pipefail
umask 077
W=$(mktemp -d "$PWD/real.XXXXXXXX")
python3.12 -IB "$D/inventory.py" "$HE" "$RT" "$W" > "$W/inventory.json"
for f in inventory.json Hepta.jsonl hepta-runtime.jsonl
do
  cmp "$W/$f" "$D/$f"
done
python3.12 -IB "$D/stats.py" "$D/proof.json" "$D/samples.csv" | cmp - "$D/stats.json"
~~~

按 [跨过程计划说明](../hia_interprocedural_plan/README.md) 配置 B、SRC、Q、EXPS、HIA、REG、R、ZPY，其中 HIA 用 e4ff3f3 开头的种子。I 是 hia_interprocedural_plan 源码目录。全部路径来自可信调用者。只检查真实发码和证明时使用第一组命令。重测受信程序集时使用最后一条，替换 8 为本机可用的逻辑 CPU。

~~~bash
export B SRC Q EXPS HIA REG R I HE RT
opts=(--home "$B" --baseline-source "$SRC" --paired-source "$Q" --hepta-root "$HE"
      --checker "$R" --experiments "$EXPS" --hia "$HIA" --reg "$REG")
"$ZPY" -IB "$D/verify.py" "$I" "$RT" "$W/checked" "${opts[@]}" > "$W/proof.json"
cmp "$W/proof.json" "$D/proof.json"
cmp "$W/checked/objects.sha256" "$D/objects.sha256"
bash "$D/run.sh" 8 "$ZPY" "$W/native"
~~~

[执行驱动](observe.py) 在完整验证报告和全部 56 份对象摘要均匹配后才链接运行。主机、种子、原有 Core 语义、解码器、Z3、ABI 和可用栈仍属信任边界。测量范围没有涉及任意 CFG、间接调用、递归、内存效果、设备授权、机器全状态证明或应用端到端速度。
