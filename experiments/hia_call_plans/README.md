# 跨函数展开、公共表达式与显式 ARM64 提案

这个实验把一份含内部调用的普通 HIA v2 模块交给两个独立流程。第一条用 HIA 前端、Core 接纳器和 typed 发码器直接生成完整 Linux ARM64 ELF，保留内部函数和真实 BL 指令。第二条按值展开调用，合并相同的表达式。Agent 可以查看自动生成的 HIAREG02 草案，也可以独立提交代数化简方案。只有提案、原始 Core 和最终机器字通过检查且长度达到门槛，显式选择才返回提案对象。

原来的 [标量选择器](../hia_portable_choice)、[Agent 服务](../hia_scalar_agent) 和 [控制流提案](../hia_flow_plans) 均保持原样。此处是独立的本地 Node CLI，不注册生产工具或启动网络服务。

## 复验

在可信的 hepta-runtime 工作树中使用 Node.js 22 以上版本，H 指向 [Hepta bd83e57](https://github.com/TrillionniumFoundation/Hepta/tree/bd83e57e522d5717e22e8b2bd2aded9208f0caaa)。保留 LF。`dependencies.json` 固定两仓各六个依赖。无需 npm 或预先生成的 HIA 编译器二进制。

```sh
set -eu
D=experiments/hia_call_plans
W=$(mktemp -d)
node "$D/run.mjs" "$H" test >"$W/results.json"
cmp "$W/results.json" "$D/results.json"
node "$D/run.mjs" "$H" example >"$W/request.json"
node "$D/run.mjs" "$H" suggest <"$W/request.json"
node "$D/run.mjs" "$H" choose <"$W/request.json" >"$W/choice.json"
node "$D/run.mjs" "$H" artifact <"$W/request.json" >"$W/score.o"
sha256sum "$W/score.o"
```

`example` 输出一个可编辑的 JSON 请求。最多 65,536 字节，字段必须为 source、symbol、plan、objective、minimumSaving、inlineLimit。source 是最多 8,192 字节的 v2 原文。plan 是最多 4,096 字节的 HIAREG02 文本。objective 选 textBytes、objectBytes 或 baseline，minimumSaving 为非负安全整数，必须严格缩小。inlineLimit 为 0 至 4,096 的整数，限制对原始语义和共享表达式展开收取的块访问与操作数目。

- `suggest` 忽略请求中的旧 plan，公开一份草案并同样验算。不会直接选择它。若有条件分支，草案来自不等分支。需要检查 comparison 和 reason。要使用草案，复制 suggestion 到新请求的 plan 再调用 `choose`。
- `choose` 输出选择回执。`artifact` 重新检查同一请求，只输出所选对象。请核对回执中的 artifactSHA256。超出展开或多项式预算、无效计划、符号不符、反例及节省不足均保留原始多函数 ELF。原文不可接纳、超出支持范围、基线生成或字节核验失败时无可返回的对象。
- 另可在 Linux ARM64、有 C++17 编译器的受信主机执行 `node "$D/run.mjs" "$H" native`。该模式不读标准输入，只在三份固定样例的完整回执逐字节匹配后链接九个已绑定的对象。分别构建原版、公共表达式版、手写提案版，三次运行合计要求 589,824 个返回值和九个前缀校验和全部相符。只有该命令的独立输出可作为本机运行证据。

## 结果和例子

V8 按冻结样例执行了 HIA 工具、指令核对及 JS 语义重放。下表单位为字节，原正文包含全部内部函数。列出的长度无法直接推导延迟或吞吐量。

| 来源 | 原正文 | 共享表达式正文 | Agent 正文 | 原对象 | Agent 对象 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [score](score.hia) | 692 | 32 | 20 | 1232 | 632 |
| [combine](combine.hia) | 384 | 36 | 32 | 920 | 640 |
| [weight](weight.hia) | 256 | 44 | 8 | 768 | 616 |

- score 使用三个函数、七个块和六处调用。导出入口在正文偏移 276。令 s 为 x+y，则 pair 返回 s²，delta 返回 2s²+sz。两次相同的 delta 调用及两条分支归并为 s(5s+2z)。当 x=y 时 pair(x,x) 也给出 s²。只把相等路径的实参换成两次 delta 的结果，就会在 (1,1,0) 得到 272 和 20 的差异。
- combine 的六个参数组成 2(a−b)(c−d)(e−f)+1。交换一对减法实参会在 (1,0,1,0,1,0) 得到 3 和 4294967295。对乘积做交换归一化不会改变调用参数的原始顺序。
- weight 的额外项为 2³⁰x(x−1)y(y−1)。两个相邻整数之积均为偶数，故此项按 2³² 回绕为零。系数改成 2²⁹ 后，(2,2) 给出 2147483652 和 4。

冻结的 [results.json](results.json) 含八个函数、27 个保留原件或拒绝对照，以及 12,288 次提案数值对照。受信工具经 V8 解释。未以这份回执宣称执行过目标程序。

## 能证明什么

1. 基线域限于 Core v9、2 至 12 个按被调用者在前排列的函数，唯一导出在最后。每个函数收 1 至 6 个 u32，返回一个 u32，无效果。支持常数、加减乘回绕、内部调用、向前跳转和块参数。允许导出函数入口按两个不同公开参数的相等关系分一次支。所有函数与块必须可达。禁止递归、循环、外部调用及内存操作。
2. [基线核对](baseline.mjs) 独立构造这个子集预期的全部机器字及 ELF，逐字节比较。检查每个函数的 4096 字节栈帧、链接寄存器保存与恢复、32 位参数截断、实参装载次序、BL 目的、条件、每条边的并行传值、返回和符号范围。仅返回 HIA 产生的原件。原始代码要求调用者提供足够且可访问的对齐栈。
3. [展开器](expand.mjs) 分别用无缓存调用解释和带调用缓存的表达式图，为每个函数的独立形参构造结果。函数名和有序实参节点共同确定缓存键。只对加法和乘法交换操作数。逐个检查两种表示，随后对导出结果与实际候选对象中读取的机器字做[有限差分比较](../hia_portable_choice/polynomial.mjs)。指令检查、对象模型和诊断均复用已固定实现。
4. 相等分支把一变量替换为另一变量。不等分支先比较该路径多项式在整个域上的延拓。若不等见证恰好落在对角线上，则固定其余变量，沿一个坐标向前检查 49 个邻点。总次数至多 48，所以第 49 阶前向差分为零。若这 49 点都为零，起点也必须为零，产生矛盾。最小见证坐标至多为 48，故邻点仍在 u32 域。最终将反例代回真实控制流及解码后的提案复算。
5. 以上判据覆盖该模型允许的输入，信任边界包括工具解释器、前端、模板和机器指令到硬件语义的对应、JS 检查实现及运行时。这里没有通用全程序等价证明、栈空间保证、内核验证的硬件定理或速度承诺。
