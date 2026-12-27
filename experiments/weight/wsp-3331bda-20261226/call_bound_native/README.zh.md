# 用 HIA 核验二项和均值下界

给定四组各 21 个计数，可以直接核验 84 个二项概率下界和 4 个均值下界。也能只给计数，在原生程序里从零求解全部 88 个分子。所有结论固定在分母为 $2^{40}$ 的整数网格上。**只有区间足以证明精确有理不等式时才会通过。** 端点靠得太近、证据不完整、摘要不符或下一格仍可行，都会导致拒绝。

[首轮协议](PROTOCOL.zh.md) · [追加加速方案](FAST.zh.md) · [追加求解方案](SEARCH.zh.md) · [公式、误差与边界](PROOF.zh.md) · [HIA 源](bounds.hia)

## 输入和判定

每组有 512 个观测，21 列依次是达到 $4/2^j$ 的计数，$0\le j\le20$。每组候选行有 22 列，前 21 个是概率分子，末项是均值分子。

- 二项点的上尾概率必须小于等于 $1/(800\cdot2^j)$，下一格必须严格大于该值。
- 均值检验先按计数构造向下舍入的直方图，再计算 13 个非负乘积。它们的均值必须严格大于 2000，下一格至多为 2000。
- 零分子表示没有正网格成立。该端点用哨兵占位，只检验第一正网格。176 个端点位不等于 176 次正统计量计算。

[HIA](emit.py) 生成每步的整数系数、混合因子及分字乘加，执行舍入、比较、严格性、相邻性和整表完成判定。[C11](traverse.c) 调度大整数多字遍历、拆分进位并提供有向界。[加速程序](fast.c) 对大计数改用反射后的短前缀，并仅向下计算，再用已证明的全局相对误差构造上界。若仍无法分离两边就回到五字双向计算。HIA 和 C11 都在可信计算范围内。[Python](kernel.py) 负责绑定可信输入、构建和版本，提供拒绝式接口。业务方须单独固定计数来源、抽样协议和网格定义。

## 公开合成实验

固定表包含全零、全中、稀疏和广泛分布的计数。88 组双端点全部通过，其中 25 个零哨兵。151 处合法范围内的单步增减、25 项输入和结构损坏、2 个短缓冲和 1 项不足精度都被拒绝。二项与均值在恰好相等时取不同方向，已用 HIA 显式测试。

下表是同一台 x86_64 Linux 机器的进程 CPU 中位数。前四项含输入解析、摘要与完整核验，每种预热后轮换运行 11 次。Python 大整数直接读解码后的列表，走独立的对称前缀公式。编译、动态库加载和求解不计入。

| 方法 | 毫秒 | HIA 乘加块调用 | 回到原五字两遍法的端点 |
|---|---:|---:|---:|
| 原五字两遍 | 59.761 | 1,175,324 | — |
| 反射后五字两遍 | 11.015 | 229,152 | 0 |
| 反射后四字单遍 | 5.385 | 101,974 | 4 |
| 反射后五字单遍 | 5.676 | 114,576 | 0 |
| Python 独立精确整数 | 37.715 | — | — |

首轮两遍法在这张表上慢于独立整数核验。大部分加速来自计数反射，尤其是全中一行，不能按相同比例外推到低计数表。四字单遍在本表最快，但另 512 个邻界测试中有 14 个需回退，五字单遍为零。下方使用五字单遍作为余量较宽的调用示例。

其余测试包括 256 个分散坐标。五字双向判定均与精确整数一致，缩为两字出现 24 个无法证明的坐标，均未将未知当作通过。另以高精度整数核对 4,144 次逐项加法或乘法的精确上下舍入、768 个完整表达式单侧的界与一次容量越界拒绝。原生与开发转译的语义摘要一致。

[从零求解](search.c) 只向原生程序传入计数，在每个正网格试探点由 HIA 判定，C11 以单调性二分。遇到不确定直接拒绝写回。完整候选再经未反射的五字双向法重做全部验收，才复制到输出。固定合成表共 3,617 次搜索判定，含内部重新验收的五次进程 CPU 中位为 172.217 毫秒。另三张新表的全部邻点都用独立整数核对，共计四张表 352 个下界。三种损坏计数均被拒绝，输入错误时输出缓冲保持原样。两条数值路径共享 HIA 原语，独立整数判定另在 Python 做。

## 调用示例

示例从合成数据读取预先封存的摘要。实际接入时，可信调用方要另行锁定原始计数及顺序。不得向候选提案方询问应信任哪份输入摘要。

~~~python
from accelerator import optimized
from kernel import ROOT, source, propose
from study import fixtures
from search import searcher
import json

fixed = json.loads((ROOT / "native.json").read_bytes())["facts"]
trusted = fixed["verification"]["counts"]
src = source(fixtures())
proposal = propose(trusted, fixed["proposal"])
with optimized() as (base, modes):
    report = modes[-1].verify(src, proposal, expected=trusted)
    assert report["slots"] == 88
with searcher() as (solve, program, binary):
    points, counters = solve(src, expected=trusted)
    assert points == fixed["proposal"]
~~~

实际接口接收规范 JSON 字节，不允许布尔型充当数字、未知字段、重复键或额外空白。若希望同时跑四种原生方法、Python 整数复核与单坐标扰动，可调用 [replay.py](replay.py) 的 experiment(counts, points, expected=trusted)。只想验收一份结果时，调用 verify 即可。点级诊断接口中 0 为假，1 为真，2 为不确定。禁止直接转成布尔值。

## 重现

需要 Python 3.10 以上、Linux x86_64、C11 编译器、ld 和 HIA 编译器。设置 COMPILER 指向能够导入 hepta 编译模块的父目录。建议在新目录构建，保留随附收据。源码目录需允许创建临时目录。

~~~sh
python3 -B emit.py
COMPILER=/path/to/compiler python3 -B build.py all --out generated
python3 -B build.py verify --out generated
python3 -B study.py --lib generated --compare native.json
python3 -B accelerator.py --lib generated --build --compare optimized.json
python3 -B proof_checks.py --lib generated
python3 -B search.py --lib generated --compare search.json
python3 -B replay.py --lib generated
~~~

上面的 Python 调用示例假定库直接在源码目录。如用 generated 构建，改用 optimized(ROOT / "generated") 和 searcher(ROOT / "generated")。单元测试在默认目录缺少库时自动使用开发转译。无 HIA 编译器时可用带未定义行为检查的 C 编译器在同一语义上复验。此时程序收据标记为 translated-test，不计作原生 HIA 测量。

~~~sh
python3 -B -m unittest discover -v
python3 -B study.py --translated --compare native.json
python3 -B accelerator.py --translated --compare optimized.json
python3 -B proof_checks.py --translated
python3 -B search.py --translated --compare search.json
~~~

[构建与 4,872 项原语测试](hia.json) · [首轮原生](native.json) · [首轮转译](translated.json) · [加速原生](optimized.json) · [加速转译](control.json) · [上下界核对](cells.json) · [从零求解](search.json)

这一组件仅核验指定计数上的数值命题。未验证样本独立、阈值代表性、抽样误差分配或任何外部系统的收益。跨设备计时和编译产物摘要可不同，重跑以相同输入、代码与语义判定为准。
