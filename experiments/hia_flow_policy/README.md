# 让 Agent 在整个标量函数上提出并验证改写

[choose.py](choose.py) 接受原始 HIA、输入画像、至多三份外部改写和选择目标。客户端沿控制流替换块参数、合并相同计算、删除无用值，把分支两边的纯计算和返回结果合成一个选择表达式。外部提案和自动提案经过同样的检查。通过真实的 [MCP 服务](../hia_nominal_mcp) 从文本和规范 Core 两路发码并核对每个对象。两个入口共享发码器。被选候选、拒绝语义不同的候选后的基线、显式回退后的原件都再发码并核对全部字节。客户端只返回选择和源码，没有调用模型 API、安装、写回文件或运行提交的对象。

## 运行

在可信的私有 Linux x86-64 目录按[局部编辑客户端](../hia_agent_edits)配置 HEPTA、INSTALL、Python 3.12 和 z3-solver 4.15.4.0。相邻目录 hia_x64_policy 和 hia_agent_edits 也可用 --policy 和 --editor 指定。清空 HEPTA_HIA_* 选项并独占该安装。以下 D 为本实验绝对路径。

~~~sh
set -euo pipefail
W=$(mktemp -d)
client() {
  python3 -IB "$D/choose.py" --hepta-root "$HEPTA" --install "$INSTALL" "$@"
}
client < "$D/job.json" > "$W/decision.json"
client --replay --queries > "$W/full.json"
python3 -IB "$D/recheck.py" < "$W/full.json"
~~~

[job.json](job.json) 做无符号 32 位饱和加法。profile 每行是正权重和按顺序传入的 u32。权重上限一百万，最多 64 行。objective 可取 weighted_instructions 或 text_bytes。stack_limit 是替换品允许使用的最大入口下方栈字节数，含两个帧指针和内部返回地址。外部候选按数组顺序先于自动候选，目标相等时保持先到者。仅严格改善才替换。原件可能超出替换预算。rollback 为 true 时再次核对原件并在 active_source 返回。输入上限 128 KiB，单个源码上限 16 KiB。协议、后端、未知编码或求解错误会终止选择，调用者须保留原件。

## 证明覆盖的行为

- [Core 解释器和提案生成器](flow_core.py)只处理一个纯函数、一个显式导出、1 至 8 个 u32 参数和单个 u32 结果。v8 或 v9，最多 16 块、64 个操作。支持常数、回绕加减乘、位运算、比较、布尔操作、选择、分支和跳转。拒绝循环、可能陷阱的算术、访存和效果。仅在这个域内提前计算两侧的值。
- [机器码解码器](flow_machine.py)复用[单块实验](../hia_x64_policy)的 ET_REL 和 SysV 包装检查，解析实际编码、相对跳转、局部槽和输入向量。遍历两侧控制流，拒绝不明目标、循环、未初始化读取或未覆盖字节。最多 512 组指令、8192 步遍历、12 层条件。Core 最多访问 256 次块。执行指令数计入包装、调用和返回，没有为微操作、延迟、预测或缓存估时。
- 分别检查原件和候选的 Core 返回值与机器模型的 RAX，再比较两份 Core 和两份机器输出。对任意 64 位实参字做位向量不等式查询，画像仅用于排序。每项均为 unsat 才能入选。sat 给出反例。例如把进位的小于改为小于等于，第二个参数为零时就可能返回错误饱和值。依赖合法栈、ABI、运行环境、正确的解释器、解码器和 Z3。没有证明外部效果或任意机器代码正确。
- [回放记录](observed.json)含 10 个选择情形、11 个非法请求及 108 次 MCP 请求。共 49 个判断，45 个 unsat，4 个 sat 来自两份错误改写在 Core 和机器侧的反例。[公式复查](recheck.py)在另一进程用同一求解器复查 26 条不同公式及其引用数。求解器版本可能影响反例表示。

## 实测与模型的差别

基线 .text 为 262 字节，正常返回走 47 条指令，溢出走 43 条。改写后为 215 字节，恒为 44 条。按执行指令数，溢出比例低于 75% 时选改写，等于或高于时保留原件。按体积则选改写。下面是单独的计时检验。客户端不会用存档计时替其他程序做决策。

[基准](bench.cc)只运行[核过固定摘要](reviewed.py)的两份饱和加法对象和对照组。两份 HIA 对象均通过 MCP 重新汇编，改写版只改导出符号名。链接后逐字节复核完整 .text。Rust 1.95.0 和 G++ 14.2 的对照分别使用 saturating_add 和无符号进位判断。所有版本单独编译，无跨模块内联，Rust 和 C++ 启用 O3 和本机指令集。同一调用者经函数指针调用四个版本。测量包含循环和调用开销。Linux x86-64 EPYC 9V74 共享执行环境，固定逻辑 CPU 6，未控制频率。

每个比例打乱 10000 对数，溢出对两个参数最高位均为 1，其余均为 0。四个版本先逐项检查并预热，再做 32 轮，每轮各 100 万次，轮换位置并检查总和。保留所有观测。先用同一输入种子 89173 的[第一遍](first.csv)和[第二遍](second.csv)探索。入选条件为两批线程 CPU 时间配对比值中位数都不超过 0.95，且各至少 24 轮更快。确定规则后换种子 1734471 再跑[第三遍](holdout.csv)。以下为第三遍结果。第三批使用同一台机器及实现，无法代表别的处理器。

| 溢出占比 | 先前选择 | 无分支版 / 原版 | 更快轮数 | 无分支版 / Rust | 无分支版 / C++ |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0% | 无分支 | 0.846 | 27 | 2.401 | 2.527 |
| 10% | 无分支 | 0.817 | 24 | 2.291 | 2.257 |
| 50% | 无分支 | 0.869 | 28 | 2.245 | 2.289 |
| 75% | 保留 | 0.974 | 17 | 2.454 | 2.602 |
| 90% | 保留 | 0.957 | 22 | 1.983 | 2.049 |
| 100% | 保留 | 0.916 | 19 | 2.013 | 2.356 |

[比较记录](comparison.json)来自逐轮配对，不能由各自中位数相除替代。同一输入两遍的 100% 溢出比值分别为 0.957 和 1.030。计时波动明显。这个例子的通用包装、两个栈帧、局部槽和内部调用仍有成本，结果不支持全面领先。

~~~sh
python3 -IB "$D/gates.py" "$D/first.csv" "$D/second.csv" "$D/holdout.csv" | cmp - "$D/comparison.json"
python3 -IB "$D/summary.py" < "$D/holdout.csv" > "$W/stats.json"
# 重新计时需 GNU binutils、G++ 14 和 rustc。选择允许绑定的 CPU。
for pair in first:89173 second:89173 holdout:1734471; do
  name=$(echo "$pair" | cut -d: -f1)
  seed=$(echo "$pair" | cut -d: -f2)
  mkdir "$W/$name"
  (cd "$W/$name" && CPU=6 SAMPLE_SEED="$seed" bash "$D/benchmark.sh" --hepta-root "$HEPTA" --install "$INSTALL")
done
python3 -IB "$D/gates.py" "$W/first/samples.csv" "$W/second/samples.csv" "$W/holdout/samples.csv"
~~~
