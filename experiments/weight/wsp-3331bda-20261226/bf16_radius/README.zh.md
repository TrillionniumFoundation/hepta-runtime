# 在 BF16 读回字上验收矩阵半径

[实机回执](answer.json)覆盖一个 3,584 × 1,024 的合成矩阵。以给定方向作一次剂量选择，写前允许到 649,541 格，**写后最大可用 643,508 格**。读回相对距离为 1.99913425%，后一格为 2.00088138%。阈值 2% 由整数平方和验收，打印的小数不参与决策。

[预案](PROTOCOL.md) · [整数界与反例](PROOF.md) · [HIA 内核](radius.hia) · [C11 扫描器](stream.c) · [同进程接口](radius.py)

## 实际执行了什么

HIA 在 Linux x86_64 上用 Hepta 编译器生成原生共享库。[编译收据](hia.json)含 327,695 次检查，遍历 FP32 高 16 位的全部可能值，每个值配五种低位，另测负进位、比较、剂量和否决。另一台同架构 Linux 主机按摘要复核共享库，在该机编译 C11 扫描器，Python 3.14.4 同进程直接调用。正式执行使用原生 HIA。跨机器只传递编译产物与摘要，仓库不含二进制。

- 128 组小样本中，96 组比较包含极端指数和反号的 BF16 平方和及 FP32 方向平方和，32 组用 Python 任意精度整数、另一种二分取中方式和逐字投影核对最大剂量与相邻点。
- 38 种错误输入或错误证明被拒绝，涉及错误长度、零母矩阵、零方向、非有限、投影溢出、漏传后继、半径合规但字节被改写等。另测三种合法退化或边界情形，包括剂量为零、非零剂量未改变数值、到达网格尽头。
- 全尺寸夹具将 256 个合成字重复 14,336 次，选取能触发后继超限的种子 427235。扫描实际遍历全矩阵，独立核对用单块精确和乘重复次数。两次二分各做 20 个中点，改动 3,397,632 字。另将全尺寸的最大有限正数全部变为对应负数来核对最坏量级。
- [二字反例](PROOF.md)中，若用 binary64 加速搜索再对端点精确复核，会选到超限点并遭拒。原生内核在搜索期间就用整数，直接获证正确剂量 932,081 格。另一个完全不需要次正规数的例子经本地参考实现和 HIA 子集转译测试，最大剂量 917,501 格。

| 全尺寸单次计时 | 毫秒 |
|---|---:|
| 求解、投影两点并检查读回和投影一致性 | 1280.08 |
| 单独检查父件、候选和后继的读回半径 | 35.31 |
| 不重跑写后二分，独立重建两个投影并核验 | 122.67 |

计时包括接口内部的摘要计算。一次测量不足以代表其他处理器、方向分布或延迟分位数。夹具不含真实模型权重。程序没有执行文件写入、模型部署、任务评分或训练状态恢复。这里的读回指调用方交出的原始缓冲区。来源鉴别、从已写存储重新读取以及拒绝后的实际回滚仍由外部控制器负责。

## 复核与构建

只审核已发布收据、整数界和矩阵摘要，需要 Python 3.10 以上标准库。第一条命令无需共享库。另两条用于本地验证，要求小端 Linux x86_64、可用的 C11 编译器及系统开发头文件。NumPy 只用于可选的接口测试。

```sh
python3 -B audit.py
OPENBLAS_NUM_THREADS=1 python3 -B -m unittest -v test_radius.py
python3 -B exercise.py --translated
```

最后一条仅将本例的直线整数 HIA 子集转译为 C，在临时目录跑完同一组用例。输出标记为 `translated-test-only`，该模式不会被默认构造器接受。

实机复跑还需要包含 `hepta.hia_agent_assembly` 和 `hepta.hia_program_native` 的 Hepta 编译器、GNU ld 和支持所用参数的 GCC 兼容编译器。先在本目录执行以下命令，环境变量 `COMPILER` 应指向含有 `hepta` 包的编译器源码目录。无须安装 Python 扩展或启动网络服务。

```sh
RUN=$(mktemp -d)
python3 -B build.py hia --out "$RUN"
python3 -B build.py shim --out "$RUN"
python3 -B exercise.py --folder "$RUN" --out "$RUN/replay.json"
python3 -B audit.py --answer "$RUN/replay.json" --hia "$RUN/hia.json"
```

若两机分开编译，首条构建成功后核对并传递 `radius_hia.so` 和 `hia.json` 到目标机的独立构建目录，在目标机执行后三条命令。检查架构一致、预期来源和可信文件摘要再加载。二进制随工具链变化，收据里的摘要绑定本次构建，无法独立证明共享库可信。

## 接入例子

```python
from radius import Radius

gate = Radius(folder=build_directory)
candidate, following, proof = gate.solve(base, direction, radius)
assert proof["proven_maximal"]
if not proof["productive"]:
    raise ValueError("no numerical change")

# When an external writer is used, pass its actual readback here.
readback = candidate
observed = gate.check(base, readback, following)
verified = gate.verify(base, direction, radius, proof["numerator"],
                       readback, following)
```

- `base`、`candidate`、`following` 为小端 BF16 的字节或连续 `numpy.uint16`，方向为小端 FP32 字节或连续 `numpy.float32`。接口按 C 顺序展平，以字数及字节类型验收，维度含义由调用者固定。每种 BF16 缓冲长 7,340,032 字节，方向长 14,680,064 字节。可用 `Radius(folder=..., words=n)` 指定较短长度。可变输入逐份复制，调用者须避免并发写入。
- `check` 只给出 `within` 与 `following_within`。超限返回假。无论传入何种后继，`proven_maximal` 都为假。单凭两个半径无法知道它们是否属于同一方向的相邻点。
- `solve` 返回两份不可变字节和统计。当 `numerator == ceiling` 时后继必须为 `None`。`verify` 按传入方向、半径及剂量重算写前上限，逐字核对一个或两个端点。投影不符、后继状态不符或超支抛出异常。原件、方向和读回结果摘要附在报告中。验证同一实验时应另与事前固定的摘要比较。
- 写前半径同时满足绝对上限和原件的 1/50，写后硬约束为原件的 1/50。特意区分两种约束。字变化数含符号零翻转，`productive` 要求差值平方和严格为正。合法零改动只说明当前精度或网格下没有产生数值变化。
