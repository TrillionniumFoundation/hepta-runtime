# 低秩因子的原生整数规范化

给定两个未知 FP32 位串矩阵 $A\in\mathbb R^{r\times n}$、$B\in\mathbb R^{m\times r}$，独立处理每个秩方向。HIA 从每行 A 和对应列 B 计算精确平方和，直接选择最小化下式的整数 $k$，并列时取较小整数。

$$
4^k\lVert A_{i,:}\rVert_2^2+4^{-k}\lVert B_{:,i}\rVert_2^2.
$$

可精确表示时，写入 $2^k A_{i,:}$ 和 $2^{-k}B_{:,i}$，逐字读回、逆运算并验证原件恢复。任何一侧全零、出现非有限数、溢出、下溢失位或正逆检查失败，整批拒绝。通过的改写精确保持实数矩阵 $BA$。**两阶段浮点执行依然可能改变输出**，下文给出正反例。

[协议](PROTOCOL.md) · [证明与边界](PROOF.md) · [HIA 源](gauge.hia) · [生成器](emit.py) · [C11 批处理](loop.c) · [Python 接口](adapter.py) · [独立真值](oracle.py)

## 实测范围

编译机生成了 HIA 机器码并通过 [构建检查](hia.json)。同一份 22,592 字节的 HIA 动态库在三个 Linux x86_64 环境分别调用，各自在本地编译 C11 调度层。三次原生结果与仅用于测试的 C 转译结果，按合成数据、决策、原始字节及恢复证据汇总出的摘要全部一致。

| 核对项目 | 结果 |
|---|---|
| 每字解码与双向转换 | 3,584 组原始字，46,592 个指数变换，16 项边界拒绝 |
| 整数选择 | 289 × 289 × 3 共 250,563 次最高位与对齐比较组合，邻点与并列规则全通过 |
| 合成批次 | 535 组，其中 403 通过，119 组无法精确写回，4 组非有限，9 组有零方向 |
| 通过的秩方向 | 980 个，97 种整数指数，最小 −144，最大 144 |
| 故障 | 8 个末秩故障都触发整批回滚，另拒绝 13 个接口错误与 5 个缓冲区错误 |
| 补充单测 | 8 项通过，包括全部 76,729 种单一正负二次幂指数对，跨越次正规至最高正常指数 |

固定种子批次的可重放摘要为 `5d92da3504decadba60bc436b87ea092251ba6d62b8c556c8fea3009597db716`。它不包含计时及构建环境。较大样本有 16 个方向和 163,840 个 FP32 字，改写指数遍及 −15、−13 直到 15 的非零奇数，候选摘要与原件不同，逆运算恢复摘要与原件相同。

| 执行环境 | HIA 批处理和接口 | Python 独立真值 |
|---|---:|---:|
| [编译机原生复验](x230.json) | 90.04 ms | 296.95 ms |
| [Python 3.12.16 同架构主机](native.json) | 53.61 ms | 253.86 ms |
| [Python 3.14.4 同架构主机](portable.json) | 46.43 ms | 159.30 ms |

计时为同一组输入的三次进程 CPU 中位数。原生值包括布局核验、数组分配、复制、写入、逆运算、重新规划和摘要，不含可选的 Python 独立对照。Python 列为宽于理论范围的逐指数枚举真值。没有比较优化过的 C 或 GPU 算法，没有据此预估训练收益。[转译测试](local.json)只用于交叉验证代码生成。

## 构建及重放

需要 Linux x86_64、兼容的 glibc、Python 3.10 以上、C11 编译器和 ld。HIA 编译只在有 Hepta 编译器的机器执行。所有命令均在本目录运行，不用安装额外 Python 包。已发布文本收据用于比较，建议把新生成的动态库及相应收据放在独立构建目录。

```sh
python3 -B emit.py
COMPILER=/path/to/hepta/compiler python3 -B build.py all --out generated
python3 -B build.py verify --out generated
python3 -B exercise.py --lib generated --compare native.json --out generated/replay.json
python3 -B behavior.py --lib generated --check
```

另一台机器可只带经独立核对的 `generated/gauge.so` 与 `generated/hia.json`，连同本目录文本源码与收据，省去 HIA 重编译。先独立核对受信任的构建摘要，再执行下列命令。本次实测 HIA 动态库 SHA-256 为 `f4f68ac4713316b93c13eab9e3166ad96545abc9c6d66bf0ac79ccb77e229269`，仅依赖 libc。摘要校验不能替代对动态库来源的信任。若重新编译得到不同字节，需要独立确认新构建。

```sh
python3 -B build.py verify --out generated
python3 -B build.py loop --out generated
python3 -B exercise.py --lib generated --compare native.json --out generated/second.json
```

在本目录直接构建时省略 `--out generated`，可用 `python3 -B quick.py`。运行 `python3 -B -m unittest discover -v` 时，如果当前目录存在原生动态库就测试原生接口，否则用明确标记的本地转译。无 HIA 编译器、无动态库的开发环境可用 `python3 -B exercise.py --translated --compare native.json`，此项另需支持未定义行为检查的 C 编译器。转译测试和原生执行在结果中有独立标识。

## 接入自己的缓冲区

```python
from adapter import Gauge, Rejected
from struct import pack

engine = Gauge("generated")
A = pack("<6f", 1., 0., -0., 4., 0., 0.)
B = pack("<4f", 8., 1., 0., 0.)
try:
    edit = engine.balance(A, B, rank=2)
    assert edit.k == (1, -1)
    a_new, b_new = edit.a, edit.b
    a_original, b_original = engine.restore(A, B, 2, edit)
    assert (a_original, b_original) == (A, B)
except Rejected as exc:
    print(exc.reason, exc.rollback)
```

传入小端连续 FP32 原始字节，也可使用连续的二维 float32 或 uint32 缓冲区。默认 A 为逐行排列的 `[rank,n]`，B 为 `[m,rank]`。若 B 预先转置为 `[rank,m]`，调用 `balance`、`restore` 和独立校验时均指定 `b_transposed=True`。返回布局与原输入一致，`edit.a` 和 `edit.b` 均为不可变 bytes，`edit.k` 为指数元组，`edit.receipt` 包含形状、原件、候选、恢复及逐秩检查摘要。默认再用独立 Python 真值逐字比对。仅在已另有真值核对时可用 `check=False` 省去这部分额外成本，HIA 选择和逆运算核验始终运行。

任一侧每个方向的长度为 1 至 2²⁴，秩为 1 至 65,536。实际批量还受内存大小限制，输入和多个全尺寸副本需同时驻留。以可信的调用端形状为准，裸 bytes 本身无法说明其布局。形状等预检失败时抛出 ValueError，执行阶段拒绝时抛出其子类 Rejected。接口保持输入不可变。C11 只管理循环、寻址和隔离缓冲区。HIA 负责分解原始字、平方与进位、对齐比较、选指数及相邻条件、逐字正反变换和完整性门。成功时原件由实际候选反向算出，失败时丢弃所有阶段结果并以原件恢复工作区。显式 `restore` 会先核对给定候选，再重放同一写入与逆运算，要求新生成的候选和传入字节完全相同。这里没有持久化提交、进程中断恢复或对外部工件的写操作。

## 数值风险

[两阶段反例](behavior.json)用精确有理数实现每步 FP32 舍入。两组外积完全不变、正逆位串均通过的样例，一组原输出为 0、规范化后为 $2^{-24}$，另一组原输出为 $2^{-68}$、规范化后为 0。原因是先算 $Ax$ 的中间舍入发生变化。普通范围与精确次正规额外对照均输出相同。此结果说明位串可逆性不能单独用作所有推理路径等价的证明，实际模型仍要单独验收计算图和行为。
