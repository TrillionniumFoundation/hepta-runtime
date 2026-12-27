# 分层重放

以下命令在本目录运行，保持 Python 断言启用。相邻模块及源码摘要由 [result.json](result.json) 固定。压缩夹具含完整模型副本与留出证据，本目录只保留导出程序、公开的观察摘要和执行收据。提案入口只接收 JSON 数据。

## 无需编译器的检查

标准库检查使用 Python 3.12 及本仓的 [adaptive](../adaptive/)、[circuit_dispatch](../circuit_dispatch/)、[circuit_repair](../circuit_repair/)、[native_rank1](../native_rank1/)、[bridge](../bridge/) 和 [plans_eval](../plans_eval/)。不需模型或 HIA 编译器。

```sh
python3 -B -m unittest -v test_runtime.py
python3 -B verify_run.py
```

工具核对 6 个分组文件的摘要，重建规范收据，逐行核查状态轨迹、门控、恢复和计数，比较 GPT 与固定动作的实测记录。规范收据 SHA-256 为 `a3f6437634621a57e938bee10b8d89a7aba0d77b07a8e8b13648056bd8231959`。固定输出包含一次真实运行的耗时。源码摘要和收据只能检查内部一致性，要验证实际执行需重跑原生阶段。

## 导出及独立参考重放

在准备主机将 STUDY 指向[公开研究树](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/52bee43bad29769e7707f03f6def80586f5f2e77/research/wsp-3331bda-20261226)中含 circuit_e6 的研究目录。准备主机使用 Python 3.12、NumPy 2.3.5 与 SciPy 1.17.0。导出结果或浮点库变动造成摘要不符时应先核对环境和原始模型。各创建命令使用独占模式，重跑时指定新的临时目录。

```sh
export STUDY OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
D=$(mktemp -d)
python3 -B export_plan.py "$D/fixture.z"
python3 -B cards.py "$D/fixture.z" "$D/cards.json"
cmp "$D/cards.json" observations.json
python3 -B verify_run.py --fixture "$D/fixture.z"
python3 -B submit.py "$D/fixture.z" ../plans_eval/proposal.json "$D/isolated.json" --reference
```

夹具解压后的摘要为 `74a35e55e04d76b895578c777ebfbe35e3815cb68b76d6c1afb87c54c6dc648d`。验证器用 Python 参考内核运行完整 100 个事务，比较全部逐行记录、指令调用计数和对照检查。参考模式在内存中模拟 REA 文件操作，不能代替真实恢复。submit.py 只执行一个固定批次。要传新提案，请按[语法](INTERFACE.md)准备与 16 张卡同序的列表，选择新的临时输出文件。原生运行默认开启，去掉 --reference 即需下面的原生环境。

## HIA 与 Rust Runtime

此阶段只需准备好的夹具、仓内相邻模块、标准库、Linux x86-64 HIA 工具链、ld 和已绑定的本地 Runtime。COMPILER 指向含 hepta Python 包的目录，RUNTIME 指向可执行文件。目标 Runtime 的 SHA-256 是 `1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52`。运行器会核对绑定的依赖并记录源码、程序和原生镜像的摘要，复核时再与已发布记录比较。请在受信任的隔离环境执行。没有网络或远程调用要求。

```sh
export COMPILER RUNTIME D
python3 -B run_study.py "$D/fixture.z" ../plans_eval/proposal.json "$D/native.z"
python3 -B - <<'PY'
from pathlib import Path
import os, zlib
from shared import decode, require
from verify_run import package, check
fresh=decode(zlib.decompress((Path(os.environ["D"])/"native.z").read_bytes()))
check(fresh)
published=package()
for key in published:
    if key != "elapsed_ns":
        require(fresh[key]==published[key],key)
print("Native decisions, HIA programs and all REA counts match")
PY
```

原始压缩收据的 SHA-256 为 `5623e94be9d9f616b7f6c2071464c0dcf242bf9866d09714efbcad4f48152feb`。重新运行时耗时不同会改变原始摘要。若需首次发布新的分组文件，仅在没有这些 JSON 的新工作副本中执行 `verify_run.py --ingest`，它不会覆盖现有结果。

## 全图与分布检验

回到准备主机，沿用相同 STUDY 与夹具。默认从已发布的四个固定动作文件重建实际测试的候选，不能让新世界参与选择。contamination.py、radius.py、audit_shift.py 会重新逐条展开可达概率树并进行大有理数运算。

```sh
python3 -B full_graph.py "$D/fixture.z" --check
python3 -B transfer.py "$D/fixture.z" --check
python3 -B contamination.py "$D/fixture.z" --check
python3 -B radius.py "$D/fixture.z" --check
python3 -B audit_shift.py "$D/fixture.z" | cmp - audit_shift.json
python3 -B -m unittest -v test_radius.py
```

各阶段顺序为预案内 16 世界的完整模型核验、追加 128 世界、固定切点替换区间、变切点的两侧证明。后两阶段在本地 Python 环境执行，无需运行 HIA 或写入工件。分布证书不参与原始验收。数值按原模拟器输出的二进制有理数解释，打印的浮点数只是阅读近似。有理数分子与分母通过十六进制编码参与摘要计算，完整证据从模型和种子重建。
