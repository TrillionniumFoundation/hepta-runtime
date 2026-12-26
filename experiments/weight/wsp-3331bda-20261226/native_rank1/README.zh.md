# HIA 原生生成并撤回 E6 的 126 个权重字

**用受控故障测试时，原生 HIA 从读出响应恢复了 E6 的全部 126 个受损参数。** 512 个模拟世界中的动作、路径和两套概率律下的目标均恢复到原版。相同校准数据上的一次单位步长全批量梯度更新也得到完全相同的模型。这个对照验证了批量权重生成、校验和回退能力，不能据此宣称直接改权重提高了原版收益、自动发现了未知故障或节省了训练成本。

[实验协议](PROTOCOL.md)限定在 E6 的三个 continuation Q 读出行。固定 48 个隐藏坐标中的第 0、8、16、24、32、40 列，保护全部偏置、第四行以及上游网络。将确定的秩一误差加到原始 W2，受损部分的 Frobenius 范数为 0.06820081245。[model.py](model.py) 负责植入误差并产生观测。HIA 规划只读取校准响应差，生成参数字时另读受损权重。HIA 不接收干净张量或注入因子。

## 恢复结果与梯度对照

下表相对原 E6。动作和 Q 值在原策略可达的 3,159 个状态上逐字检查。完整计划按每个候选自身可达的分支计算，共运行 19,976 次实际 Actor 前向。两律对同一组世界评分。模拟目标为 \(J=\mu-\mathrm{CVaR}_{95}(\mathrm{loss})/4-\mathrm{calls}/100\)。

| 保存的模型 | 不同 W2 字 | 不同 Q 字 | 不同动作 | 不同计划 | 学习律 ΔJ | 独立律 ΔJ |
|---|---:|---:|---:|---:|---:|---:|
| 注入误差 | 126 | 9,477 | 182 | 127 | −0.00692672 | −0.00770604 |
| 直接修复 | 0 | 0 | 0 | 0 | 0 | 0 |
| 方向取反 | 126 | 9,477 | 338 | 180 | −0.02144238 | −0.02355194 |
| 半步长梯度 4 步 | 126 | 9,477 | 13 | 13 | −0.00081901 | −0.00066661 |
| 单位步长梯度 1 步 | 0 | 0 | 0 | 0 | 0 | 0 |

最后一行的保存文件与直接修复文件逐字节相同，复用其前向结果。受损、修复及梯度对照均重新序列化。修复后 W2 的摘要与原版一致，重编码后的压缩文件摘要与最初的压缩文件不同。恢复原压缩字节另用原始快照及编辑记录核对。[result.json](result.json) 保留均值、混合尾损、调用数和逐世界检查。没有计入额外的验证算力，未测速度比。

## 为何可以精确求解

令 \(X_{kj}=(-1)^{\operatorname{popcount}(k\,\&\,j)}\)，其中 \(0\le k<64,0\le j<48\)。不同列的乘积是非平凡二进制字符，按一个非零位配对求和为零。因此 \(X^\top X=64 I\)。设当前读出为 \(W\)，参考响应为 \(Y\)，相同偏置已相消。受损矩阵的唯一零残差修正为

\[
\Delta W=(Y-XW^\top)^\top X/64 .
\]

同一平方误差 \(\|XW^\top-Y\|_F^2/128\) 的 Hessian 为单位阵，负梯度恰好等于上式。故单位步长能一步恢复，四次半步长把误差缩到 \(1/16\)。这解释了上表的平局。

实验需要高信息量的可信教师，且能直接访问线性读出层。64 个探针张成全部隐藏空间，未要求它们能由真实编码器产生。另有 16 个不同的符号探针用于核对 48 个读出值。观测可逆，未验证部分可观测、噪声、没有教师、非线性或未知层定位的情形。

## HIA 与 HeptaRuntime 分工

[emit.py](emit.py) 和 [pack.inc](pack.inc) 生成 [rank.hia](rank.hia)。原生 ABI 使用有符号 i64。Python 负责组装固定输入、循环调用标量函数、独立参考检查、序列化及调用运行时。规划、秩一验证、保护列检查、F64 字生成与逆向生成由 HIA 完成。

| 导出函数 | 合约 |
|---|---|
| `walsh4(block_id,r0,…,r63)` | 每行的响应差放大 \(2^{20}\)，每项为绝对值不超过 768,000 的整数。每次反变换四列，商必须整除，系数绝对值不超过 16,000。每列加 16,000 后按低位在前占 15 位。拒绝时返回 −1 |
| `certificate(p0,…,p47)` | 三行各 16 组，末四组对应列 48 至 63，须全部为零系数。检查取值、保护列、秩一与范数。通过时返回整数系数平方和，否则返回 0 |
| `patch_word(index,readback,parent,reject,p0,…,p47)` | 再次检查完整方案。索引为 0 至 143。0 方向检查当前父字并生成候选字，1 至 31 方向检查当前候选字并恢复父字。任何拒绝返回固定 quiet NaN，宿主禁止落盘 |
| `rejection(mismatch,protected_changes,evidence)` | 对留出响应不一致、保护字改变、外部证据值不等于 7 分别返回位 1、2、4 的组合。研究结束另用 8 发起逆向恢复 |

整数系数记为 \(C=2^{20}\Delta W\)。核验 \(C_{01}\ne0\) 且 \(C_{01}C_{ij}=C_{i1}C_{0j}\)，即每行与首行成比例。合法但该主元为零的方案也会拒绝。总平方和须不大于 \(2^{34}\)，对应 \(\|\Delta W\|_F\le1/8\)。有效变换累加绝对值最多为 49,152,000，叉乘小于 \(2^{28}\)，打包值小于 \(2^{60}\)。每个非法组以 \(2^{35}\) 的惩罚参与 16 项总和，足以拒绝且不溢出。

原父字必须精确表示为 \(q/2^{40}\)，且 \(|q|\le 2^{40}\)。新分子 \(q+C_{ij}2^{20}\) 的绝对值小于 \(2^{41}\)，可直接生成有限 binary64 位串。旧字不匹配时拒绝。该接口未处理任意浮点输入、负零保真或跨精度量化。

### 实际执行与失败回退

- [mcp.json](mcp.json) 记录 6 个固定用例的 VM 和原生结果。两端用了同一个工件，覆盖有限输入，未证明一般后端等价性。
- [qualify.py](qualify.py) 独立重建相同 ELF，逐次对比 Python 参考。[native.json](native.json) 共 4,455 次调用，含随机、边界、过期字及高秩等负例。在隔离 stdio MCP 中，`weight_artifact_patch` 接收原始 SHA、张量名、扁平索引和每个字的旧值与新值小端十六进制。正反方向均能通过结构约束，正确方向的留出误差为 0/48，错误方向为 48/48，触发拒绝码 1。两次都在 finally 中调用 `weight_artifact_restore`，逆向 HIA、运行时恢复及初始受损模型的字节一致。正确方向也在研究结束时撤回。证据值 7 由受控夹具固定，不能充当独立批准。
- [rea_roundtrip.py](rea_roundtrip.py) 在新的隔离目录另做两次补丁与恢复。对原始、两个候选、两个恢复副本分别执行 `rea_inspect_model` 及 `rea_read_model`，绑定版本、头部和完整 SHA，再逐字节核对 1,152 字节的张量体。[rea.json](rea.json) 共 14 次调用，未增加模型前向或原生 HIA 次数。
- 原生存储操作仅针对单张量 `readout` 的 3×48 F64 safetensors 投影。[evaluate.py](evaluate.py) 将同一字节体映射回真实 E6 压缩模型并调用原 Actor。未操作在线进程，也未测试断电、多写者或上线切换。错误方向仅在隔离研究中作为负对照单独评分。

## 复现

在本目录中运行。首两条校验命令只需要 Python 标准库。完整运行使用 Linux x86-64、Python 3.12、GNU ld、NumPy、SciPy 和 fork 进程池。

- `E6` 指向[固定的公开 E6](https://github.com/TrillionniumFoundation/hepta-private-ci/blob/26eb2d635916be55600fdd1c47cc4d07d24e2805/research/wsp_root_policy_edit_20261222_a467/confirmation_models/e6.json.gz)。`EVIDENCE` 指向同批研究检出目录中的 `neuron_evidence`，须保留其所在源码树，包含 `guard.py`、`experiment.py` 和 `pinned.sha256` 对应的模拟器文件。
- `HEPTA` 指向含 `hepta/hia_program_native.py` 的工作树，已核验版本为 `1cb9dafc5f670a7b991645f5b6fc06474f37451b`。`RUNTIME` 指向独立 HeptaRuntime Linux 可执行文件。程序比对 [rpc.py](rpc.py) 固定的运行时摘要和 [qualify.py](qualify.py) 固定的 ELF 摘要，版本不符即终止。运行不需连接在线服务。
- `input.json` 与 `bodies.json` 包含局部参数和校准观测，仅在临时目录产生。提交的记录不包含这些张量体。重新评分时耗时字段会变化。

```bash
set -eu
python3 -B -m unittest discover -s . -v
python3 -B emit.py | cmp - rank.hia
D=$(mktemp -d)
trap 'rm -f -- "$D/input.json" "$D/bodies.json"' EXIT
python3 -B model.py "$E6" > "$D/input.json"
python3 -B qualify.py --hepta "$HEPTA" --runtime "$RUNTIME" \
    --input "$D/input.json" --output "$D/bodies.json" > "$D/native.json"
cmp native.json "$D/native.json"
python3 -B rea_roundtrip.py --runtime "$RUNTIME" \
    --input "$D/input.json" --bodies "$D/bodies.json" > "$D/rea.json"
cmp rea.json "$D/rea.json"
python3 -B evaluate.py --evidence "$EVIDENCE" \
    --bodies "$D/bodies.json" --receipt "$D/native.json" > "$D/result.json"
```
