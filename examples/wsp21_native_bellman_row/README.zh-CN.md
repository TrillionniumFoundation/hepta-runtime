# HIA 原生单行 Bellman 区间界与优势门控

本例把概率区间与 simplex 约束下的**单行 Bellman 极值计算、向外取整及候选下界减 baseline 上界的门控**放进实际执行的 HIA 整数内核。它不使用浮点近似冒充精确证明，也不把单行组件宣称为完整 NDU 全局优化器。

首次冻结后执行通过：136 个合法合同样本、168 次小规模 LP 顶点枚举对照、31 个拒绝条件，以及旧 1004 状态上 **4,016 次实际行调用**。原有 8 组 guard 的策略全部保持一致，261 次原接受动作变化全部保留；该计数跨区间和 proposal，不能解释为 261 个不同状态或权重修改。

## 文件与身份

| 文件 | 作用 |
|---|---|
| [bellman_row.pseudo](bellman_row.pseudo)、[bellman_row.hepta](bellman_row.hepta) | 可审阅输入和实际编译的 HIA 源 |
| [contract.py](contract.py)、[api.py](api.py) | 有限整数域、宿主 Fraction 向外编码与 FFI |
| [reference.py](reference.py)、[qualify.py](qualify.py) | 独立 Fraction 参考、小行顶点枚举及合同验收 |
| [run_old1004.py](run_old1004.py) | 仅复用旧 guard 输入的实际联通 |
| [PROTOCOL_FROZEN.json](PROTOCOL_FROZEN.json) | 首次执行前固定的网格、源码、实际 image、旧数据身份和验收条件 |
| [MATH_NOTES.md](MATH_NOTES.md) | 域包含、整数极值、溢出界、门控与误差的数学推导 |
| [qualification.json](evidence/qualification.json) | 已执行的合同、Fraction 与顶点对照结果 |
| [old1004_integration.json](evidence/old1004_integration.json) | 已暴露实际输入、保守性和动作一致性结果 |
| [build.json](evidence/build.json)、[MANIFEST.json](MANIFEST.json) | 构建来源与完整公共交付清单 |

冻结协议 SHA-256 为 `ffdc09e33bd9be3d3ffc98a7449f930abe3fd0d152c606c569e5187f4ef416dd`；HIA 源 SHA 为 `dcd2b4f53807144bbdcb931c4def1f247da61d5c70bfcb6e57b0a336fddbeee0`；实际 native image SHA 为 `a72da1088c0edc6026f3a2657b00ab9850741a6a386c170a3c769094745b1cba`。

冻结协议还绑定完整 build receipt 的哈希。两个执行入口同时检查该 receipt、其中的 image 身份与协议相等，FFI 再核验实际共享库字节。不是只检查某个目录内部的 receipt/image 自洽。独立审阅指出的这一绑定缺口已在首次冻结和任何资格/实际行执行之前补上，没有覆盖旧结果或选择性重跑。

## 原生与宿主的具体边界

| 组件 | 本例实际承担的工作 |
|---|---|
| HIA | 输入域与 simplex 可行性验证、branch fee 扣除、系数排序关系、水位质量分配、整数极值、floor/ceil、优势比较和接受标志 |
| 宿主 | 精确源系数、向外编码、来源身份、合法 action 映射、DAG 检查、baseline child 包络和 baseline 上界证明、调用编排 |
| 本次实际联通 | 核对既有 graph/action/certificate 哈希；验证缓存 baseline 的 Fraction Bellman 方程；将候选行交给 HIA |
| 未实现或未证明 | 原生整图 baseline 求解、未知环境落入区间的证明、全局 NDU 优化、参数修改、生产采用或盈利改善 |

编译器固定于 Hepta commit `4eb5d1242f49745f5bceb2134e2db5f189952478`，直接生成 Linux x86-64 机器码，无解释器或数值 fallback。Python 仍承担编译及宿主工作，系统链接器仍参与链接。HIA 模块共 7 个函数、319 个 operation；只导入已有 HIA 的字节读写函数，没有导入 F64 数值库。编译器后端和外部内存 ABI 未被本例形式化证明。

## 有限域及 wire contract

概率网格为 \(1/P=2^{-30}\)，价值网格为 \(1/D=2^{-24}\)，偏置 \(B=16D\)。允许最多 16 个 outcome；reward 和 child-value 端点必须在 [−16,16]，fee 在 [0,16]，baseline upper 在 [−48,32]，margin 在 [0,16]。超域拒绝，不截断或缩放为合法值。

输入是 little-endian u64 序列：64-byte header 加每 outcome 48 bytes，总上限 832 bytes。Header 依次为 magic/version、n、reward lower/upper 编码、baseline upper 编码、margin units、proposal 是否变化、保留零字段。每条 outcome 为 probability lower/upper units、child-value lower/upper 编码、fee lower/upper units。

Reward/child value 编码为取整后的 \(vD+B\)；baseline upper 编码为 \(UD+3B\)。输出固定 48 bytes，依次为 lower/upper 编码、两个精确整数目标分子、advantage 编码及接受标志。输出价值解释时减 \(3B\)，优势解释时减 \(5B\)，再除以 D。

**输出范围 [−48,32] 比 child 输入范围 [−16,16] 更宽。** 不能无条件把任意输出串成下一行，更不能据此宣称支持任意深度 DAG。每次调用都需要宿主证明 child 包络落在输入域内。

## 为什么整数内核仍包围原始概率域

宿主对概率区间下端取 floor、上端取 ceil，得到连续的“box 与 simplex 的交集”。原始合法概率向量全部仍在这个集合中；不是把每一个真实概率点舍入成网格点，再错误地要求它们恰好相加为 1。外包区间端点和总质量 P 都是整数，线性目标的水位分配最优解存在于整数网格顶点，因此 HIA 的整数质量分配精确求解的是整个连续外包域的极值。

下界系数是向下包围的 child value 减向上包围的 branch fee，上界反之。先完成 fee 扣除，再按净系数排序，才能处理不同 branch 费用改变最优分配顺序的情形。实现按严格更优系数与稳定的 index 平局顺序计算每条 branch 应得到的剩余质量；它与逐个填充容量的贪心算法等价，时间为有限的 O(n²)，没有未定迭代收敛条件。

负价值采用整数偏置表示，最后的 floor/ceil 不依赖宿主对负数除法的语义。合法行的加权分子不超过 \(3BP<2^{60}\)；即使按每条 branch 的最大独立贡献估计，16 条的保守总界也小于 \(2^{64}\)。原始 u64 字段必须先通过范围验证，才会进入乘加。输出只在完整验证成功后写入，拒绝时保持输入与输出字节；稳定、正确 extent 且不重叠的 FFI buffer 仍是宿主前提，不能把这一行为称为持久存储的 crash atomicity。

对于已证明的 baseline upper \(U_\pi(s)\)，原生接受条件为

\[
\underline Q_{\rm grid}(s,a)-\overline U_{\pi,\rm grid}(s)\geq\overline\mu_{\rm grid},
\]

并且 proposal 必须与原 action 不同。向外取整方向保证它蕴含原 Fraction 条件 \(\underline Q(s,a)-U_\pi(s)\geq\mu\)。这个结论要求 baseline、child 包络、合法动作和环境区间的含义已经成立。单行内核不独立证明这些前提，也没有把同时修改所有状态后的整图价值计算迁入 HIA。

每个非 terminal 行端点的额外保守量上界为

\[
E_n=4/D+48n/P\leq 2^{-20}\quad(n\leq16).
\]

其中概率外包造成至多 \(2n/P\) 的 L1 距离、净系数跨度至多 48；child 与 fee 各一个网格误差、reward 一个、最终方向取整一个。Terminal 行每端小于 \(1/D\)。Baseline 与 margin 的 ceil 各再贡献小于 \(1/D\)，所以相对源优势条件的额外保守量不超过 \(E_n+2/D\)。这是一次调用的界，不是任意深度递归误差界。完整证明和适用条件见 [MATH_NOTES.md](MATH_NOTES.md)。

## 首次合同验收

[qualification.json](evidence/qualification.json) 记录首次冻结后的 136 个合法行：8 个明确边界样本和 128 个固定随机种子样本。独立 Fraction 参考逐项比较 native 的整数分子、方向取整后区间、优势和接受位；对 n 为 1 至 5 的小行另做源域与外包域 LP 顶点枚举，共 168 次极值比较。31 个拒绝样本覆盖 extent、magic、数量、保留字段、概率可行性、价值/费用范围和非法输出长度；全部保持输入和输出不变。

没有错误接受。保留了 1 个额外保守拒绝：terminal reward 与 baseline upper 都是 1/3，margin 为 0，原始精确优势为 0；向下 reward 与向上 baseline 产生一个负网格差，原生拒绝。没有为消除这个拒绝改变精度或重选参数。该结果说明“接受一定安全”与“接受集合完全不缩水”是不同要求。

资格阶段用时约 0.166 秒，包含 Python Fraction、顶点枚举和调用开销，不能用来声称原生性能或训练加速。这些是有限合同样本的执行证据，算术范围和包含关系还依赖上节证明；测试数量本身不是形式验证。

## 旧 1004 状态的实际 guard 联通

本次只使用此前已暴露的 iid0 与 ood0 两个开发世界，分别有 459、545 个状态。两个区间集乘两个 proposal，得到 8 组、4,016 次实际单行调用。所有 graph、action map 和已有 certificate 都先校验冻结哈希；宿主重新检查缓存 baseline 的精确 Fraction Bellman 方程，并核对原候选行下上界能够重现旧 certificate，然后交给 HIA。

| 世界 | 区间集 | Proposal | 提议改变次数 | 原 Fraction 接受 | HIA 接受 |
|---|---|---|---:|---:|---:|
| iid0 | fixed learned interval | direct ridge head | 107 | 13 | 13 |
| iid0 | fixed learned interval | own-law exact DP | 204 | 13 | 13 |
| iid0 | oracle envelope | direct ridge head | 107 | 64 | 64 |
| iid0 | oracle envelope | own-law exact DP | 204 | 111 | 111 |
| ood0 | fixed learned interval | direct ridge head | 7 | 0 | 0 |
| ood0 | fixed learned interval | own-law exact DP | 100 | 0 | 0 |
| ood0 | oracle envelope | direct ridge head | 7 | 2 | 2 |
| ood0 | oracle envelope | own-law exact DP | 100 | 58 | 58 |

完整结果见 [old1004_integration.json](evidence/old1004_integration.json)。4,016 行没有 Fraction 外包参考不一致、源区间包含失败、错误接受或额外量化拒绝。全部 8 组最终选出的 action map 与源 guard 相同，跨组共保留 261 次接受。这是同一批旧输入上的动作一致性，不能称为新 holdout 泛化，也没有再次证明这些 proposal 的未知环境收益。

**Native 与源 Fraction 的区间数值并非逐位相等。** 前者包含概率外包、价值方向编码和最终网格取整，区间略宽。逐项完全一致的是 native 与独立 Fraction 在同一个外包网格域上的极值及方向取整结果。相对原源域，下界最大降低约 \(1.48724\times10^{-7}\)，上界最大提高约 \(1.44349\times10^{-7}\)，优势最大降低约 \(1.80822\times10^{-7}\)，本批输入均未跨过原动作接受边界。

从私有 wire packet 只读统计可得：3,024 行没有 outcome，586 行有 1 个，406 行有 3 个。本批实际行内部各 branch 的 fee 相同；不同 branch fee 影响排序的合同能力由固定资格样本覆盖，不应把实际数据联通描述成已经观察到该种排序变化。实际调用阶段 wall time 约 2.079 秒、CPU time 约 2.066 秒，同样包含宿主源证书核验和 Fraction 工作，未做吞吐基准或与训练算力比较。

源 graph 是既有 guard 研究已经声明的有理区间图；原浮点 DAG 转成精确 Fraction 时的概率归一化属于前一层模型定义，本例没有证明未经该处理的浮点 law 与这个有理图完全相同。`fixed_learned_interval` 未证明覆盖真实环境；`oracle_envelope` 使用已知 law 扩充包络，是明确的真值辅助对照。原生运算的精确性不能消除这两种模型语义边界。

## 冻结与重放

首次冻结协议同时固定 9 个实现文件、30 个旧数据/来源文件、网格与拒绝条件、build receipt 和 native image。两个执行入口先核对这些身份，再运行。没有新 holdout 生成、神经网络训练、收益寻优或新参数补丁。

要重建一份新运行，应复制本例源码及相邻的 wsp18 HIA 支持文件到独立目录，使用固定 compiler checkout，并提供已授权、哈希匹配的旧 audit 输入。保留本目录的协议和证据，不覆盖首次记录；构建收据含输出位置，新目录构建应生成属于该运行的新协议。以下命令展示顺序，变量由调用者设为自己的独立路径：

```bash
python -B build.py "$WSP_HEPTA_CHECKOUT" --out "$WSP_TARGET"
python -B freeze_protocol.py --audit-root "$WSP_AUDIT_ROOT" --target "$WSP_TARGET"
python -B qualify.py --target "$WSP_TARGET"
OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 \
python -B run_old1004.py --audit-root "$WSP_AUDIT_ROOT" \
  --target "$WSP_TARGET" --private-out "$WSP_PRIVATE_NEW_RUN" \
  --report evidence/old1004_integration.json
```

公开包提供源码、可复核构建收据、冻结身份与聚合结果，不提供实际权重、源 graph 的私有状态数据或 wire packet。实际 packet 与 48-byte 输出保存在工作区外部的私有运行目录，摘要记录了其 SHA-256。没有这些获授权的旧输入时，可以重建和运行合同样本，但不能声称已经重放实际 1004 状态联通。

本例完成的是一个有界、可执行、失败关闭的 HIA 价值门控部件。完整 NDU 仍需要宿主负责模型语义、全图 baseline 与 child 证书、真实环境包络、支持许可和最终部署决策。参数原生写入及失败逆向恢复由独立 WSP18/20/22 示例处理；单行价值内核不代替它们，也没有生产接管或盈利改善的主张。
