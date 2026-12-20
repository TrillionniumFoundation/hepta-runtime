# Hepta WSP：既有上游版本独立重验与新增合同检查

日期：2026-12-20（America/New_York）。本目录是独立公开上游复现目录，不是 HeptaTrader 的训练目录，也未修改正在训练的模型。

## 已有成果与本轮增量

父任务提供的现有报告 `Hepta_WSP_Primary_Literature_Update_20261220_ZH.md` 已被读取。MIT car 精确参数重建、Breakout 环境评估、Theta 200M 三端点及其 500 步 latent refinement 属于已有成果。本轮没有把它们重新计作新实验。

进一步对照已存在的 `experiments/weight/toolkit_reproduction_20261217_77ebb/REPORT_ZH.md`：本轮固定的 toolkit commit `ca2afba7` 与 WeightBench guard `8b6c7179` 和旧报告完全相同。原始数学、SDK、14 CLI、9 MCP 合计 35 项/入口测试是同版本独立重验，不是首次复现或新版本成果。旧报告还已完成 24 seed 消融及满秩八维背景反例，本轮没有重复计入新成果。

本轮新增范围是 `ok` 与预算字段的返回语义检查、门控构造函数的实际梯度/迭代计数、mean/max leak 区分，以及 Weight-Space ICRL FiLM 恒等式的独立有限精度实验。四维单位背景例是旧满秩反例的简化独立核对。上述检查均不是官方端到端 benchmark 复现，不构成实际 HeptaTrader 质量提升证据。

## 1. 来源与可复核身份

| 输入 | 固定身份 | 用途 |
|---|---|---|
| [Exorust/wsp-toolkit](https://github.com/Exorust/wsp-toolkit) | `ca2afba7a241038b22952af3921e6131fb4e285f` | 原始数值原语、SDK/CLI/MCP 测试，MIT 许可 |
| [Aayush-Marasini/WeightBench](https://github.com/Aayush-Marasini/WeightBench) | `8b6c71790a189a5f3482e10f3c270d0d74dd2723` | 原始运行时计数 guard，仅下载所需文件 |
| [WSP Toolkit 原文](https://arxiv.org/html/2612.22773v1) | v1，2026-12-14 | 方法与作者评估的边界 |
| [Weight-Space ICRL 原文](https://arxiv.org/html/2612.24990v1) | v1，2026-12-15 | 第 6 式的 FiLM 折叠数值验证 |

完整来源锁和源文件 SHA-256 见 `source_lock.json`。本地 NumPy/SciPy 版本、原始测试命令、返回码和输出摘要见 `results/reproduction_receipt.json`。

## 2. 同版本原始工具库测试独立重验通过

运行未改动的 `tests/test_wsp_toolkit_guard.py`，包括七类数学原语测试、分别及合并执行的 SDK guard 测试、14 个 CLI 调用，以及暴露九个工具的 MCP 会话。第一次运行成功后，再通过可重复执行脚本保存完整 stdout/stderr；有日志的运行耗时 **96.79 秒**、退出码 0。

各 guard 路径均报告 `forward_chains=0`、`metering_escapes=0`、`unsupported_contractions=0`、`blocked=[]`、`raw_weight_opens=0`。这支持接口与计数约束的功能正确性，**不等于**复现论文的 222 次 Agent 运行、其 Qwen benchmark 增益或 Hepta 的收益改善。

原文报告工具可以降低数值执行的失败率，但也报告无法定位目标电路时得分仍为零，静态协方差代理用于 2:4 稀疏化时也可能保不住语言模型质量。此处只把静态原语作为候选执行器；定位与闭环验收仍必须由实际模型数据支持。[原文第 4–5 节](https://arxiv.org/html/2612.22773v1)

## 3. 工具合同检查：新增计数与旧现象重验

### 3.1 `ok` 不是预算验收结论

对一个 4×4 的单位矩阵增量，设置 `max_rank=1`、`max_l0=0.1`。上游返回 rank=4、L0=0.25，两项 `within_*_budget` 都为 false，并给出相应 warning，但 `ok=true`。

源码中 `ok` 表示有限值、形状匹配和非零增量。这是接口语义，不能把调用方未解释的 `ok` 当成部署许可。Hepta 应在实验合同中明确预算采用 AND 或 OR；如果请求同时满足两项限制，必须逐项验证，而非只读取 `ok`。

### 3.2 低方差空间不等于精确零空间

这一现象在 20261217 旧报告的满秩八维背景中已经记录（背景最大变化约 0.09991）。以下四维单位矩阵是更简的独立重验，不是首次发现。

令受保护输入矩阵为 `K_bg=I4`，编辑输入为其第一行，目标输出变化为 1。若要求所有背景输出精确不变，则 `ΔW I4=0`，所以只能 `ΔW=0`；非零编辑与该保护合同不相容。

上游 `nullspace_linear_patch` 使用固定数量的低特征值方向，`null_frac=0.5` 时仍返回约 `[0.9975062,0,0,0]`；目标几乎达到，但背景最大输出变化也是 0.9975062。这是软保护近似的行为，不是精确保留证明。

Hepta 应分别表达严格零空间与低方差正则化：前者先检查可行性，后者显式报告保护误差预算，并在真正关心的 Call/Put、Reset 和 continuation 状态集合上验证。

### 3.3 无目标网络反向传播不等于没有优化或梯度

`residual_rank1_edit` 和 `nullspace_linear_patch` 使用线性代数求解。另一函数 `fit_zero_leak_gate` 则手算目标函数梯度和 Hessian，使用 semismooth Newton 与 Armijo line search；`compile_zero_leak_swiglu` 会调用它。

在固定 seed=20261220 的受控输入上，实际计数为 **3 个 Newton 步、4 次解析梯度求值、0 次目标网络反向传播**。该输入上的平均背景泄漏约 0.00579，最大约 0.14206。函数名中的 zero-leak 不能替代逐样本误差保证。

因此要把“闭式编辑”“迭代凸拟合”“潜变量梯度”“常规训练”分别记账。仅统计 PyTorch backward 或 guard 的 forward-chain 数，无法区分这些方法。相关数值见 `toolkit_contract_observations.json` 和 `gate_optimizer_accounting.json`。

## 4. ICRL 可立即采用的机制：FiLM 编译

原文给出的每层计算为 `(Wx+b)⊙(1+g)+β`。在同一 context 区间内固定 `g,β`，可一次性写成 `W'=diag(1+g)W`、`b'=(1+g)⊙b+β`，之后按普通 MLP 执行。这里的矩阵方向约定是 outputs×inputs。

本轮用独立 NumPy 实现，在 17→64→64→6 的网络、两种精度、三种权重尺度、每组 1,024 个输入上比较折叠前后输出，误差和验收阈值逐组保存在 `icrl_film_folding.json`。

| 精度 | 权重尺度 0.01 的最大绝对误差 | 尺度 0.3 | 尺度 3.0 |
|---|---:|---:|---:|
| FP32 | 2.98e−8 | 4.29e−6 | 2.02e−4 |
| FP64 | 5.55e−17 | 4.44e−15 | 3.48e−13 |

最大 FP32 误差相对该组最大输出约 2.07e−6。这里验证的是有限精度近似一致，不是逐 bit 一致；接近 action margin 或 stopping boundary 时仍需行为检查。这是恒等式和有限精度的验证，**不是**该论文 Meta-World/HalfCheetah 结果的复现，也没有训练其体验编码器。

数学上该折叠只对固定 context 成立。对 Hepta 的实现意义是：可以让 Agent 或 Belief 模块低频生成参数，HIA 高频执行已编译网络；context 或 Reset 世代变化时，必须重新生成对应参数。降低推理开销的恒等式本身不保证 NDU 增加。[论文第 3.2 节](https://arxiv.org/html/2612.24990v1)

## 5. 其他原始来源核查

- [WISP](https://arxiv.org/abs/2612.29333v1) 的实际首次提交是 12 月 17 日，搜索页的“昨天/12 月 19 日”不能当作版本日期。官方项目仍标记 Code Coming soon。
- [Theta](https://arxiv.org/abs/2612.25075v1) 是预训练的权重 autoencoder，latent refinement 与 latent optimization 都可以包含梯度；本轮未重复已有 200M 实验。[官方实现](https://github.com/weightspacelabs/theta)已公开。
- [Weight-Space ICRL](https://arxiv.org/abs/2612.24990v1) 的训练使用离线轨迹 Action-NLL，部署时冻结生成器，无测试时梯度。当前检索未核实到该论文的官方代码仓库；不能把本目录的独立折叠验证称为官方实现重跑。
- [ROME 官方 compute_v.py](https://github.com/kmeng01/rome/blob/main/rome/compute_v.py)、[MEMIT compute_z.py](https://github.com/kmeng01/memit/blob/main/memit/compute_z.py)、[AlphaEdit compute_z.py](https://github.com/jianghoucheng/AlphaEdit/blob/main/AlphaEdit/compute_z.py) 都包含 Adam、loss.backward 和 opt.step 来构造目标隐向量。其权重更新步骤可用闭式解，但原始全过程不宜归类为严格无梯度。
- [REA 官方指南](https://github.com/morluto/rea/blob/main/docs/rea-guide.md) 将 REA 定义为 MCP、CLI 与配套 skill，而非模型编辑算法。对本任务可借鉴的是证据、工具与状态管理结构；不需要运行其其他目标分析工作流。

## 6. 运行与交付范围

```bash
python fetch_sources.py
python reproduce_toolkit.py --full-upstream-tests
python check_gate_optimizer.py
```

输入的上游目录按固定 commit 命名，源码未改动。默认 `reproduce_toolkit.py` 仅执行小规模合同和 FiLM 检查；加参数后运行原始完整测试。新生成的 `.npz` 都是受控数值测试输入，不是实际 HeptaTrader checkpoint。

本轮完成的是同版本工具层独立重验及新增合同／数值检查。实际 HeptaTrader 的训练状态、模型身份、交易净收益、NDU、分层退化和传统训练对照由父任务的实际 checkpoint 实验单独报告。
