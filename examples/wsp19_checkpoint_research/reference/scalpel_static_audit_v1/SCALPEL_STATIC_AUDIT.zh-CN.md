# Scalpel：机制、token 计数与可复现性静态审计

## 范围与结论

固定审阅作者仓库 `Adamonia/scalpel-weight-editing-for-patchrnn` 的 experiments 提交 `19c04564c2de42edf12aab33b10c87553faca448`、tool 提交 `f55daf2536c54cd319319b40c2235e4f5cbf5a40`，以及 [arXiv:2612.17823v1](https://arxiv.org/abs/2612.17823v1)。只读取公开源码、Git 历史、论文及已发布结果的指定首行。未运行作者模型、测试、训练或数值实验，未重算 50 模型 CSV；没有 host/provider 调用，没有移植作者代码。

**核心结论：现有公开材料不能解释 19,485 与 19,447 的未训练 token 数量差。** 在同一有效输入、fit rows、词表及窗口条件下，两份已发布计数函数应给出同一个集合；median recenter 与 round-3 的 `recenter=false` 影响预测口径，但不能改变编辑前的 token 计数。固定历史版本也没有发现能解释该差异的窗口或计数定义变更。这个问题应保留为来源链未闭合，而不是凭数量差猜测数据版本或断言作者实验无效。

Scalpel 的可借鉴部分是把诊断、有限编辑、独立评价和保留/拒绝分开；其通用工具的参数 undo 并不等价于 Hepta 所需的完整 artifact 字节恢复和持久事务保证。“Agent 自主发现”的论文叙述，也不能由目前公开的重放脚本及汇总 CSV 独立复现。

## 1. 两个计数为什么不能直接归因于 recenter

### 1.1 已核对的观测

仅核对两份 CSV 的同一首条 `H16L2, seed 0` 记录，没有重新汇总或拟合：

| 字段 | results.csv | round3_results.csv |
|---|---:|---:|
| 原始 F1 | 72.57559958289885 | 72.57559958289885 |
| 原始 AUC | 86.30001362852107 | 86.30001362852107 |
| n_untrained | 19485 | 19447 |

来源：[results.csv](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/out/results.csv)，blob `54cb256c1f0cce3f05c3d82c46d7e6fe1c59a052`；[round3_results.csv](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/out/round3_results.csv)，blob `7c7656707e5cb39951a357a51a4bb616152b3716`。相同 architecture/seed 和相同原始指标只是结果层的一致，不是 checkpoint、完整数据、split 或实际运行源码的身份凭证。

### 1.2 可直接检查的集合等价证明

[analyse_seeds.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/analyse_seeds.py#L29-L34) 的定义是：取 fit rows 的前 `MSG_MAX_LEN-1` 个 token，记录出现过的词表 ID，并明确排除 padding ID 0。[apply_round3.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/apply_round3.py#L33-L37) 则先给每个“文档索引、token ID”二元组去重，再求每个 token 出现过的文档数。

设词表为 \(\{0,\ldots,V-1\}\)，实际 fit 行集合为 \(F\)，两份源码的消息窗口均为 199。定义

\[
S=\{\mathrm{msg}[r,j]:r\in F,\ 0\le j<199\},\qquad
c_v=\#\{r\in F:\exists j<199,\mathrm{msg}[r,j]=v\}.
\]

对有效整数 ID、相同输入和无二元组编码整数溢出的情况，\(c_v=0\iff v\notin S\)。旧函数输出 \(U=S^c\setminus\{0\}\)。round-3 在计算结果前明确要求 padding 0 已在训练计数中出现，因此其 \(\{v:c_v=0\}\) 同样不含 0。于是两个输出集合和其基数应严格相等。这里没有训练、浮点模型计算或统计假设。

两边还都通过同一 [common.py 的 fit_val_rows](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/common.py#L23-L45) 从 log 的 `select_on`、`limit` 恢复 fit rows；默认验证划分种子是 12345。[model.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/model.py#L11-L12) 将 `MSG_MAX_LEN` 定义为 200。上述证明是**条件性源码结论**，不是声称两次作者执行实际满足全部同输入前提。

### 1.3 recenter 确实不同，但它解决不了计数矛盾

旧分析的主要 `zero_f1` 对零行编辑的输出减去“新旧 margin 差的中位数”，并另存 `zero_f1_raw`。中位数取自本次评价的 test rows；脚本不把这个输出调整另存为 checkpoint。round-3 支持按均值调整，但 [recipe.json](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/recipe.json) 实际固定为 E3、k=3、recenter=false。因此它的 E1/R 主指标选用 raw 分支。来源：[旧 recenter](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/analyse_seeds.py#L63-L105)、[round-3 分支](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/apply_round3.py#L84-L114)。

这意味着跨文件比较主要 zero 指标时，必须区分“零行编辑”与“零行编辑加评价样本上的无标签再校准”。后者没有使用这些样本的标签，但使用了评价输入的整体输出分布。两种 recenter 都发生在计数之后，不能解释 38 个 ID 的基数差。

### 1.4 历史追溯也没有闭合来源

按固定 experiments 提交向前查询了四个路径的 Git 历史，并读取最早公开版本：

- `analyse_seeds.py` 的最早版本 `16c337c299672993a57edf4970c9bb5822f2ec28` 已使用 199-token 窗口及排除 0 的定义。
- 同一最早提交中的 `apply_round3.py` 已使用相同的文档去重计数、199-token 窗口和 padding 检查；`common.py` 与本次固定版本逐 blob 相同。
- 两份当前 CSV 在 `83a0e1acfe183f411abbab57df39c36ff62f0405` 一起公开；该提交对 round-3 代码的可见修改仅使 mask/缩放因子位于 weight 的 device，没有修改 token 计数。
- 提交时间、一起上传、同一路径名均不证明生成文件时的数据或运行目录一致。

来源：[最早旧分析](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/16c337c299672993a57edf4970c9bb5822f2ec28/experiments/retrain_kit/analyse_seeds.py)、[最早 round-3](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/16c337c299672993a57edf4970c9bb5822f2ec28/experiments/retrain_kit/apply_round3.py)、[两份 CSV 的发布提交](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/commit/83a0e1acfe183f411abbab57df39c36ff62f0405)。

要无须模型重跑就闭合此项，至少需要两次实际执行各自的 dataset/消息数组及词表 identity、fit-row ID/顺序摘要、训练 log 中完整参数、计数向量或实际未训练 ID 集合，以及模型和实际运行源码的 SHA。当前 [retrain README](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/experiments/retrain_kit/README.md) 明示 dataset.npz 与模型权重未提供；固定树中也没有这些 run 的 log.json。故本审计不选择“200 vs 199”“padding 差”“不同 fit split”或其他猜测作为原因。

## 2. 实际编辑机制与可复现边界

修复对象是输入 embedding 的特定行，不是 GPT 逐个数字理解整个网络后得到全局最优解。对未出现过的行设零，以及对每行使用 \(c/(c+k)\) 缩放，是可独立审查的简单参数程序。k=3 是固定选出的研究 recipe，不是对任意网络成立的最优性常数；[select_recipe.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/study/round3/select_recipe.py) 明确通过 diagnostic 数据选择候选，并用预定比较和回退规则。

[通用 agent.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/f55daf2536c54cd319319b40c2235e4f5cbf5a40/scalpel/agent.py) 的内置循环调用 Claude 接口；论文所述自主发现需要原会话 transcript、工具调用序列和原始执行输入，不能仅由已发布的规则脚本反推。原 [study/protocol.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/study/protocol.py) 本身就是既定候选的重测脚本，脚本中的 actor 字段不构成独立“LLM 自主发现”证据。本次没有调用任何 LLM provider。

论文明确报告其适用范围与局限：同一 holdout 跨轮次重复使用、第一轮后 guard 目标改变、50 模型没有额外 guard 步骤、控制分析并非独立新测试集。因此应区分作者报告、固定 recipe 重放、以及独立 Agent 发现复现。出处：[论文 v1 第 10 节及代码可用性](https://arxiv.org/html/2612.17823v1#S10)。

## 3. Snapshot、rollback 与持久性

| 层次 | experiments 的实际实现 | tool 的实际实现 | 对 Hepta 的含义 |
|---|---|---|---|
| 原参数与候选 | 保留原 state_dict；跟踪 touched 参数、committed delta 和工作缓存 | 单模型原位编辑，每次只保存被改 region 的 CPU clone | 可采用稀疏 undo 思路；保存范围必须与真实写支持一致 |
| 拒绝 commit | 拒绝后 pending 仍在，需另行 rollback | 同样拒绝 commit 而不自动清 pending | “未接纳”不能等同“已经恢复” |
| rollback | 恢复 touched 参数与 committed feature/cache-valid 状态 | 清除 pending 记录，随后 model_with 同步时执行 undo | 参数值恢复、逻辑状态恢复与磁盘恢复须分别证明 |
| 身份 | checkpoint SHA 被记录；已有 base feature 缓存按路径读取 | 基础 fingerprint 使用 shape、sum、sum-of-squares 摘要；缓存 key 取 edit-list 摘要 | 这些不是完整参数字节及完整输入 pipeline 的绑定 |
| 持久化 | 多文件 state/weights/cache 顺序写入 | state、journal、FINAL、prediction 与模型文件分别写入 | 可见源码没有跨文件原子提交或完整原 artifact 字节恢复合同 |

来源：[experiments engine](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/engine.py#L92-L196)、[其 commit/rollback](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/engine.py#L316-L372)、[tool 参数 undo](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/f55daf2536c54cd319319b40c2235e4f5cbf5a40/scalpel/session.py#L169-L218)、[tool 状态与 finalize](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/f55daf2536c54cd319319b40c2235e4f5cbf5a40/scalpel/session.py#L254-L340)、[region 定义](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/f55daf2536c54cd319319b40c2235e4f5cbf5a40/scalpel/edits.py#L71-L95)。这是静态实现核对，不是故障注入实验。

通用工具的 `fingerprint` 是快速一致性摘要，不能用来证明所有权重词相同；同样，edit-list 缓存 key 没有绑定完整 tokenizer/preprocessor、data、runtime 和 goal。Hepta 应继续用完整源与依赖、原 checkpoint 整体字节、canonical 参数视图、实际稀疏支持、feature pipeline、owner/目标及全部评价输入身份。对 json.gz 的恢复要保存并核对**原整文件字节**，不能用重序列化后的相同参数代替。

作者仓库有 [tests/test_session.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/f55daf2536c54cd319319b40c2235e4f5cbf5a40/tests/test_session.py) 检查拒绝、undo、重载与 finalize，但本轮仅阅读测试源码；没有把测试存在或文末成功字符串计为执行通过。

## 4. 标签、数据与 sealed 的真实边界

### 4.1 有监督的诊断与选择

Agent 被允许读 diagnostic 标签，guard 则反馈评价指标。编辑程序可不使用梯度，但诊断、目标选择和验收不是无标签过程。E3 的单行运算不依赖标签，也不意味着其超参数选择独立于标签。来源：[tool agent 的数据约定](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/f55daf2536c54cd319319b40c2235e4f5cbf5a40/scalpel/agent.py#L11-L32)、[recipe 选择](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/study/round3/select_recipe.py)。

### 4.2 输入使用不等于标签泄露，仍应记入协议

[data.py](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/data.py#L120-L155) 先遍历全部消息建立词表，再划分 train/test。这提供了训练外 token 在词表中保留随机行的背景，是输入层的 transductive 设定；不能仅据此宣称训练使用了 test 标签。旧 median recenter 也使用评价样本的输出分布，应作为额外无标签校准步骤记录。

### 4.3 API 隔离不等于物理隔离

experiments 的初始化在 base cache 不存在时会计算全部样本的原模型 stage 输出；标签与 bundle 也已加载。后续可见工具限制了直接逐样本显示，但这不支持“工具进程从未读取 holdout 输入或标签”的字面解释。[engine 初始化/缓存](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/engine.py#L65-L170) 与 [rows_of/visible](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/engine.py#L232-L239) 给出的是应用 API 的访问规则。

此外，experiments 的 guard 分析存在可筛选聚合接口，源码未形成最小分组大小与统一查询预算的强隔离合同；因此不能把“aggregate-only”当成严格的样本信息保密证明。本审计不执行该接口，不提供或重现任何提取流程，也没有证据认定原 Agent 利用了这个边界。来源：[tools 的聚合接口定义](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/tools.py#L41-L94)、[instruments 的选择与聚合实现](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/scalpel/instruments.py#L53-L175)。通用 tool 版本的接口范围不同，不能把一个分支的性质直接移给另一个。

论文承认跨轮次复用 holdout；一次 session 内 finalize 锁定不等于整个研究全程只见过一次数据。对 Hepta，proposal/diagnosis、candidate guard、最终验收集的用途及累计查询次数必须固定并记账，失败候选的观察也要计入选择成本。

## 5. Hepta 可借鉴的最小方法，而非代码移植

1. **定位先绑定表示与训练支持。** 只有真实训练覆盖、输入窗口及特征含义都确定时，才提出“未训练方向/低覆盖分量”假设。Hepta 的连续状态、Belief 和 Q 权重不自动满足词表随机行的前提，不能直接照搬置零或 c/(c+3)。
2. **把一个假设写成有限参数程序。** 明确母本、tensor 映射、允许变更支持、expected-old、目标变化及反例边界；保留原模型不被替换的隔离候选。
3. **分开结构、预测和全局目标验收。** First-Passage/Reset、Call/Put 与合法动作必须有对应不变量；Belief 校准与 Continuation Q 的局部正确不代替固定 law/world 下全状态 NDU 或已注册全局目标。guard 的单个 F1 非下降不提供这些证明。
4. **缺证、异常或未知返回不能 PASS。** 本地事务状态应明确尚未验收/通过/失败/不确定，独立记录 native inverse、canonical 恢复及原 gzip 整文件恢复。接受与发布 COMPLETE 之间的故障窗口需要实际验证，不能从论文中的 rollback 一词推导已经闭合。
5. **成本含探索与验证。** 行缩放本身的耗时不等于整个 Agent 诊断、计数、forward、guard、持久化和独立审计耗时；与训练比较时必须同时给出这些成本和同一评价口径。

这些是本审计根据上述源码提出的独立接口要求；不是宣称 Hepta 已实现新的自主最优规划器，也不是声称本轮获得模型收益。

## 6. 许可证与当前不可复现部分

[LICENSE](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/f55daf2536c54cd319319b40c2235e4f5cbf5a40/LICENSE) 为 **PolyForm Noncommercial License 1.0.0**，商业使用不在该许可覆盖范围内。这里仅报告作者许可声明，不将其视为 MIT/Apache；本次不复制或移植其实现到 Hepta，交付仅包含原创审计、公式与源码位置/身份。

[experiments README](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/README.md#L10-L11) 明示所需 run records、主要数据 bundle、原模型 archive 和 checkpoint 不随仓库提供；[.gitignore](https://github.com/Adamonia/scalpel-weight-editing-for-patchrnn/blob/19c04564c2de42edf12aab33b10c87553faca448/.gitignore) 与固定树吻合。应保留一个精确限定：仓库确有 `experiments/laser/laser_bundles.zip`（13,650,427 B），本次未下载或解包；不能把“必要的主要 bundle 缺失”夸大为“仓库绝无任何 bundle 文件”。

因此当前能够独立完成的是规则和控制流审阅、已公开表格的另行重算；当前不能完整独立复现的是原 Agent 的发现过程、指定 50 个权重的全部运行轨迹，以及两份 n_untrained 的输入来源差。本报告没有因这些限制否定作者的全部结果，也没有把它们视为已解决。
