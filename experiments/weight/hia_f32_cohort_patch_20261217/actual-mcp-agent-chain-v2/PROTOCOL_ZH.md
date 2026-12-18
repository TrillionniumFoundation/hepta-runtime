# 实际 MCP → 原生规划 → HIA owner → 完整模型评估：冻结协议

## v2：保留数值门，修复会话生命周期

v1 的原生 inspect、完整读取、错误 SHA 拒绝与 semantic replay 已完成，随后在 provider.initialize 被 `NUMERIC_PROCESS_NOT_SINGLE_THREADED` 拒绝（14.543167 秒）。stdio client 的读取线程仍然存活；此时原 Actor predict、ridge planning、owner、gate、episode 均为 0。v1 原源码、原结果和调用记录完整保留。

v2 只修复实际会话生命周期。第一段既有 MCP 会话完成读取和语义重建后，关闭该 child，等待它退出，精确 join 构造期间新增的唯一 reader；检查 `/proc/self/status` 的 Threads 回到 1 后才对齐原 Actor。随后第二段使用同一个不可变 MCP binary 和相同 schema 做原生规划，再关闭 child、join reader、复核 Threads=1 后才进入原 provider。原 client、native planner、owner、provider、数值画像、λ、半径、world 和 seeds 均未改变。每个调用仍保留自身 session、pid、call ID 和完整目标/响应的绑定；两段完整生命周期单独记录。

原启动曾返回 launch_unknown。已通过 Runtime 原 launch lock 发布 future-launch fence，历史执行仍标为 unknown；显式管理恢复在 exact fence、无当前匹配的同 UID 进程、固定 create-only 实验目录缺失等条件下进入 v1。该管理状态不抹除历史 unknown，也不把它当作候选实验结果。


本次只闭合 Agent 调用接口的研究接线，复用已有 stdio client、模型读取工具、semantic replay、ridge、HIA cohort owner 与原 Campaign，不新建第二套规划器、事务 owner 或统计账本。

## 已确认的接口和构建状态

| 环节 | 本次采用的既有接口 | 边界 |
|---|---|---|
| inspect/read | `rea_inspect_model`、`rea_read_model` | 原生读取完整 SHA 绑定的 safetensors |
| 语义重建 | `weight_semantic_replay` | 固定 renewal endpoint、给定模型表 |
| 规划 | `weight_linear_ridge_plan` | 有半径限制的监督输出头拟合 |
| HIA 编辑/恢复 | 原 `weight_cohort_hia_owner` CLI | 沿用已通过资格的二进制与 profile |
| 完整任务验证 | 原 fit53 provider + Campaign + HIA NDU gate | 同一公开 world 和固定 seeds 的软件资格 |

当前会话的 h connector 目录未暴露全部这些工具，不能据此认定源码不存在，也不能把隔离 stdio 成功认作在线连接器已部署。现有 MCP `weight_cohort_patch` 仍走 Rust cohort 路径；本次 HIA 编辑明确沿用原 owner CLI。

原 659 文件源码冻结 SHA256：`34954f60e492c8ca3bbaeb1500a3f8280adc0f1f9017758b15a0ec3e3c784b44`。第一次主程序构建退出 101：原 Cargo.toml 要求 `remote-fs`，不能使用 owner 的 `--no-default-features`。该失败保留，未修改特性要求。随后以 Rust 1.95.0、`--offline --locked --all-features --bin hepta-runtime` 构建成功，耗时 442.100703 秒；限制 2 CPU、12 GiB cgroup、10 GiB 地址空间。主程序为 91,304,520 字节，SHA256 `a002f38b837fd991114cafffa4b7af7a0172e6669cc77d919a94de41c908c543`。原 qualified HIA owner 保持原 SHA。

实际 stdio `tools/list` 已返回六项所需工具的 schema，选定 schema 文件 SHA256 为 `4adc4e09e18ec0ecf2961e0cdde60fb055d1d34d6aea8a46d0c44ec663276aa2`。目录探测未读取 checkpoint、执行模型或调用 owner。它不是 dev 服务器全 target、check/clippy/nextest、双特性和 release gates 的替代品。

## 单次冻结流程

1. 原生 inspect 和完整 SHA 绑定的 read 读取真实 parentF32：4 张量、4,324 个 F32 字、17,592 字节。错误 SHA 读取必须被拒绝。
2. 全部 F32 字转换为原 Actor 的 FP64 输入，合并不变 physics 模板。原生 semantic replay 重建 old_00 的 7 个 WAIT 前缀，长度 0..6，全部没有 completion。
3. 对齐原 Actor 与原生 replay 的状态、tick/charges、43+33+9 输入、48+1 hidden、6 个 Q、Belief 及合法首最大值。数组先检查形状和有限性；预声明最大绝对误差 (2^{-38})。这是跨算术软件对齐，不是价值保证或区间证明。
4. 既有 native ridge 只调用一次：7 行、49 维、4 个输出，λ=1/64、全局 L2 半径=1/4。目标为固定 own-table teacher 的合法 WAIT/READ/REPAIR Q；非法输出零样本权重。Belief logit 的样本权重全零，49 个原参数必须逐字保留。未知参数必须被实际 schema 拒绝。
5. 映射把 `[4,49]` 最后一列送至 b2，其余列送至 w2，逐字绑定完整 checkpoint anchor，独立重建完整编辑表，以精确有理数验证表示后的全局平方范数。w1、b1、Belief 行不变。来源、布局、索引、缺失/重复编辑、非有限值、Belief 误改、半径以及完整目标错绑共 11 类故障必须在 owner 调用前拒绝。
6. 候选完整文件和规划回执在 episode 前冻结。原 HIA owner 接收唯一请求；原 provider 执行同 seeds 0..127 的 128 对、256 个完整 episode，使用原 Actor、真实 deadline-six latent label 和原费用语义。只使用原 Campaign 的一个 slot、调用一次原 HIA NDU gate。
7. gate 拒绝时，已有 adapter 自动恢复；若条件算术 gate 通过，执行明确标记的研究清理。成功资格最多 5 次 owner 调用，最终必须同一 HIA kernel 恢复完整 parent 字节。未知 owner 结果仍要求原请求对账，不换 request ID 猜测重试。

## 完整目标的身份绑定

Rust planner 的 `request_sha256` 来自 `serde_json::to_writer(RidgePlanParams)`。其字段顺序和 binary64 数字拼写不能直接等同于 Python 的 canonical JSON。本次保留该 native digest，不声称由 Python 重算。

映射额外要求同一受信 stdio 调用的完整回执：固定 MCP binary 和原 client 源 SHA、原 client 已匹配的 call ID、完整原始 wire request，以及实际收到的完整工具 result。传入映射的 features、targets、sample weights、anchor、lambda、radius 必须全部匹配此请求，plan 必须匹配该实际响应。另用同 anchor/半径但不同 targets、不同 lambda 的两例验证拒绝，防止把同形状的其它规划结果冒充当前目标。

这里的信任依据是已固定安装、该驱动拥有的 stdio pipe 和原 client 的响应 ID 检查，不是外部签名的授权，也不提供同 UID 对手隔离。其余九类故障使用明确标记的被篡改副本检查深层防御，从不把它们冒充实际工具回执或送入 owner。

## 结论边界

7 个无观测 WAIT 状态不覆盖全部 First-Passage、latent Reset 或传感路径，给定表的 renewal endpoint teacher 不等于一般 NDU 全局目标。原生与 NumPy 的浮点累加顺序不同，通过误差边界不代表跨平台逐位一致。本次只拟合 continuation head，不声称修复 Belief，也不会把互补的 Call/Put 终端价值改为两条独立输出参数。

world、seeds 和模型均为既有曝光 fixture，新科学熵为 0。无论 observed utility 或条件 gate 输出如何，`statistical_admission_passed=false`、`production_eligible=false`；不宣称 robust 候选已通过模型准入，不部署外部服务。完整 dev/release gates 继续独立列为未闭合。

源码和协议推送、远端核对后才执行一次。任何失败及已发生调用均保留，不用其它测试的成功替代本链路结果。
