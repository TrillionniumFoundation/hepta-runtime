# v3：原始四字段图合同修正

v2 科学请求未派发。源码冻结后的只读核对发现：原始图还保留 `probability_sum_error_max`，而 v2 读取器只允许另外三个字段。v3 精确要求原四字段，并核对第四字段是有限非负数；全部原始文件仍按既有 SHA 检验。没有改变候选参数、数值图、价值/风险计算、样本、算术环境或预算。

本版本使用新的创建式输出目录，保留原 v2 源码和未知传输历史。读取器修复不会使数据恢复为未触碰 holdout。只有新的实际作业成功、完成回读和全部计数一致后，才可报告本版本实验结果。

# 已冻结 LP / PG 在原 new32 上的完整前向评估（待执行）

本目录只准备新的固定端点评价。源封存时没有调用模型、求解器、原生内核、Bellman 或风险递推，也没有修改原实验。原 new32 四臂结果已经曝光；新实验不能称未触碰最终测试。LP、PG 的参数来自先前同目标比较，均只能使用本目录列出的完整 gzip 与 canonical SHA。

## 输入和继承边界

原 ROG 运行根固定为协议中的 additional_frozen32_rog_20261215_5177_v2。32 个世界、15066 状态、两条固定 law、所有状态顺序与 mask 完整复用。232 成员的原归档 ledger 包括 40 个公开和 192 个私有文件；这里逐文件验证 SHA 后读取，不重新生成世界或图。原 A 的 15066 次完整 Actor 前向、64 次 normalized 值与 64 次风险递推复用为比较基准，不在本次冒报重跑。

原 LP worker 完成了单次 HiGHS 调用，却在 np.bool_ 序列化时失败。后续标准库 exact continuation 已从旧 RAW/MARGINALS 验证唯一端点并首次序列化候选。新评价绑定那个唯一 carrier；它不把原 worker 改称成功。PG 只用原 16384 步的唯一候选。历史原始数据、LP 失败、修复与成本继续分别保留。原 paired/recovery 收据的归属由 root 已审的历史证据链提供；本 runner 核完整三个 carrier 和支持，不重复旧证书计算，也不宣称重新审计历史时序。

原推荐/PG carrier 在 new32 结果曝光前已固定。LP 的 gzip 首次落盘时间与原推荐确定时间是不同事实。新评价协议是在看到原 Q26/B35 的 new32 结果之后编写，只允许预先确定的 LP 与 PG；不重选尺度、目标、seed、法则或候选。

## 实际执行内容

每个原状态按原顺序仅新增 LP、PG 两次完整原 Actor.predict；总计 30132 次。每次都核六个有限分数、返回 belief/logit、mass/bank，并按原 legal mask、原六动作顺序 first-index argmax。三份模型的完整 canonical 身份和所有非 Q 内容必须一致。新两臂返回的 mass/bank 逐态一致，其整世界有序 SHA 必须匹配原 A；每一状态的 terminal scores、belief 与 logit 逐 F64 词匹配原 A。

这不是 H 独审。原 Actor 没有返回隐藏 H，新 runner 也不会另跑 represent 或 W1+tanh。实际完整候选前向与原 A 复用的边界分别报告。原 recorded profile 的 Python/NumPy/SciPy、平台、CPU0、线程及全部已记录数值动态库必须匹配；额外库明列。未记录 CPU dispatch 与整 runtime image 不被假称已证明相同。

对每个新候选、世界、law 只计算一次 exact normalized Bellman、一次 exact root occupancy / performance difference identity、一次原风险分布递推。总计各 128 passes，normalized 更新 60264 个状态。原 common、finite_value、risk 三文件逐字保留；不调用它们的四臂编排。不新增 raw-word 或 float DP，不重算 A。

主表为每组 IID/OOD × learned/independent 的 LP−A、PG−A、LP−PG：16 个世界的 paired 根值均值、min/max/sign、全部状态退化数量，以及四组等权根增量。风险是原固定 normalized graph 下、stored posterior Bernoulli 终端收益减 stored terminal charges；fee eta 与 stored reward 舍入修正按原实现严格核对。平均每世界 CVaR 明确不是 pooled CVaR。所有结果保留，不因结果负而跳过世界、选另候选或安装模型。

## 不变数学结构

一个固定合法策略 pi 和一个固定 law l 的值为
V_i = r_i(pi_i)（terminal），或
V_i = sum_j p_ij (V_j − fee_ij)（continuation），
其中 p 是原存储概率的 Fraction 精确归一化。有限 DAG 的逆拓扑递推唯一。两策略在每一状态动作相同，则在同图、同 reward/fee 下全状态值相同；较大 surrogate margin 本身不推出更大 utility。

每条 law 在整个轨迹保持固定；两法则各自计算完后取较小 split mean 仅是明确的 fixed-law 诊断。它不同于每个节点重新选法则的 rectangular 鲁棒 Bellman，也不是一般 Neural Differential Utility 最优性。无 H 隐藏状态充分性证明。

B 的 49 词与实际返回 p/terminal scores 逐词不变，因此固定 all-state/root/A-occupancy 下的 Brier 不变是本协议的可检查不变量。新策略自身占用分布可能变化，所以 own-occupancy Brier 与风险仍要计算；不能从固定表示精度直接推收益。

## 资源和失败

固定 1 CPU、1 GiB，CPU soft/hard 180/185 秒；科学接受 230 秒、独立 inner alarm 240 秒、外层 270 秒。原完整四臂 new32 用约 30.29 秒，这只是历史成本，不是本次完成时间承诺。新逻辑最多读 256 MiB 原输入、输出 128 MiB，单文件 16 MiB；原 risk 原子/混合项界不改。输入 hash、profile、科学验收时点或完整性失败不进入 COMPLETE 写入；记录科学验收时点不超过230秒。COMPLETE的fsync允许进入收尾窗口，不声明其230秒硬截止；240秒alarm保持到写入返回，270秒外层仍保留。COMPLETE文件存在本身不代表执行成功，还必须核对原job成功终态与完整字节读回。保留已完成/已开始分别计数。外层 kill 或磁盘故障可能没有 FAILURE 文件，不能据缺文件推断未运行。

输出只写单一新目录。原 checkpoint、原四臂结果、原 target 与生产采用指针全部只读。执行接现有 HeptaRuntime 路径，目录并无新的 SSH、下载、安装、重试或 provider 分配代码。根先审源和实际 binding；此阶段没有执行授权。
