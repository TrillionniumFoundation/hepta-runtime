# 固定 GRAPH 上的可观测共同方向保证

## 本次问题

旧 WSP33 的 73 对即时严格方向矛盾保持原样。本轮仅问：从每个固定状态出发，能否用一张 law-blind 可观测策略表，经过合法 WAIT/READ/REPAIR，在**不晚于 tick 6** 时选择两套条件 point-law 共同严格偏好的 submit。STOP 不算成功。

这里的目标是条件期望 terminal reward 的严格排序，不是预测实际隐藏 deadline label 永不出错，也不是保证 realized reward 正。布尔判定没有优化费用、价值、风险或 NDU。固定 1004 状态、73 对冲突、45 个有 continuation、28 个无 continuation 均须与原记录相符。

## 可观测商图

key 为完整 ObservableView 的规范 JSON：公共物理/观测日程、控制状态和成功 source/due history，不包含 world ID、law ID 或 evaluator target。两个 world 的节点一起归并。

相同 key 的原节点必须具有相同 tick、各 law 标签、共同 terminal、合法 continuation、各动作的结构后继 key 集和 shared-positive 后继 key 集，否则输出 UNRESOLVED_PROJECTION_QUOTIENT。该支持/目标一致性保证所得策略可观测且为各起点共同使用；不会按不可观察的 world 身份暗选不同动作。对布尔目标无须要求概率数值或费用数值相同，但原费用仍逐边核对。

完整 history 按 due tick 处理。REPAIR 只改变 decoder；没有添加物理 reset 事件。此审计没有读取 H，不能被写成新的隐藏表示分离试验。

## 两个支持集合

对合法 continuation a：

- U(s,a)：公共 schema 下结构可能的后继。非 due 步只有 none；due 步保留 failure/0/1，仅当公开 failure probability 精确为 0 或 1 时排除相应公共不可能分支。
- I(s,a)：U 中在两个已保存 point-law 下概率都严格正的后继。

每条概率由原 raw binary64 hex 变为 Fraction，并逐项核对原 normalized point graph 的精确归一化、child、fee 和 tick+1 因果关系。没有 epsilon。decoded-symbol 概率保存为 0 时，该分支仍保留在 U，不能以浮点零推断物理不可能。I 中的正性仅用于已保存 point-law 的证书，不推广到未知真实环境。

## 一次三态逆归纳

按 tick 从 6 到 0：

1. 两 law 已有共同严格 terminal：YES，立即 submit。
2. 否则存在一个合法 a，使 U(s,a) 全部孩子为 YES：YES，选最小 action ID 的这类动作。
3. 否则每个合法 a 都有 I(s,a) 中的 NO 孩子：NO，为每个 a 保存一个反例孩子。
4. 其余为 UNRESOLVED_SUPPORT。

无 continuation 且无共同 terminal 是 NO 基例。真实状态在 tick<6 必有 WAIT，所以无 continuation 冲突必须在 tick 6。tick 6 当场 submit 是允许的；“严格早于 6”是另一问题。

### YES 证明

共同 terminal 为零步成功。若一个动作所有 U 后继均可成功，而各 law 实际保留支持包含在 U 内，则任一可能后继都进入已经构造的成功策略。边的 tick 恰加一，所以至多 6−tick 步结束。

每个 observable key 只有一个所选动作，因此所有 YES 起点共用一张策略；无需获知实际 law。

### NO 证明：不逐步换 law

当前无共同 terminal；无论策略选哪个合法 continuation，反证都给出一个两 law 均严格正概率的 NO 孩子。反复跟随得到有限失败路径。

对任一固定 law ell，该路径概率为有限个严格正条件概率之积，故严格正；同一条路径在另一固定 law 下也正。整个证明没有每一步换 law。即使策略依赖过去历史，当前每个动作都有这样的孩子；随机策略也可沿每一步一个正概率动作及其共同正后继构造正失败概率。因此不能达成概率一/全部支持路径成功的保证。

这只适用于所声明的受控有限图及其可观测信息集，不覆盖图外新传感器或额外信息。

### 不矛盾与完备条件

YES 与 NO 不会重叠：若某动作全部 U 孩子为 YES，其子集 I 中就没有 NO 孩子。

若每行 U=I，则有限时域归纳保证没有 UNKNOWN：没有全 YES 动作时，每个动作至少有一个 NO 孩子，且该孩子也在 I。这时判定对该共同目标必要且充分。U 与 I 不同时，UNKNOWN 是有意保留的信息边界，不能降格成数学失败。

## 实际输入来源和精度

原 ZIP：440923 B，SHA256 3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f。仅解码 GRAPH_0/1 gzip 及两件原 provenance JSON；不读 NPZ、checkpoint 或模型。

terminal labels 读取原 point graph 的 rational reward，并核其精确可表示为 binary64。原 WSP33 已把同一图值与 NPZ words 核对；本轮绑定原 gzip/ZIP 并复用该来源链，不冒称重新独立解码了数组。

本轮核原 state/action hash、两个 world 的九格标签计数、原首冲突 context hash。新 32 日程、其他候选、原始传感器轨迹不进入实验。支持证书属于已存储并归一化 point-law，不是未舍入 CTMC 或现实市场定理。

## 最低必要资格与计数

真实输入读取前只运行一次 qualify_edge_cases：

- 10 个固定小博弈、25 个合法 toy 节点；覆盖截止、观测分支、共享坏分支、READ/WAIT 选择、零概率歧义、两步计划、动作 tie、提前共同 submit。
- 使用独立穷举策略和完整可能路径检查 YES/NO 方向；每个游戏最多 128 策略，每策略最多 128 节点访问。
- 另拒绝回边和空 continuation，防止循环及空集合全称伪成功。
- 检查 due-time，而非 source-time；拒绝提前完成和 source reliability；确认 REPAIR 不清历史、不产生 physical-reset 标记。
- 拒绝同 observable key 的不同目标。

共 17 项。当前只有 AST 静态检查，未执行资格。资格包括在同一次工作预算内，不另派 graph/模型任务。

## 资源和证据

程序在读输入前设置实际 remote CPU affinity=1、AS=512 MiB、CPU=60 秒、单文件上限8 MiB。工作 alarm=55 秒，最多余下5秒用于收尾，60秒 hard wall handler 退出。SSH/H 外层只运输，未声称 Mac 有不支持的 cgroup 限制。

磁盘准入256 MiB；所有输入/源逐 SHA 绑定，输出 create-only。原 ZIP 完整读/哈希一次；2次 gzip 解码各最多10000000 B；全部输出最多8 MiB；1004次真实状态投影；最多36144条 law-labeled 原边；最多一次布尔逆归纳。所有 NPZ、checkpoint、forward、oracle、expm、LP/QP、BP、参数写入、新 test 和原价值 DP 均为0。

AUDIT_COMPLETE 只代表固定审计完成，仍可能包含 UNKNOWN。所有73对上下文、1004投影、成功策略或反策略私有保留；公开只给汇总、计数与来源身份。失败不清理原输出，不改阈值、seed、target 或 law。

当前 h.host_health/host_list 返回内部错误，不能唯一归因于ROG。原输入尚未恢复；已查两个私仓提交及本地/tmp和当前workspace，未发现原ZIP/两GRAPH。该范围记录不等于证明不存在其他合法备份。没有因此重算图或换实验，EXECUTION_REQUEST 保持未派发，等待 root 审查、输入可用与单次 GO。

## 保证失败的解释

NO 只否定“所有可能分支均到达共同严格条件 submit 方向”。继续观察仍可能提高平均准确率、Bayes 收益、CVaR 或 NDU。本轮没有数值评价这些较弱或不同目标，也没有将 NO 记为训练/Belief/NDU 的全局不可能。
