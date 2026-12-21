# 原生 F32 盒规划到真实 cohort owner 的合成功能桥接

## 范围与执行身份

这是一个新的、固定输入的功能资格验证。它复用已经资格验证的 F32 box ELF、既有 HIA packed-patch ELF、真实生产 MCP 二进制及原始 cohort owner；不重新编译这些部件。二进制构建于 `36bc4b35`，与本工作树 `e3a24eda` 的 `src`、Cargo.toml、Cargo.lock、build.rs 完全相同。未使用测试替身或 Rust 测试专用入口。所有工件在独立 0700 目录内创建，现有训练、模型、target、服务和旧 owner journal 不变。

唯一执行键为 `wsp-f32box-owner-bridge-synthetic-20261221-4f65-v1`。本次最多一次规划器调用、一个 MCP 进程、四个依次完成的工具调用、两个新工件、两个 owner 事务。调试失败不可隐去或自动换键重跑。超时、断连或缺失回执保留为未知；恢复只在原 owner 返回并通过完整核验后才称成功。

## 固定任务与实际质量计算

原字复用 `workers/weight/weight_runtime/cohort_episode_fixture.py`，模型是 `[2,2]` 的 F32 `weight` 和 `[2]` 的 F32 `bias`。任务只有两个初始状态 `[1,1]` 与 `[1,-1]`。第一步选择动作 0 得 0；动作 1 进入翻转第二特征的状态，第二步动作 0 得 −1、动作 1 得 +1。每个动作都实际执行原 provider 的 F32 前向，平分取第一个最大值。

完整父参数按文件数据区顺序为 `[0,0,0,0,−1/4,+1/4]`。原生规划器处理四个坐标：

| 次序 | 张量/索引 | 父点 | η | F64 query | 预期 F32 存储值 |
|---|---|---:|---:|---:|---:|
| 0 | weight/0 | 0 | 1/2 | 3/4 | 1/2 |
| 1 | weight/2 | 0 | 1/2 | −3/4 | −1/2 |
| 2 | bias/0 | −1/4 | 1/2 | 1/2 | 1/4 |
| 3 | bias/1 | 1/4 | 1/2 | −1/2 | −1/4 |

因此预期候选为 `[1/2,0,−1/2,0,+1/4,−1/4]`。父模型在两个起始状态都完成两步且收益为 +1；候选在第一步选 0，收益为 0。这里的种子 0/1 只是穷举两个奇偶状态，不是随机数据、新 holdout 或统计检验。

固定质量门要求每个状态收益均不下降，且精确平均增益非负。执行时从 owner 保留的完整实际 candidate 文件读取字节，调用原 provider 计算；不能从预期数组直接填写结果。收益下降触发真实 `weight_cohort_restore`。恢复后同样从实际恢复工件重算两个状态。预期合计 6 个合成 episode、10 次 F32 forward、6 次 Python provider 的完整 checkpoint 解析；真实研究模型、训练和新评估样本均为 0。

这些 Python provider 计数不包括真实运行时的描述符解析。生产 `rea_model::inspect_tensor_descriptor` 每次另启一个 `rea-model-worker`：两成员 patch 为 2 次、首次 complete_subject 为 2 次、restore 为 2 次、恢复后的 complete_subject 为 2 次，成功路径合计 8 个 parser 子进程。这个数量由源码路径与成功回执共同推出，未直接 instrument spawn；旧 v1 subject 只做 hash/readback，不增加解析。所谓 3 次 native 调用专指 1 次 HIA planner 加 2 次 HIA packed-patch 内核调用，不代表整个原生执行仅有三个进程。`wait4` 汇总已回收后代的 CPU，parser CPU 不另重复累加。

这是新增加的资格验证协调脚本中的确定性合成质量门。它没有新增生产质量 MCP、通用模型评价器、Campaign alpha 准入或线上 incumbent 指针。完整回读只证明完整性，不证明质量。所有 `behavior_evaluated`、`scope_admitted`、`production_eligible` 原 owner 字段必须保持 false；协调器另报本次合成评价结果。

## 数学预算边界

规划器只求父点居中坐标盒内最近可表示 F32 值，原封不动使用已资格 ABI、ties-even 和符号零规则。输入 256 B header 含方法、父文件、query/η、范围、依赖和 body 的完整 SHA，header binding buffer 独立，完整输入 SHA 由 host 冻结。原生代码不自行认证这些来源。

盒投影并不自动保证共同 L2 球。协调器从实际输出字解码精确有理值，检查每个坐标的 η 和所有 6 个参数相对父点的 L2：全局平方范数为 1，每个 member 为 1/2。member 半径为 3/4，平方 9/16；全局半径为 1。随后原 owner 仍执行其原有精确范数判断。此处没有独立 R 参考、196 维 R4 约束，也没有把父点 L2 与 R4 混淆；更不声称盒与球交集的最优解。

## 真实路由与断言

1. 校验所有冻结文件、二进制、ELF/profile 源自原资格包；复制二进制为独立单链接 0500 文件。以三个带独立 canary 的 buffer 调用 `hia_f32_box_project_v1` 一次。返回 u64 必须为 0；完整 101312 B 输出与独立 Fraction oracle 冻结结果逐字相同，包含实际搜索次数；所有输入及 canary 不变，FENV 控制字不变。
2. 从实际 output row 的 `q` 字生成 `ExactElementEdit`，而非拿预期字代替。结合父文件、五项 identity 和预算组成原 `weight_cohort_patch` 请求；与事先冻结的完整请求逐字段核对，并要求 owner manifest 完整保留该实际请求。协调器的 `BRIDGE_CAUSAL_BINDING.json` 绑定实际 planner input/output、请求、manifest、完整成员集合和 native patch records 的 SHA。这是冻结协调器的证据记录；不宣称原 owner 自身认证 planner 语义。配置决定旧 HIA patch 后端，工具请求不能挑选 kernel。新 receipt 必须证明四个 packed records、返回 0、固定 kernel/profile、预算通过、父文件和 incumbent 未修改。
3. 通过真实 `weight_cohort_complete_subject` 读取两个 member 的完整 shapes、offsets、requested indices、inverse digest 和原 identity。自行读取实际 artifact 字节，核验完整 SHA 和全文件预期；这一步没有模型行为准入。
4. 原 provider 实际评价父、候选的两个完整 episode，固定质量规则拒绝候选。记录质量决策后，以固定的新 restore request id 调用原 `weight_cohort_restore`；不新建后端、不覆盖候选。
5. 再次真实 `complete_subject`，验证恢复关系、所有成员、同一 HIA identity、实际全文件字节等于父点，再实际重算恢复收益。候选原件和父文件仍不变。应只有两个 immutable artifacts、两个完成 intent/outcome journal，没有 pending 工件或 production pointer。
6. 发送 stdin EOF，要求 MCP 自然 exit 0，记录完整 RPC、journal、native 输出、资源 rusage 与失败信息。关闭失败不能算功能通过。

## 资源和未覆盖部分

desktop 只使用已有生产二进制的一份独立副本，单 CPU 47、nice 19、每进程 CPU 30 秒、地址空间 2 GiB，整个执行进程组 wall 60 秒；外围 h 任务 90 秒。这些是每进程 rlimit 和进程组 wall watchdog，不是聚合 CPU 或 cgroup 内存保证。不会执行 Rust build、编译 HIA 或占用既有 target。复制二进制的 I/O、所有 CPU/wall 和观察到的失败均保留。

本结果即便通过，也只闭合上述合成功能链，不证明实际 Hepta Neuron 收益改善、智能电路理解、最优权重规划、一般 First-Passage/Reset、任意模型自动评价、交易准入、故障时恰好一次自动恢复或生产部署。
