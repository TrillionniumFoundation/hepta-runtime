# 新量化固定点的 13,452 状态原生策略迁移：唯一 7 + 7 合同

本准备检查旧 HIA 顺序 head 和旧 first-legal argmax 能否保留已冻结新量化候选的全部保存动作。准备完成不等于原生迁移通过；源码、协议与精确请求须经 root 最终审阅，并先把完整准备包保存至 Library。

## 固定输入与已完成准备

候选原提交为 `87928fb77bf39317b7ffb37c2059b89ae47bed71`。原 gzip 为 162,025 B，SHA-256 `57645267cdc92df5504804a9bfde44fe4debc46688fd70a45c58b8c591624156`。这是事先冻结的新量化稳健点，不是把旧的不可精确 F32 表示的成功点重新舍入。原实验已给出 147 个 F32 位字和 lifted F64 位字；准备以整数位解码核对它们与实际候选 Q147 全部一致，新增舍入为 0。B49 保留原 F64 位字，没有宣称其也可用 F32 表示。

保存 H、mask、世界顺序继承 root 已完成的 13,452 行、33 世界、8,202 分组来源审计，不重算 body 或分组。H 原字 SHA 是 `1ad85edbb4a1d95df1403a6e61a6b7eecdfe0d0d77631ea01b92c46ea1747df4`；bool mask 原字 SHA 是 `c4f5e07760b75f8178f0d810290e09ce68c12b56e3fdab7bd737265ff9b777f2`。它们证明保存输入的来源，不证明当前平台完整 body 重跑时再次产生同字 H。

唯一已执行的 `prepare_inputs_once.py` 产出 83,404 B / `63b38dfdfaea37a448a095606a239f5f2554966dd5709a3626379afb2da38b01` 的 DATA_BINDING_RESULT。实际成本 CPU 1.14737209 s、wall 1.4354060449986719 s，与尚未执行的原生门分开记录。已实际核对：

- 所有非 Q JSON 字段 canonical 一致，B49 的 F64 字一致。
- STOP/Call/Put 三列共 40,356 字一致；STOP 为 +0，terminal 已满足旧 head 的有限且绝对值不超过 1 的域。
- Belief、logit、mass、bank 保存输出共 591,888 个 F64 字一致。每状态 mass 为 33 维，bank 为 9 维。
- 118 件输入合计 9,217,387 B，包含七件已序列化 head wire，以及 33 件原 world、33 件 forward 和 33 件原价值文件。
- 原世界动作仅取自已保存结果，准备只检查长度和 mask 合法性，不运行 host argmax。
- 原 36,364 约束、8,202 分组检查、13,452 Actor 与 66 个世界×law 的 DP 都未重复。

六件外部原件（root 映射结果/源码、量化恢复记录、两个完整源归档、原候选）均完整绑定。读取科学文件只用于原字节身份与输入搬运，不产生新候选。

## 保留 ELF 和 ABI

Head 为 34,384 B / `a91b8a073120cb9f650c7bde48736e57bb7149586bd3ad3b68a88c9f4191c76d`，导出 `hia_saved_head_seq48_v1`。输入是 147 个零扩展到 uint64 的 F32 位字，运行时精确升为 F64；每个 Q 从 +0 做 48 次独立 F64 乘法与 48 次顺序加法，再单独加 bias。输入 H49、三个 fixed score 和 mask 进入旧 wire。

Argmax 为 26,152 B / `d101fb3671fbdf609d25273d485c649a41e88a01b97887c79644e1fb83d4bd24`，导出 `hia_f64_first_legal_argmax_v1`。它对有限 F64 以数值次序比较，-0 与 +0 相等，tie 取最早合法 action index。其原提交为 `3379a78a6eb33d08539ad770fac4e6da59d40e81`。全部 15 件保留的源码、ELF、协议及资格记录随包绑定。没有重建或重跑旧功能用例。

两入口都是 `uint32(pointer,uint64,pointer,uint64)`。Head 原批上限 2,048，argmax 原批上限 4,096；本事件固定六批 2,048 和一批 1,164，完整覆盖 13,452 行一次。Head wire 为 64 B header、1,176 B 参数与每行 424 B；输出 argmax wire 为 48 B header 与每行 56 B。

## 唯一执行与接受门

每批一次 head，实际输出直接交一次 argmax，合计 14 次 target 调用与 2 次保留 ELF 加载。每次调用前保存 durable intent；input/output 独立分配，核输入全部字节不变及 canary，保存实际返回、输出和浮点环境。Intent 表示可能进入，不冒称确认返回。

Head 后逐字核全部 header、mask 和 fixed score；Q 与原 BLAS Q 的字差异仅计数，不要求分数位相同，也不调用数值误差 oracle。每个 argmax 输出必须合法并等于原期望动作。策略不一致时仍只完成原七批并报告所有差异行，不选择新样本或候选；原生拒绝、内存或固定字节检查失败则停止原尝试，保留证据，不重试。

通过要求全部 13,452 动作相同、14 次调用完整返回、原固定字不变、完整前后输入身份与资源/custody 门均通过。源码定义算术量为 3,914,532 次 F64 mul/add 与 1,977,444 次 F32 widening，属于固定源码操作数，不是硬件 trace。

浮点环境调用上限为 42 次 fegetenv、14 次 fesetenv；每次 target 前、后、恢复后读取。只断言 MXCSR 一致，同时保留 32 字节原环境，不宣称整个 fenv 逐字不变。另有 launcher 分派 worker 前一次 libc prctl parent-death guard。

## 价值继承范围

root 已审的 dtype/value-transfer 定理随准备包保留。若全状态动作相同，且 H、mask、非 Q 参数、Belief/fixed law 输出、世界 DAG、law、payoff 都相同，同一有限 DAG 上 Bellman 递推逐步相同，可承接原 33 世界×2 law 的价值，0 次新 DP。安全动作集合 membership 不能代替完整策略相等，LP slack 也没有被当作 winner margin。

分数末位可以不同；任何动作差异都禁止承接原候选的精确收益。即使 worker 完成，若 launcher 资源/custody 门失败，saved_policy_transfer_admitted 仍为 false。

本门不运行当前平台完整 body，不做真实 typed patch、owner/MCP 发布、Fresh/OOS 测试或全局 NDU 优化。已完成的 F64 27 项字节补丁资格单独报告。NDU_quality_admission 与 production_admission 保持 false。

## 资源、持久身份和失败

唯一 scientific key 为 `wsp601614-quantized13452-native-policy-transfer-20261220-v1`。持久 claim 在 workspace 的 `quantized13452_execution_claim_v1`，输出在协议固定 /tmp 根。临时卷丢失不允许重启已 claim 的 key。

Launcher 来自已完成的 F64 27 项版本，完整 diff 保留。继续按 PPID 闭包和 (PID,start_ticks) 跟踪跨 session；本 worker 只许一个身份、不得产生子进程，已回收 child CPU 也必须为零。

Worker CPU 30 s、wall 45 s、外层 SIGKILL 55 s，单进程 AS 512 MiB、单文件 8 MiB、CPU 8/nice 15。Launcher 另计自身 CPU 10 s/AS 256 MiB。CPU watchdog 是名义 50 ms 采样；最终通过还要求 worker 与 wait4 的实际 CPU 都不超过 30 s。RSS 只报告实际进程峰值及采样总值，不冒称 cgroup peak。

冻结脚本只做 AST、完整文件哈希、现有结果绑定与协议写入，没有 ELF loading/native。执行前完整归档至 Library，核返回 version 与本地 xattrs，再由 root 准入精确 argv。成功、失败、unknown 都保留源、输入、ELF、原调用日志和实际成本；未知只按原 key 只读对账，不换 key。

