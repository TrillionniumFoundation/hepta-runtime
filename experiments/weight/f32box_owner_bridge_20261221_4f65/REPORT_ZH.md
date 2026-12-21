# HeptaRuntime 原生 F32 规划、质量拒绝与恢复：合成闭环实测

## 结果

已经在真实生产 MCP 二进制上完成一次隔离合成闭环：原生 F32 盒规划器输出具体参数字，既有 HIA cohort owner 应用实际补丁，新的 `weight_cohort_complete_subject` 回读完整成员，固定任务评价拒绝收益下降的候选，原 owner 以同一 HIA profile 精确恢复，最后完整回读并重新计算恢复后的收益。执行与独立后验审查均 PASS，正常 EOF 退出，没有重试、超时、信号兜底或残留进程组。

这闭合了已资格规划器与真实参数 owner 之间的**合成功能集成缺口**。新增的是受冻结协议约束的研究协调器，没有修改生产 Rust、原 owner 指纹、旧 patch ABI 或线上模型。真实 Hepta Neuron / Laya 模型的收益提升、通用电路理解、自动最优编辑及生产质量准入仍需独立证据。

唯一执行键：`wsp-f32box-owner-bridge-synthetic-20261221-4f65-v1`。远端任务：`1a297598717-d253-2a5d`。最终协议 SHA：`b5cd3f3b6f5d9ac29211fed66ba3eff78eaa205d6c98583db5dd0245b7108066`。

## 实际参数与收益

任务原字复用仓库 `cohort_episode_fixture.py`，两张量共 6 个 F32 参数，两个初始状态，最多两步，每一步实际做线性前向并取第一个最大值。固定种子 0、1 穷举了全部初始状态的奇偶情况。

| 项目 | 父模型 | 原生规划后候选 | 恢复模型 |
|---|---|---|---|
| 完整参数，按数据区顺序 | `[0,0,0,0,-.25,.25]` | `[.5,0,-.5,0,.25,-.25]` | `[0,0,0,0,-.25,.25]` |
| 两个状态的实际完整收益 | `[1,1]` | `[0,0]` | `[1,1]` |
| 平均收益 | 1 | 0 | 1 |
| 处置 | 原始基准 | 拒绝，平均增益 −1 | 全文件恢复核验通过 |

规划器编辑 `weight` 的 0、2 坐标与 `bias` 的 0、1 坐标，每个相对父点变化为 ±0.5。四个 query 均截断至盒边界上的可表示 F32 值。实际完整输出 101312 B，包含 384 次整数搜索步骤，与独立构造的预期输出逐字一致；输入、header、canary 和 FENV 控制状态不变。

两个 member 的更新平方范数各为 1/2，低于 member 半径 3/4 的平方 9/16；完整 6 参数相对父点的全局平方范数为 1，达到全局半径 1。协调器从实际输出字做精确有理预算检查后，原 owner 仍执行原有精确范数判断。没有把盒保证当作共同球保证，也没有引入独立 R 参考或 196 维 R4 结论。

这个固定负例显示：精确存储和预算合法的编辑仍可能降低任务收益。质量拒绝来自实际完整候选上的任务计算，完整性回读不会代替质量判断。

## 完整因果链与独立复核

驱动从 `PLANNER_OUTPUT.bin` 的 stored-word 字段生成实际 `ExactElementEdit`；完整请求与冻结请求相等，owner manifest 整体保留该实际请求。`BRIDGE_CAUSAL_BINDING.json` 绑定原生输入/输出、请求、manifest、完整成员和 packed records 的 SHA。此绑定由冻结协调器记录；原 owner 的语义没有扩展为理解 planner。

两次实际 `complete_subject` 校验了两个 member 的 dtype、shape、数据和元素偏移、请求索引、target SHA 与反向 source SHA。原接口的 `behavior_evaluated`、`scope_admitted`、`production_eligible` 均保持 false。协调器单独记录合成任务评价。

质量拒绝后，固定 restore request 指向真实候选 artifact。恢复 manifest 是实际原生派生请求的精确逆请求，HIA kernel/profile 与应用阶段相同。恢复产生新的 immutable artifact；候选和父文件均未覆盖。完整恢复文件 152 B 与原始父文件逐字一致。

独立审查者 `/root/wsp_literature` 已重新核验全部 83 件远端原文件与 25 项冻结输入，重建完整原生预期输出，以及正反两组各 160 B 的 HIA packed records、snapshot/output SHA。两 artifact ID、两 owner request digest、两个 complete-member SHA、四次真实工具调用、两个 journal 和正常 EOF 均匹配。审查未再次调用 native、provider 或真实模型。

独立后验审查 SHA：`ad8517f42a5ee0762fc655230179837e553a7a4d31d398dc563d10cec048cf7f`。

## 身份与成本

| 项目 | 精确记录 |
|---|---|
| 原始及恢复文件 SHA | `3507573bd3c872f9c81de2de9ce395e5c562f58db191139483bdee6e4cda6c28` |
| 候选文件 SHA | `f64e4970fbe1af1888272ab8e787037b9349c48c5deaf060be8628713f0f39f2` |
| 候选 artifact | `wc1_357343fd136b866beaa600e5d3d4b1aa0bc9aa24e27a7e905290a0d299a789d8` |
| 恢复 artifact | `wc1_73e5c3f621d42a79bf68500558b4cb0b4b5409419de993578108a6a05a5d2a46` |
| worker RESULT SHA | `98e4057ad9455d701bec679c18b0d06b9ab04d2d21371a06c3aaddcdd50c4624` |
| 远端原始证据 ZIP SHA | `c216a52b6a55b7b7b34dadbcaf3271ac1856dc826162d4d87146e629ed9a751b` |

| 执行指标 | 数值 |
|---|---:|
| 唯一执行 / 重试 | 1 / 0 |
| 合成候选 / owner 工件 | 1 / 2 |
| HIA 内核调用 | 3：planner 1、应用 1、恢复 1 |
| MCP 进程 / 工具调用 | 1 / 4 |
| Python provider episode / forward / checkpoint parse | 6 / 10 / 6 |
| 原生 descriptor-parser 子进程 | 成功路径源码推得 8，非直接 spawn 计数 |
| 进程树 wait4 CPU | 2.225829 秒 |
| launcher wall | 4.108540 秒 |
| wait4 最大 RSS | 145484 KiB |
| 新 Rust 构建 / HIA 编译 | 0 / 0 |
| 真实研究模型调用 / 训练 / 新 holdout | 0 / 0 / 0 |

8 次 parser 来自两成员 patch、首次完整回读、restore、第二次完整回读各两次，和 Python provider 的 6 次解析分别计数。`wait4` 已含回收后代的 CPU，不能再次加上 parser CPU。这是功能运行资源记录，不是训练速度或模型质量 benchmark。

执行使用 desktop 独立 CPU 47、nice 19、每进程 CPU 30 秒及地址空间 2 GiB 上限、进程组 wall 60 秒 watchdog。这些不构成聚合 cgroup CPU/内存保证。既有二进制和 ELF 得到复用，没有 GPU 训练。

## 保全和范围

正常生产二进制为 122724544 B，SHA `b1132f8442f0aa67090390ec38098f0c0677d12c54e60fdbd8770a0a28e2f43e`，构建于 `36bc4b35`。本分支基于 `e3a24eda`；二者 `src`、Cargo.toml、Cargo.lock、build.rs 无差异。执行前复制为独立单链接 0500 文件，执行前后身份一致。

F32 box ELF 复用 `258afbf8f6df0c2b2a073989154e1eec468e7f82` 的已资格产物，SHA `10b02a53d666973e9237f918848e4e2a24e307dfd44bc07f66756272208cf472`。旧 packed-patch ELF SHA 为 `3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b`，profile SHA 为 `c2ac4c38ae57e9e092d308cedd4d3f39d7a71ea783b12d0bbc9155defdabea56`。

私包包含两件 ELF、合成模型、冻结输入、原始输出、旧协议及 diff、独立审查代码与回执。122 MB 运行时二进制原件保留在 desktop 独立执行目录，ZIP 明确排除该大文件，保存其精确身份和原构建回执，不宣称 ZIP 内嵌该运行时。路径为 `/home/qian-qi/.local/state/hepta-research/wsp4f65-f32box-owner-bridge-20261221-v1/execution/worker/hepta-runtime-executed`。

一般任务评价、真实 Hepta Neuron 收益、统计泛化、生产切换、任意故障下恰好一次恢复、并发训练状态迁移、盒与球交集最优规划均不在本次验证范围。被冻结的正常质量拒绝路径已实际闭合，其他能力不能从一次合成功能 PASS 推出。
